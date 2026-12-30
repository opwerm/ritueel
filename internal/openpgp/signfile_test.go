package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// subFP is the fingerprint of the signing key of the world.
func (w world) subFP(t testing.TB) string {
	t.Helper()
	return fingerprintOf(t, &w.sub.Key.PublicKey, w.sub.Created)
}

// overSubkey is a signature by the main key of the world over its subkey.
func (w world) overSubkey(t testing.TB, m subkeyMaterial, typ byte, at time.Time, hashed []sub, unhashed ...sub) []byte {
	t.Helper()
	return w.overSubkeyHash(t, 9, m, typ, at, hashed, unhashed...)
}

// overSubkeyHash is overSubkey with the number of the hash.
func (w world) overSubkeyHash(t testing.TB, hash byte, m subkeyMaterial, typ byte, at time.Time, hashed []sub, unhashed ...sub) []byte {
	t.Helper()
	fp := fingerprint(&w.signer.key.PublicKey, w.pp.CreationTime)
	return sigSpec{
		Type:     typ,
		Hash:     hash,
		Hashed:   slices.Concat([]sub{{Type: 2, Data: u32(uint32(at.Unix()))}}, hashed, []sub{{Type: 33, Data: append([]byte{4}, fp...)}}),
		Unhashed: append([]sub{{Type: 16, Data: fp[12:]}}, unhashed...),
		Data:     [][]byte{hashPrefix(&w.signer.key.PublicKey, w.pp.CreationTime), hashPrefix(&m.Key.PublicKey, m.Created)},
		Key:      w.signer.key,
	}.build(t)
}

// boundWith is the subkey with a binding that has these flags and more, and its back-signature.
func (w world) boundWith(t testing.TB, m subkeyMaterial, flags byte, more ...sub) []byte {
	t.Helper()
	hashed := append([]sub{{Type: 27, Data: []byte{flags}}}, more...)
	return slices.Concat(m.Packet, w.overSubkey(t, m, 0x18, w.pp.CeremonyTime, hashed, sub{Type: 32, Data: m.BackBody}))
}

func (w world) subkeyRevocation(t testing.TB, at time.Time, reason byte) []byte {
	t.Helper()
	return w.overSubkey(t, w.sub, 0x28, at, []sub{{Type: 29, Data: []byte{reason}}})
}

func wantKeyRefusal(t testing.TB, k *openpgp.SigningKey, err error, code openpgp.SigningKeyCode) {
	t.Helper()
	var r *openpgp.SigningKeyRefusal
	if k != nil || !errors.As(err, &r) || r.Code != code {
		t.Fatalf("key %v, error %v; want the refusal %s", k, err, code)
	}
	if strings.Contains(err.Error(), "example.org") {
		t.Errorf("the refusal shows a user ID: %v", err)
	}
}

func TestAKeyThatMayNotSignIsRefused(t *testing.T) {
	now := nowSec()
	w := buildWorld(t, nowWorldTimes())
	if _, err := openpgp.ReadSigningKey(w.keyring, w.subFP(t), now); err != nil {
		t.Fatalf("the control is refused: %v", err)
	}
	with := func(change func(*worldTimes)) world {
		times := nowWorldTimes()
		change(&times)
		return buildWorld(t, times)
	}
	endedMain := with(func(x *worldTimes) { x.expires = now.Add(-time.Hour) })
	endedSub := with(func(x *worldTimes) { x.subEnd = now.Add(-time.Hour) })
	auth := with(func(x *worldTimes) { x.capability = "authenticate" })
	other := buildWorld(t, nowWorldTimes())

	revocation := func(r openpgp.Reason) []byte {
		p := w.pp
		p.CeremonyTime = now.Add(-30 * time.Minute)
		rev, err := openpgp.RevocationSignature(nil, p, r)
		if err != nil {
			t.Fatal(err)
		}
		return revoked(t, w.cert, w.bound, rev)
	}
	parts := splitPackets(t, w.cert)
	uid := parts[1]
	mainFP := fingerprint(&w.signer.key.PublicKey, w.pp.CreationTime)
	uidRevocation := sigSpec{
		Type:     0x30,
		Hashed:   []sub{{Type: 2, Data: u32(uint32(now.Add(-time.Hour).Unix()))}, {Type: 29, Data: []byte{0}}, {Type: 33, Data: append([]byte{4}, mainFP...)}},
		Unhashed: []sub{{Type: 16, Data: mainFP[12:]}},
		Data:     [][]byte{hashPrefix(&w.signer.key.PublicKey, w.pp.CreationTime), append([]byte{0xB4}, u32(uint32(len(uid.Body)))...), uid.Body},
		Key:      w.signer.key,
	}.build(t)

	same := subkeyMaterial{Key: w.signer.key, Created: w.sub.Created, Packet: wrap(tagSubkey, keyBody(&w.signer.key.PublicKey, w.sub.Created))}
	same.BackBody = splitPackets(t, backSig(t, same.Key, same.Created, &w.signer.key.PublicKey, w.pp.CreationTime, nil))[0].Body
	bound := splitPackets(t, w.bound)
	foreignBack := w.sub
	foreignBack.BackBody = other.sub.BackBody
	cat := slices.Concat[[]byte]
	weak := cat(w.cert, w.sub.Packet, w.overSubkeyHash(t, 2, w.sub, 0x18, w.pp.CeremonyTime, []sub{{Type: 27, Data: []byte{0x02}}}, sub{Type: 32, Data: w.sub.BackBody}))

	for _, c := range []struct {
		name string
		ring []byte
		fp   string
		code openpgp.SigningKeyCode
		at   time.Time
	}{
		{"no such subkey", other.keyring, w.subFP(t), openpgp.CodeSigningKeyMissing, now},
		{"no subkey at all", w.cert, w.subFP(t), openpgp.CodeSigningKeyMissing, now},
		{"the main key", w.keyring, w.fp(t), openpgp.CodeMainKey, now},
		{"another main key of the file", cat(w.keyring, other.keyring), other.fp(t), openpgp.CodeMainKey, now},
		{"a subkey that is the key of the main key", cat(w.cert, w.boundWith(t, same, 0x02)), fingerprintOf(t, &same.Key.PublicKey, same.Created), openpgp.CodeMainKey, now},

		{"no binding", cat(w.cert, w.sub.Packet), w.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"a binding without a back-signature", cat(w.cert, bound[0].Raw, withoutUnhashed(t, bound[1], 32)), w.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"the back-signature of another key", cat(w.cert, w.boundWith(t, foreignBack, 0x02)), w.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"a binding of another main key", cat(other.cert, w.bound), w.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"bound for sign-in", auth.keyring, auth.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"bound for signing and sign-in", cat(w.cert, w.boundWith(t, w.sub, 0x22)), w.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"bound with SHA-1", weak, w.subFP(t), openpgp.CodeSigningKeyUnbound, now},
		{"bound to certify and sign", cat(w.cert, w.boundWith(t, w.sub, 0x03)), w.subFP(t), openpgp.CodeSigningKeyUnbound, now},

		{"the signing key is revoked", cat(w.keyring, w.subkeyRevocation(t, now.Add(-time.Hour), 2)), w.subFP(t), openpgp.CodeSigningKeyRevoked, now},
		{"the signing key was replaced", cat(w.keyring, w.subkeyRevocation(t, now.Add(-time.Hour), 1)), w.subFP(t), openpgp.CodeSigningKeyRevoked, now},
		{"an old soft revocation", cat(w.keyring, w.subkeyRevocation(t, w.pp.CeremonyTime.Add(-time.Hour), 3)), w.subFP(t), openpgp.CodeSigningKeyRevoked, now},
		{"a revocation that names another maker", cat(w.keyring, other.subkeyRevocation(t, now.Add(-time.Hour), 2)), w.subFP(t), openpgp.CodeSigningKeyRevoked, now},
		{"a revocation by one of two main keys", cat(w.keyring, w.subkeyRevocation(t, now.Add(-time.Hour), 2), other.cert, w.boundUnder(t, other)), w.subFP(t), openpgp.CodeSigningKeyRevoked, now},
		{"the main key is revoked", revocation(openpgp.Compromised), w.subFP(t), openpgp.CodeMainKeyRevoked, now},
		{"the main key was retired", revocation(openpgp.Retired), w.subFP(t), openpgp.CodeMainKeyRevoked, now},
		{"every user ID is revoked", cat(w.cert, uidRevocation, w.bound), w.subFP(t), openpgp.CodeMainKeyRevoked, now},

		{"the signing key has ended", endedSub.keyring, endedSub.subFP(t), openpgp.CodeSigningKeyEnded, now},
		{"at the instant of its end", w.keyring, w.subFP(t), openpgp.CodeSigningKeyEnded, w.subEnd},
		{"the binding has ended", cat(w.cert, w.boundWith(t, w.sub, 0x02, sub{Type: 3, Data: u32(3600)})), w.subFP(t), openpgp.CodeSigningKeyEnded, now},
		{"the main key has ended", endedMain.keyring, endedMain.subFP(t), openpgp.CodeMainKeyEnded, now},
		{"a clock before the binding", w.keyring, w.subFP(t), openpgp.CodeClockBehind, w.pp.CeremonyTime.Add(-time.Second)},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, err := openpgp.ReadSigningKey(c.ring, c.fp, c.at)
			wantKeyRefusal(t, k, err, c.code)
		})
	}
}

// boundUnder is the subkey of w with a binding of the main key of other.
func (w world) boundUnder(t testing.TB, other world) []byte {
	t.Helper()
	m := w.sub
	m.BackBody = splitPackets(t, backSig(t, m.Key, m.Created, &other.signer.key.PublicKey, other.pp.CreationTime, nil))[0].Body
	return other.boundWith(t, m, 0x02)
}

func TestAFileThatIsNotPublicKeysIsRefused(t *testing.T) {
	now := nowSec()
	w := buildWorld(t, nowWorldTimes())
	armoured, err := openpgp.ArmourPublicKey(w.keyring)
	if err != nil {
		t.Fatal(err)
	}
	var signature bytes.Buffer
	a, err := armor.Encode(&signature, "PGP SIGNATURE", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = a.Write(w.signMessage(t, now, message))
	_ = a.Close()
	many := bytes.Repeat(w.cert, openpgp.MaxKeyringCertificates+1)
	for name, file := range map[string][]byte{
		"empty":                  nil,
		"text":                   []byte("not a key\n"),
		"cut short":              w.keyring[:len(w.keyring)-1],
		"a signature":            signature.Bytes(),
		"two blocks":             append(bytes.Clone(armoured), armoured...),
		"a private key":          fkBases(t)[0].plain,
		"the subkey twice":       append(bytes.Clone(w.keyring), w.bound...),
		"only a subkey":          w.bound,
		"a main key that is bad": append(bytes.Clone(w.keyring), splitPackets(t, w.cert)[0].Raw...),
		"too many main keys":     many,
		"too long":               make([]byte, openpgp.MaxForeignKeyBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			k, err := openpgp.ReadSigningKey(file, w.subFP(t), now)
			wantKeyRefusal(t, k, err, openpgp.CodePublicKeyFile)
		})
	}
	for _, fp := range []string{"", "00", strings.Repeat("g", 40), w.subFP(t) + "00"} {
		if k, err := openpgp.ReadSigningKey(w.keyring, fp, now); k != nil || !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("the fingerprint %q gives %v, %v", fp, k, err)
		}
	}
}

func TestAKeyThatMaySignIsReadFromEachForm(t *testing.T) {
	now := nowSec()
	w, other := buildWorld(t, nowWorldTimes()), buildWorld(t, nowWorldTimes())
	times := nowWorldTimes()
	times.expires = now.Add(-time.Hour)
	ended := buildWorld(t, times)
	armoured, err := openpgp.ArmourPublicKey(w.keyring)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		file []byte
		main string
	}{
		"binary":                   {w.keyring, w.fp(t)},
		"armoured":                 {armoured, w.fp(t)},
		"the second of two":        {slices.Concat(other.keyring, w.keyring), w.fp(t)},
		"bound by two main keys":   {slices.Concat(w.keyring, other.cert, w.boundUnder(t, other)), w.fp(t)},
		"the first of two is over": {slices.Concat(ended.cert, w.boundUnder(t, ended), w.keyring), w.fp(t)},
	} {
		t.Run(name, func(t *testing.T) {
			k, err := openpgp.ReadSigningKey(c.file, strings.ToUpper(w.subFP(t)), now.Add(300*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			if k.Fingerprint() != w.subFP(t) || k.MainKey() != c.main || !k.At().Equal(now) || !k.PublicKey().Equal(&w.sub.Key.PublicKey) {
				t.Errorf("key %s of %s at %s", k.Fingerprint(), k.MainKey(), k.At())
			}
		})
	}
}

// signingWorld is a world whose signing key is ready, with its key behind a crypto.Signer.
func signingWorld(t testing.TB) (world, *openpgp.SigningKey, *privateSigner) {
	t.Helper()
	w := buildWorld(t, nowWorldTimes())
	k, err := openpgp.ReadSigningKey(w.keyring, w.subFP(t), nowSec())
	if err != nil {
		t.Fatal(err)
	}
	return w, k, &privateSigner{key: w.sub.Key}
}

func TestAFileIsSignedAndThreeProgramsVerifyIt(t *testing.T) {
	w, k, s := signingWorld(t)
	for name, data := range map[string][]byte{
		"a short file":               message,
		"an empty file":              {},
		"a file longer than 8 MiB":   bytes.Repeat([]byte("0123456789abcdef"), 600_000),
		"bytes that end lines oddly": []byte("a\r\nb\n\r \t\nc"),
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := openpgp.SignFile(iotest.HalfReader(bytes.NewReader(data)), s, k)
			if err != nil {
				t.Fatal(err)
			}
			if !gpgvAccepts(t, w.keyring, sig, data, w.fp(t)) || !sqvAccepts(t, w.keyring, sig, data, w.fp(t), nowSec().Add(time.Second)) {
				t.Error("gpgv or sqv refuses the signature")
			}
			ring, err := pgp.ReadKeyRing(bytes.NewReader(w.keyring))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pgp.CheckArmoredDetachedSignature(ring, bytes.NewReader(data), bytes.NewReader(sig), nil); err != nil {
				t.Errorf("go-crypto refuses the signature: %v", err)
			}
			changed := append(bytes.Clone(data), 'x')
			if verifier.GPGVVerify(t, w.keyring, sig, changed, w.fp(t)) == nil || verifier.SQVVerify(t, w.keyring, sig, changed, w.fp(t), nowSec().Add(time.Second)) == nil {
				t.Error("a changed file verifies")
			}
		})
	}
	if len(s.digests) == 0 {
		t.Fatal("the signer was not asked")
	}
	for i, d := range s.digests {
		if len(d) != 48 || s.hashes[i].HashFunc() != crypto.SHA384 {
			t.Errorf("the signer got %d bytes for %v, want a SHA-384 digest and nothing else", len(d), s.hashes[i])
		}
	}
}

func TestTheSignatureHasTheFieldsOfTheRecord(t *testing.T) {
	w, k, s := signingWorld(t)
	out, err := openpgp.SignFile(bytes.NewReader(message), s, k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out, []byte("-----BEGIN PGP SIGNATURE-----\n\n")) || !bytes.HasSuffix(out, []byte("-----END PGP SIGNATURE-----\n")) {
		t.Fatalf("the file is not one block with no header:\n%s", out)
	}
	blk, err := armor.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(blk.Body)
	if err != nil {
		t.Fatal(err)
	}
	ps := splitPackets(t, body)
	if len(ps) != 1 || ps[0].Tag != tagSignature {
		t.Fatalf("%d packets", len(ps))
	}
	sig := parseSig(t, ps[0].Body)
	fp := fingerprint(&w.sub.Key.PublicKey, w.sub.Created)
	if !bytes.Equal(sig.Fields[:4], []byte{4, 0x00, 19, 9}) || !bytes.Equal(types(sig.Hashed), []byte{2, 33}) || !bytes.Equal(types(sig.Unhashed), []byte{16}) ||
		!bytes.Equal(find(t, sig.Hashed, 2).Data, u32(uint32(k.At().Unix()))) || !bytes.Equal(find(t, sig.Hashed, 33).Data, append([]byte{4}, fp...)) ||
		!bytes.Equal(find(t, sig.Unhashed, 16).Data, fp[12:]) {
		t.Errorf("fields % x, hashed %v, unhashed %v", sig.Fields[:4], sig.Hashed, sig.Unhashed)
	}
	if !verifySig(t, &w.sub.Key.PublicKey, ps[0].Body, message) {
		t.Error("the signature does not verify by the standard")
	}
}

func TestAFaultOfTheSignerOrOfTheFileGivesNoSignature(t *testing.T) {
	_, k, good := signingWorld(t)
	cause := errors.New("the store is away")
	otherKey := newSigner(t)
	for name, c := range map[string]struct {
		file   io.Reader
		signer crypto.Signer
		key    *openpgp.SigningKey
		want   error
	}{
		"the signer fails":           {bytes.NewReader(message), &privateSigner{key: good.key, sign: func([]byte) ([]byte, error) { return nil, cause }}, k, cause},
		"another key signs":          {bytes.NewReader(message), otherKey, k, openpgp.ErrSignature},
		"another digest is signed":   {bytes.NewReader(message), &privateSigner{key: good.key, sign: func([]byte) ([]byte, error) { return ecdsa.SignASN1(nil, good.key, make([]byte, 48)) }}, k, openpgp.ErrSignature},
		"the answer is no signature": {bytes.NewReader(message), &privateSigner{key: good.key, sign: func([]byte) ([]byte, error) { return []byte("yes"), nil }}, k, openpgp.ErrSignature},
		"the signer panics":          {bytes.NewReader(message), &privateSigner{key: good.key, sign: func([]byte) ([]byte, error) { panic("no") }}, k, openpgp.ErrSignature},
		"the file breaks off":        {io.MultiReader(bytes.NewReader(message), iotest.ErrReader(cause)), good, k, cause},
		"no key":                     {bytes.NewReader(message), good, nil, openpgp.ErrParams},
		"a key that nobody judged":   {bytes.NewReader(message), good, &openpgp.SigningKey{}, openpgp.ErrParams},
		"no signer":                  {bytes.NewReader(message), nil, k, openpgp.ErrParams},
		"no file":                    {nil, good, k, openpgp.ErrParams},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := openpgp.SignFile(c.file, c.signer, c.key); out != nil || !errors.Is(err, c.want) {
				t.Errorf("%d bytes, error %v; want %v", len(out), err, c.want)
			}
		})
	}
}
