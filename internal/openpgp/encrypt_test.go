package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // a version 4 fingerprint is SHA-1
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	gpacket "github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp"
)

// encKey is an adopted key with a new encryption subkey bound and merged.
type encKey struct {
	b            *fkBase
	before, cert []byte
	primary      string // the fingerprint of the primary
	scalar       []byte
	sub          *openpgp.EncryptionSubkey
	binding      *openpgp.AdoptedBinding
}

// encIssuer reads a certificate and makes the issuer of its primary.
func encIssuer(t testing.TB, b *fkBase, cert []byte) (*openpgp.ForeignKey, *openpgp.AdoptedIssuer) {
	t.Helper()
	k, err := fkReadCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	a, err := openpgp.NewAdoptedIssuer(k, fkStdSigner(t, b))
	if err != nil {
		t.Fatal(err)
	}
	return k, a
}

// encMake adopts the template key at adoptedAt, and makes, binds and merges an encryption subkey at boundAt.
func encMake(t *testing.T, b *fkBase, adoptedAt, boundAt time.Time) encKey {
	t.Helper()
	before, _ := adAdopt(t, adMake(t, b), false, adoptedAt)
	k, a := encIssuer(t, b, before)
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, boundAt.Add(-time.Minute))
	if err != nil {
		t.Fatalf("NewEncryptionSubkey: %v", err)
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, sub, boundAt)
	if err != nil {
		t.Fatalf("BindAdoptedEncryptionSubkey: %v", err)
	}
	return encKey{b: b, before: before, cert: abMerge(t, before, binding), primary: k.Primary.Fingerprint, scalar: scalar, sub: sub, binding: binding}
}

// noScalar fails when the text holds the scalar, in the order of RFC 7748 or reversed as OpenPGP stores it, as bytes,
// as hexadecimal, as base64 or as a printed slice, or a line of the armoured block that holds it.
func noScalar(t testing.TB, what, text string, scalar []byte, blocks ...[]byte) {
	t.Helper()
	reversed := bytes.Clone(scalar)
	slices.Reverse(reversed)
	var secrets []string
	for _, v := range [][]byte{scalar, reversed} {
		printed := make([]string, 0, 8)
		for _, c := range v[:8] {
			printed = append(printed, strconv.Itoa(int(c)))
		}
		secrets = append(secrets, string(v[1:9]), hex.EncodeToString(v[1:9]), strings.ToUpper(hex.EncodeToString(v[1:9])),
			base64.StdEncoding.EncodeToString(v)[:12], strings.Join(printed, " "))
	}
	for _, b := range blocks {
		for _, l := range strings.Split(string(b), "\n") {
			if len(l) >= 16 && !strings.HasPrefix(l, "-----") {
				secrets = append(secrets, l[:16])
			}
		}
		secrets = append(secrets, "PRIVATE KEY BLOCK-----")
	}
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s: the secret is in the text of the error", what)
			return
		}
	}
}

func TestGenerateEncryptionScalarClamps(t *testing.T) {
	for fill, want := range map[byte][2]byte{0xFF: {0xF8, 0x7F}, 0x00: {0x00, 0x40}} {
		s, err := openpgp.GenerateEncryptionScalar(bytes.NewReader(bytes.Repeat([]byte{fill}, 32)))
		if err != nil || len(s) != 32 || s[0] != want[0] || s[31] != want[1] || s[15] != fill {
			t.Errorf("from bytes of %#x: %x, %v", fill, s, err)
		}
	}
	if s, err := openpgp.GenerateEncryptionScalar(nil); err != nil || len(s) != 32 {
		t.Errorf("from the source of the system: %d bytes, %v", len(s), err)
	}
	if s, err := openpgp.GenerateEncryptionScalar(bytes.NewReader(make([]byte, 31))); !errors.Is(err, openpgp.ErrParams) || s != nil {
		t.Errorf("a source of 31 bytes: %v", err)
	}
}

// The key pair of RFC 7748, section 6.1: the private key of the standard is not clamped, and its clamped form has the
// public key of the standard. The packet and the fingerprint are computed here again.
func TestNewEncryptionSubkeyWritesThePacketOfTheStandard(t *testing.T) {
	scalar := unhex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	public := unhex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if s, err := openpgp.NewEncryptionSubkey(scalar, at); !errors.Is(err, openpgp.ErrParams) || s != nil {
		t.Fatalf("the scalar as the standard prints it, not clamped: %v", err)
	}
	scalar[0] &= 0xF8
	scalar[31] = scalar[31]&0x7F | 0x40
	s, err := openpgp.NewEncryptionSubkey(scalar, at)
	if err != nil {
		t.Fatal(err)
	}
	body := slices.Concat([]byte{4}, u32(uint32(at.Unix())), []byte{18, 10, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01, 0x01, 0x07, 0x40}, public, []byte{3, 1, 8, 7})
	sum := sha1.Sum(slices.Concat([]byte{0x99, 0, byte(len(body))}, body)) //nolint:gosec // a fingerprint
	if !bytes.Equal(s.Packet(), wrap(14, body)) || s.Fingerprint() != hex.EncodeToString(sum[:]) ||
		!bytes.Equal(s.PublicKey(), public) || !s.Created().Equal(at) {
		t.Errorf("packet %x\nfingerprint %s", s.Packet(), s.Fingerprint())
	}
	if _, err := openpgp.ReadSubkey(s.Packet()); !errors.Is(err, openpgp.ErrRequest) {
		t.Errorf("the reader of a hand-off request takes an encryption subkey: %v", err)
	}
	var empty *openpgp.EncryptionSubkey
	if empty.Packet() != nil || empty.Fingerprint() != "" || empty.PublicKey() != nil || !empty.Created().IsZero() {
		t.Error("a nil subkey holds something")
	}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewEncryptionSubkeyRefuses(t *testing.T) {
	good, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	at := adTime
	with := func(i int, and, or byte) []byte {
		s := bytes.Clone(good)
		s[i] = s[i]&and | or
		return s
	}
	for what, c := range map[string]struct {
		scalar []byte
		at     time.Time
	}{
		"no scalar":              {nil, at},
		"31 bytes":               {good[:31], at},
		"33 bytes":               {append(bytes.Clone(good), 0), at},
		"bit 0 set":              {with(0, 0xFF, 1), at},
		"bit 2 set":              {with(0, 0xFF, 4), at},
		"bit 255 set":            {with(31, 0xFF, 0x80), at},
		"bit 254 not set":        {with(31, 0xBF, 0), at},
		"a fraction of a second": {good, at.Add(time.Millisecond)},
		"no time":                {good, time.Time{}},
	} {
		s, err := openpgp.NewEncryptionSubkey(c.scalar, c.at)
		if !errors.Is(err, openpgp.ErrParams) || s != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		noScalar(t, what, err.Error(), good)
	}
}

func TestAnEncryptionSubkeyIsBoundAndMerged(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		e := encMake(t, b, adTime, adTime.Add(time.Hour))
		if !bytes.HasPrefix(e.cert, e.before) || !bytes.Equal(e.cert[len(e.before):], e.binding.Packets()) {
			t.Fatal("the merge is not the old certificate and the two packets")
		}
		k, err := fkReadCertificate(e.cert)
		if err != nil {
			t.Fatal(err)
		}
		old, err := fkReadCertificate(e.before)
		if err != nil {
			t.Fatal(err)
		}
		if len(k.Subkeys) != len(old.Subkeys)+1 {
			t.Fatalf("%d subkeys, had %d: the older ones stay", len(k.Subkeys), len(old.Subkeys))
		}
		got := k.Subkeys[len(k.Subkeys)-1]
		ends := adTime.Add(time.Hour).AddDate(0, 13, 0)
		if got.Fingerprint != e.sub.Fingerprint() || got.Flags != 0x0C || !got.Bound || got.Revoked || !got.Expires.Equal(ends) ||
			!e.binding.Ends().Equal(ends) || e.binding.Capability() != "encrypt" || got.Algorithm.String() != "ECDH Curve25519" {
			t.Errorf("the subkey = %+v (ends %v)", got, ends)
		}
		packets := splitPackets(t, e.binding.Packets())
		if len(packets) != 2 || packets[0].Tag != 14 || packets[1].Tag != 2 {
			t.Fatalf("%d packets", len(packets))
		}
		if back := openpgp.BackSignatureCount(t, packets[1].Body); back != 0 {
			t.Errorf("the binding embeds %d back-signatures", back)
		}
		// The second reader picks the new subkey to encrypt to.
		ent := goCryptoEntity(t, e.cert)
		key, ok := ent.EncryptionKey(adTime.Add(2 * time.Hour))
		if !ok || hex.EncodeToString(key.PublicKey.Fingerprint) != e.sub.Fingerprint() {
			t.Error("go-crypto does not encrypt to the new subkey")
		}
	})
}

func goCryptoEntity(t testing.TB, packets []byte) *pgp.Entity {
	t.Helper()
	ring, err := pgp.ReadKeyRing(bytes.NewReader(packets))
	if err != nil || len(ring) != 1 {
		t.Fatalf("go-crypto: %d keys, %v", len(ring), err)
	}
	return ring[0]
}

// The reader of an answer of the hand-off contract takes no encryption key: a binding with the key flags 0x0C, correct in
// every other way, is refused for its shape.
func TestVerifyBindingRefusesAnEncryptionKey(t *testing.T) {
	wt := nowWorldTimes()
	w := buildWorld(t, wt)
	primary, err := openpgp.NewPrimaryKey(&w.signer.key.PublicKey, wt.created)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.ReadSubkey(w.sub.Packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.VerifyBinding(toolBinding(t, w, wt, nil), primary, sub); err != nil {
		t.Fatalf("the control: %v", err)
	}
	encrypt := toolBinding(t, w, wt, func(sp *sigSpec) { sp.Hashed[1].Data = []byte{0x0C} })
	if got, err := openpgp.VerifyBinding(encrypt, primary, sub); !errors.Is(err, openpgp.ErrBindingShape) || got != nil {
		t.Errorf("a binding for encryption: %v", err)
	}
}

func TestBindAdoptedEncryptionSubkeyRefusesBeforeItSigns(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k := fkRead(t, b.plain)
		std, calls := fkStdSigner(t, b), 0
		counted := fkSigner{pub: std.Public, sign: func(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
			calls++
			return std.Sign(r, d, o)
		}}
		a, err := openpgp.NewAdoptedIssuer(k, counted)
		if err != nil {
			t.Fatal(err)
		}
		scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		at := func(when time.Time) *openpgp.EncryptionSubkey {
			s, err := openpgp.NewEncryptionSubkey(scalar, when)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		good := at(abSubAt)
		refused := func(what string, a *openpgp.AdoptedIssuer, s *openpgp.EncryptionSubkey, when time.Time, kind error) {
			t.Helper()
			out, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, s, when)
			if !errors.Is(err, kind) || out != nil || calls != 0 {
				t.Errorf("%s: %v (a binding returned: %v, the signer asked %d times), want %v", what, err, out != nil, calls, kind)
			}
		}
		refused("no issuer", nil, good, adTime, openpgp.ErrParams)
		refused("an empty issuer", &openpgp.AdoptedIssuer{}, good, adTime, openpgp.ErrParams)
		refused("no subkey", a, nil, adTime, openpgp.ErrParams)
		refused("an empty subkey", a, &openpgp.EncryptionSubkey{}, adTime, openpgp.ErrParams)
		refused("a subkey made after the ceremony", a, at(adTime.Add(time.Second)), adTime, openpgp.ErrParams)
		for what, when := range map[string]time.Time{
			"a fraction of a second":             adTime.Add(time.Millisecond),
			"no time":                            {},
			"before the key":                     fkEpoch.Add(-time.Second),
			"the time of the newest signature":   fkEpoch,
			"an end after the last time a field": time.Date(2105, 12, 1, 0, 0, 0, 0, time.UTC),
		} {
			refused("the ceremony time: "+what, a, good, when, openpgp.ErrParams)
		}
		// the control: it is bound, with one call of the signer
		bound, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, good, adTime)
		if err != nil || calls != 1 {
			t.Fatalf("the control: %v, the signer asked %d times", err, calls)
		}
		cert := abMerge(t, k.Certificate(), bound)
		_, grown := encIssuer(t, b, cert)
		if out, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, grown, good, adTime.Add(time.Hour)); !errors.Is(err, openpgp.ErrRequest) || out != nil {
			t.Errorf("a key that the certificate has: %v", err)
		}
		if out, err := openpgp.MergeBindings(cert, fkDigest(cert), bound); !errors.Is(err, openpgp.ErrMerge) || out != nil {
			t.Errorf("merged twice: %v", err)
		}

		// a signer that answers another signature
		bad, err := openpgp.NewAdoptedIssuer(k, fkSigner{pub: std.Public, sign: func(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
			d[0] ^= 1
			return std.Sign(r, d, o)
		}})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, bad, good, adTime); !errors.Is(err, openpgp.ErrSignature) || out != nil {
			t.Errorf("a wrong signature: %v", err)
		}
	})
}

// The charge against the hashing budget of the reader is the charge of a binding with no back-signature.
func TestBindAdoptedEncryptionSubkeyCountsTheRoomOfTheCertificate(t *testing.T) {
	b := fkNamed(t, "ed25519")
	k, a := fkAdopted(t, b)
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, abSubAt)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, sub, adTime)
	if err != nil {
		t.Fatal(err)
	}
	grown, err := fkReadCertificate(abMerge(t, k.Certificate(), bound))
	if err != nil {
		t.Fatal(err)
	}
	charge := openpgp.SnapshotHashed(grown) - openpgp.SnapshotHashed(k)
	for over, want := range map[int64]error{0: nil, 1: openpgp.ErrAdoptionLimit} {
		near := fkRead(t, b.plain)
		openpgp.SetSnapshotHashed(near, openpgp.MaxForeignHashedBytes-charge+over)
		i, err := openpgp.NewAdoptedIssuer(near, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, i, sub, adTime); !errors.Is(err, want) {
			t.Errorf("%d bytes over the budget of hashing: %v, want %v", over, err, want)
		}
	}
}

// A plan asks for the room before anything is signed: the answer is that of the binding, and the self-signatures of an extension count beside it.
func TestPlanAdoptedEncryptionSubkeyRefusesWhatTheBindingDoes(t *testing.T) {
	b := fkNamed(t, "ed25519")
	k, a := fkAdopted(t, b)
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, abSubAt)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, sub, adTime)
	if err != nil {
		t.Fatal(err)
	}
	grown, err := fkReadCertificate(abMerge(t, k.Certificate(), bound))
	if err != nil {
		t.Fatal(err)
	}
	charge := openpgp.SnapshotHashed(grown) - openpgp.SnapshotHashed(k)
	for over, want := range map[int64]error{0: nil, 1: openpgp.ErrAdoptionLimit} {
		near := fkRead(t, b.plain)
		openpgp.SetSnapshotHashed(near, openpgp.MaxForeignHashedBytes-charge+over)
		if err := openpgp.PlanAdoptedEncryptionSubkey(near, sub, adTime, 0); !errors.Is(err, want) {
			t.Errorf("%d bytes over the budget of hashing: %v, want %v", over, err, want)
		}
		if err := openpgp.PlanAdoptedEncryptionSubkey(near, sub, adTime, 1); !errors.Is(err, openpgp.ErrAdoptionLimit) {
			t.Errorf("with an extension: %v", err)
		}
	}
	if err := openpgp.PlanAdoptedEncryptionSubkey(fkRead(t, b.plain), sub, adTime, 3); err != nil {
		t.Errorf("a key with room: %v", err)
	}
	// the subkey that the certificate has already, and a time before the subkey was made
	if err := openpgp.PlanAdoptedEncryptionSubkey(grown, sub, adTime.Add(time.Hour), 0); !errors.Is(err, openpgp.ErrRequest) {
		t.Errorf("a subkey that is there: %v", err)
	}
	if err := openpgp.PlanAdoptedEncryptionSubkey(fkRead(t, b.plain), sub, abSubAt.Add(-time.Hour), 0); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("a time before the subkey: %v", err)
	}
}

// A certificate with the most subkeys that the reader takes has no room for one more, and one with one less has it.
func TestPlanAdoptedEncryptionSubkeyOfAFullCertificate(t *testing.T) {
	k, a := fkAdopted(t, fkNamed(t, "ed25519"))
	newSub := func() *openpgp.EncryptionSubkey {
		scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sub, err := openpgp.NewEncryptionSubkey(scalar, abSubAt)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	have := 0
	for _, s := range k.Subkeys {
		if s.InCertificate {
			have++
		}
	}
	var made []*openpgp.AdoptedBinding
	for len(made) < openpgp.MaxForeignSubkeys-have {
		b, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, newSub(), adTime)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, b)
	}
	for n, want := range map[int]error{len(made) - 1: nil, len(made): openpgp.ErrAdoptionLimit} {
		grown, err := fkReadCertificate(abMerge(t, k.Certificate(), made[:n]...))
		if err != nil {
			t.Fatal(err)
		}
		if err := openpgp.PlanAdoptedEncryptionSubkey(grown, newSub(), adTime.Add(time.Hour), 0); !errors.Is(err, want) {
			t.Errorf("%d more subkeys: %v, want %v", n, err, want)
		}
	}
}

// packetsOfBlock decodes the armour of a secret block.
func packetsOfBlock(t testing.TB, block []byte) []byte {
	t.Helper()
	text := string(block)
	// The type is apart from the dashes, so that the check of public content does not take this for a key.
	const typ = "PGP PRIVATE KEY BLOCK"
	const head, end = "-----BEGIN " + typ + "-----\n\n", "-----END " + typ + "-----\n"
	if !strings.HasPrefix(text, head) || !strings.HasSuffix(text, end) {
		t.Fatal("not one private key block")
	}
	lines := strings.Split(strings.TrimSuffix(strings.TrimPrefix(text, head), end), "\n")
	raw, err := base64.StdEncoding.DecodeString(strings.Join(lines[:len(lines)-2], ""))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// blockOf writes packets as the armour block is written.
func blockOf(packets []byte) []byte { return openpgp.ArmourPrivate(packets) }

func TestTheSecretBlockHoldsTheFivePacketsAndReadsBack(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		now := nowSec()
		e := encMake(t, b, now.Add(-3*time.Hour), now.Add(-2*time.Hour))
		block, err := openpgp.EncryptionSecretBlock(e.cert, fkDigest(e.cert), e.scalar)
		if err != nil {
			t.Fatal(err)
		}
		packets := splitPackets(t, packetsOfBlock(t, block))
		var tags []byte
		for _, p := range packets {
			tags = append(tags, p.Tag)
		}
		if !bytes.Equal(tags, []byte{5, 13, 2, 7, 2}) {
			t.Fatalf("tags %v", tags)
		}
		public := splitPackets(t, e.cert)[0].Body
		if !bytes.Equal(packets[0].Body, append(bytes.Clone(public), 255, 0, 101, 0, 'G', 'N', 'U', 1)) {
			t.Error("the primary is not the public part and the dummy stub: it may hold a secret")
		}
		if !bytes.Equal(packets[4].Raw, e.binding.Packets()[len(e.sub.Packet()):]) {
			t.Error("the binding is not the one of the certificate")
		}
		scalar, sub, primary, err := openpgp.ParseEncryptionSecretBlock(block)
		if err != nil || !bytes.Equal(scalar, e.scalar) || sub.Fingerprint() != e.sub.Fingerprint() || primary != e.primary {
			t.Fatalf("read back: %v", err)
		}

		// The second reader: go-crypto encrypts to the certificate and decrypts with the block.
		var sealed bytes.Buffer
		cfg := &gpacket.Config{Time: func() time.Time { return now }}
		w, err := pgp.Encrypt(&sealed, []*pgp.Entity{goCryptoEntity(t, e.cert)}, nil, nil, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(message); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		ring, err := pgp.ReadArmoredKeyRing(bytes.NewReader(block))
		if err != nil {
			t.Fatalf("go-crypto reads no key of the block: %v", err)
		}
		md, err := pgp.ReadMessage(&sealed, ring, nil, cfg)
		if err != nil {
			t.Fatalf("go-crypto does not decrypt with the block: %v", err)
		}
		if plain, err := io.ReadAll(md.UnverifiedBody); err != nil || !bytes.Equal(plain, message) {
			t.Errorf("decrypted %q, %v", plain, err)
		}
	})
}

func TestEncryptionSecretBlockRefuses(t *testing.T) {
	b := fkNamed(t, "ed25519")
	e := encMake(t, b, adTime, adTime.Add(time.Hour))
	other, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unclamped := bytes.Clone(e.scalar)
	unclamped[0] |= 1

	k, a := encIssuer(t, b, e.cert)
	planned, err := openpgp.PlanSubkeyRevocation(k, adTime.Add(2*time.Hour), e.sub.Fingerprint(), openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, planned)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := openpgp.MergeLoose(e.cert, fkDigest(e.cert), rev)
	if err != nil {
		t.Fatal(err)
	}

	for what, c := range map[string]struct {
		cert, digestOf, scalar []byte
		kind                   error
	}{
		"a scalar that is not clamped":       {e.cert, e.cert, unclamped, openpgp.ErrParams},
		"no scalar":                          {e.cert, e.cert, nil, openpgp.ErrParams},
		"the scalar of another key":          {e.cert, e.cert, other, openpgp.ErrParams},
		"the certificate without the subkey": {e.before, e.before, e.scalar, openpgp.ErrParams},
		"a revoked subkey":                   {revoked, revoked, e.scalar, openpgp.ErrParams},
		"another digest":                     {e.cert, e.before, e.scalar, openpgp.ErrAdoptedCertificate},
	} {
		out, err := openpgp.EncryptionSecretBlock(c.cert, fkDigest(c.digestOf), c.scalar)
		if !errors.Is(err, c.kind) || out != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		noScalar(t, what, err.Error(), e.scalar)
	}
	sub := e.sub
	for what, c := range map[string]struct {
		digestOf []byte
		sub      *openpgp.EncryptionSubkey
		kind     error
	}{
		"the size with no subkey":         {e.before, nil, openpgp.ErrParams},
		"the size with an empty subkey":   {e.before, &openpgp.EncryptionSubkey{}, openpgp.ErrParams},
		"the size against another digest": {e.cert, sub, openpgp.ErrAdoptedCertificate},
	} {
		if n, err := openpgp.EncryptionSecretBlockMaxLen(e.before, fkDigest(c.digestOf), c.sub); !errors.Is(err, c.kind) || n != 0 {
			t.Errorf("%s: %d, %v", what, n, err)
		}
	}
}

func TestParseEncryptionSecretBlockRefuses(t *testing.T) {
	b := fkNamed(t, "ed25519")
	e := encMake(t, b, adTime, adTime.Add(time.Hour))
	block, err := openpgp.EncryptionSecretBlock(e.cert, fkDigest(e.cert), e.scalar)
	if err != nil {
		t.Fatal(err)
	}
	good := splitPackets(t, packetsOfBlock(t, block))
	if _, _, _, err := openpgp.ParseEncryptionSecretBlock(blockOf(packetsOfBlock(t, block))); err != nil {
		t.Fatalf("the control: %v", err)
	}
	// with returns the block with the body of packet i changed.
	with := func(i int, change func([]byte) []byte) []byte {
		var out []byte
		for j, p := range good {
			body := bytes.Clone(p.Body)
			if j == i {
				body = change(body)
			}
			out = append(out, wrap(p.Tag, body)...)
		}
		return blockOf(out)
	}
	flip := func(at int) func([]byte) []byte {
		return func(b []byte) []byte {
			b[(at+len(b))%len(b)] ^= 1
			return b
		}
	}
	// secret sets the number of the secret subkey and its checksum.
	secret := func(change func(number []byte)) func([]byte) []byte {
		return func(b []byte) []byte {
			number := b[57 : len(b)-2]
			change(number)
			var sum uint16
			for _, c := range number {
				sum += uint16(c)
			}
			binary.BigEndian.PutUint16(b[len(b)-2:], sum)
			return b
		}
	}
	another := func(number []byte) { number[10] ^= 1 }
	// bit 0 of the scalar is in the last byte of the big-endian number
	unclamped := func(number []byte) { number[len(number)-1] |= 1 }

	all := packetsOfBlock(t, block)
	for what, c := range map[string][]byte{
		"nothing":                             nil,
		"the packets with no armour":          all,
		"a public key block":                  []byte(strings.ReplaceAll(string(block), "PRIVATE", "PUBLIC")),
		"a sixth packet":                      blockOf(append(bytes.Clone(all), good[4].Raw...)),
		"no binding":                          blockOf(all[:len(all)-len(good[4].Raw)]),
		"a stub of a card":                    with(0, flip(-1)),
		"another primary":                     with(0, flip(20)),
		"another user ID":                     with(1, flip(0)),
		"a changed self-signature":            with(2, flip(-1)),
		"a protected secret":                  with(3, func(b []byte) []byte { b[56] = 254; return b }),
		"a wrong checksum":                    with(3, flip(-1)),
		"the scalar of another key":           with(3, secret(another)),
		"a scalar that is not clamped":        with(3, secret(unclamped)),
		"another creation time of the subkey": with(3, flip(4)),
		"a changed binding":                   with(4, flip(-1)),
	} {
		scalar, sub, primary, err := openpgp.ParseEncryptionSecretBlock(c)
		if !errors.Is(err, openpgp.ErrEncryptionSecret) || scalar != nil || sub != nil || primary != "" {
			t.Errorf("%s: %v", what, err)
			continue
		}
		noScalar(t, what, err.Error(), e.scalar, block, c)
	}
}
