//go:build linux || darwin

package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// cmCount counts the signatures of all keys of the kit.
func cmCount(k *cmKit) *int {
	count := new(int)
	for key, s := range k.keys {
		k.keys[key] = cmFault{Signer: s, count: count}
	}
	return count
}

// Every refusal of what can be seen before a key is asked: no signer is asked for.
func TestCompanyRefusesBeforeAKeyIsAsked(t *testing.T) {
	a, b := CompanyKey{"A", port.PurposeX509Root}, CompanyKey{"B", port.PurposeX509Root}
	wrongCurve := func(purpose string) func(*testing.T, *cmKit) {
		return func(t *testing.T, k *cmKit) {
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key := CompanyKey{"B", purpose}
			k.keys[key], k.in.Attested[key] = other, cmSPKI(t, other)
			if purpose == port.PurposeBackupRecovery {
				k.in.Recovery["B"] = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: k.in.Attested[key]})
			}
		}
	}
	for name, c := range map[string]struct {
		change func(*testing.T, *cmKit)
		want   string
	}{
		"labels out of order": {func(_ *testing.T, k *cmKit) { k.in.Labels = [2]string{"B", "A"} }, "not in order"},
		"one label twice":     {func(_ *testing.T, k *cmKit) { k.in.Labels = [2]string{"A", "A"} }, "not in order"},
		"no signer":           {func(_ *testing.T, k *cmKit) { k.in.Signer = nil }, "not whole"},
		"a time with a fraction": {func(_ *testing.T, k *cmKit) { k.in.Time = k.in.Time.Add(time.Millisecond) },
			"not in whole seconds"},
		"a bad serial": {func(_ *testing.T, k *cmKit) { k.in.Serials["B"] = big.NewInt(0) }, "serial of the certificate B"},
		"equal serials": {func(_ *testing.T, k *cmKit) { k.in.Serials["B"] = new(big.Int).Set(k.in.Serials["A"]) },
			"have one serial"},
		"an X.509 key on P-256":   {wrongCurve(port.PurposeX509Root), "not on the curve P-384"},
		"an OpenPGP key on P-256": {wrongCurve(port.PurposeOpenPGPPrimary), "not on the curve P-384"},
		"a recovery key on P-256": {wrongCurve(port.PurposeBackupRecovery), "not on the curve P-384"},
		"swapped recovery files": {func(_ *testing.T, k *cmKit) {
			k.in.Recovery["A"], k.in.Recovery["B"] = k.in.Recovery["B"], k.in.Recovery["A"]
		}, "recovery file of the key A"},
		"the second recovery file is of another key": {func(_ *testing.T, k *cmKit) { k.in.Recovery["B"] = k.in.Recovery["A"] },
			"recovery file of the key B"},
		"a recovery file that does not read": {func(_ *testing.T, k *cmKit) { k.in.Recovery["B"] = []byte("no file") },
			"recovery file of the key B"},
		"one X.509 key twice": {func(_ *testing.T, k *cmKit) { k.in.Attested[b] = k.in.Attested[a] }, "one key is given twice"},
	} {
		t.Run(name, func(t *testing.T) {
			k := cmNew(t, true, true)
			c.change(t, k)
			k.refused(t, c.want)
			if len(k.asked) != 0 || len(k.done) != 0 {
				t.Error("a key was asked", k.asked, k.done)
			}
		})
	}
}

// cmPackets cuts a file of packets with new headers and short lengths into its packets, headers included.
func cmPackets(t *testing.T, file []byte) (out [][]byte) {
	t.Helper()
	for len(file) > 0 {
		start, n := 2, int(file[1])
		if n >= 192 {
			start, n = 3, (n-192)<<8+int(file[2])+192
		}
		out, file = append(out, file[:start+n]), file[start+n:]
	}
	return out
}

func cmUnbase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The digest that After gets of each signature is that of the signature in the files that are given out.
func TestCompanyAfterGetsTheDigestOfEachSignatureInTheFiles(t *testing.T) {
	k := cmNew(t, true, false)
	got := map[int]string{}
	k.in.After = func(s CompanySignature, sha string) error {
		got[s.N] = sha
		return nil
	}
	made := k.make(t)

	keyring := cmPackets(t, cmFile(t, made.Files, "keyring.gpg"))
	bundle := cmFile(t, made.Files, "ca-bundle.pem")
	var list struct {
		Signatures []struct{ Signature string }
	}
	if err := json.Unmarshal(cmFile(t, made.Files, "root-list.jws"), &list); err != nil || len(list.Signatures) != 1 {
		t.Fatal(err)
	}
	var want []string
	for i, l := range cmLabels {
		pub := k.keys[CompanyKey{l, port.PurposeOpenPGPPrimary}].Public().(*ecdsa.PublicKey)
		print, err := openpgp.Fingerprint(pub, k.in.Time)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, digestHex(keyring[3*i+2]))
		for _, word := range []string{"compromised", "superseded"} {
			block, err := armor.Decode(bytes.NewReader(cmFile(t, made.Outside, print+"."+word+".asc")))
			if err != nil {
				t.Fatal(err)
			}
			pkt, err := io.ReadAll(block.Body)
			if err != nil {
				t.Fatal(err)
			}
			want = append(want, digestHex(pkt))
		}
		var der *pem.Block
		if der, bundle = pem.Decode(bundle); der == nil {
			t.Fatal("no certificate")
		}
		cert, err := x509.ParseCertificate(der.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, digestHex(cert.Signature))
		pin := digestHex(k.in.Attested[CompanyKey{l, port.PurposeX509Root}])
		removal := string(cmFile(t, made.Outside, pin+".removal.jws"))
		want = append(want, digestHex(cmUnbase64(t, removal[strings.LastIndexByte(removal, '.')+1:])))
	}
	want = append(want, digestHex(cmUnbase64(t, list.Signatures[0].Signature)))
	if len(want) != 11 || len(got) != 11 {
		t.Fatal(len(want), len(got))
	}
	for i := range want {
		if got[i+1] != want[i] {
			t.Error("signature", i+1, "has another digest")
		}
	}
}

// Before is called while the key has not signed yet, and a stop in it leaves the signature unmade.
func TestCompanyBeforeIsCalledBeforeTheKeySigns(t *testing.T) {
	stop := errors.New("stop here")
	for at := 1; at <= 11; at++ {
		k := cmNew(t, true, false)
		count := cmCount(k)
		k.in.Before = func(s CompanySignature) error {
			if *count != s.N-1 {
				t.Errorf("before %d the keys signed %d times", s.N, *count)
			}
			if s.N == at {
				return stop
			}
			return nil
		}
		made, err := MakeCompany(context.Background(), k.in)
		if made != nil || !errors.Is(err, stop) || *count != at-1 {
			t.Errorf("stop before %d: made %v, error %v, %d signed", at, made != nil, err, *count)
		}
	}
}

// An error of After stops the run, at the last signature too.
func TestCompanyAnErrorOfAfterStops(t *testing.T) {
	stop := errors.New("stop here")
	for at := 1; at <= 11; at++ {
		k := cmNew(t, true, false)
		count := cmCount(k)
		k.in.After = func(s CompanySignature, _ string) error {
			if s.N == at {
				return stop
			}
			return nil
		}
		made, err := MakeCompany(context.Background(), k.in)
		if made != nil || !errors.Is(err, stop) || *count != at {
			t.Errorf("after %d: made %v, error %v, %d signed", at, made != nil, err, *count)
		}
	}
}

// A context that is cancelled stops before the next signature.
func TestCompanyACancelledContextStops(t *testing.T) {
	for at := 0; at <= 10; at++ {
		k := cmNew(t, true, false)
		count := cmCount(k)
		ctx, cancel := context.WithCancel(context.Background())
		k.in.After = func(s CompanySignature, _ string) error {
			if s.N == at {
				cancel()
			}
			return nil
		}
		if at == 0 {
			cancel()
		}
		made, err := MakeCompany(ctx, k.in)
		if made != nil || !errors.Is(err, context.Canceled) || *count != at || (at == 0 && len(k.asked) != 0) {
			t.Errorf("cancelled after %d: made %v, error %v, %d signed", at, made != nil, err, *count)
		}
		cancel()
	}
}

func TestCompanyJudgeRefusesAnExtraFileAndAPathTwice(t *testing.T) {
	k := cmNew(t, true, true)
	made := k.make(t)
	extra := CompanyFile{Path: "extra", Data: []byte("x")}
	for name, change := range map[string]func(*CompanyMade){
		"an extra file":       func(m *CompanyMade) { m.Files = append(m.Files, extra) },
		"an extra file apart": func(m *CompanyMade) { m.Outside = append(m.Outside, extra) },
		"a path twice":        func(m *CompanyMade) { m.Files = append(m.Files, m.Files[0]) },
		"a path twice apart":  func(m *CompanyMade) { m.Outside = append(m.Outside, m.Outside[0]) },
	} {
		changed := *made
		changed.Files, changed.Outside = slices.Clone(made.Files), slices.Clone(made.Outside)
		change(&changed)
		if err := judgeCompany(k.in, &changed); err == nil || !strings.Contains(err.Error(), "are not those of a birth") {
			t.Error(name, err)
		}
	}
}

// A revocation file of a test root says TEST ONLY in its armour, and that of a real root has no header. The judge
// holds both (docs/reference/revocation-material.md, "The armoured form").
func TestCompanyRevocationFilesCarryTheTestMark(t *testing.T) {
	const begin, header = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "Comment: TEST ONLY\n"
	for _, test := range []bool{true, false} {
		k := cmNew(t, test, false)
		made := k.make(t)
		seen := 0
		for i, f := range made.Outside {
			if !strings.HasSuffix(f.Path, ".asc") {
				continue
			}
			seen++
			want, other := begin+"\n", begin+header+"\n"
			if test {
				want, other = other, want
			}
			body, ok := bytes.CutPrefix(f.Data, []byte(want))
			if !ok {
				t.Fatalf("test=%v: %q", test, f.Data)
			}
			made.Outside[i].Data = append([]byte(other), body...)
			if err := judgeCompany(k.in, made); err == nil || !strings.Contains(err.Error(), "the one armoured form") {
				t.Error("test", test, err)
			}
			made.Outside[i].Data = f.Data
		}
		if seen != 4 {
			t.Fatal(seen)
		}
	}
}

// cmKeyring is a keyring of the two primaries, made by go-crypto with a self-signature that change may alter.
func cmKeyring(t *testing.T, k *cmKit, change func(*packet.Signature)) (keyring []byte, keys []*judgedKey) {
	t.Helper()
	var buf bytes.Buffer
	life := uint32(k.in.Time.AddDate(3, 0, 0).Unix() - k.in.Time.Unix())
	config := &packet.Config{Time: func() time.Time { return k.in.Time }}
	for _, l := range cmLabels {
		uid, err := openpgp.UserID(k.in.Name, l, k.in.Address, true)
		if err != nil {
			t.Fatal(err)
		}
		// The public key packet of ritueel's primary, read by go-crypto, with the key as its signer.
		signer := k.keys[CompanyKey{l, port.PurposeOpenPGPPrimary}]
		cert, err := openpgp.NewPrimary(nil, openpgp.PrimaryParams{Key: signer, CreationTime: k.in.Time, CeremonyTime: k.in.Time,
			ExpiresAt: k.in.Time.AddDate(3, 0, 0), UserID: uid})
		if err != nil {
			t.Fatal(err)
		}
		p, err := packet.Read(bytes.NewReader(cert))
		public, ok := p.(*packet.PublicKey)
		if err != nil || !ok {
			t.Fatal(err)
		}
		priv := &packet.PrivateKey{PublicKey: *public, PrivateKey: signer}
		sig := &packet.Signature{
			Version: 4, SigType: packet.SigTypePositiveCert, PubKeyAlgo: packet.PubKeyAlgoECDSA, Hash: crypto.SHA384,
			CreationTime: k.in.Time, KeyLifetimeSecs: &life, IssuerKeyId: &priv.KeyId, FlagsValid: true, FlagCertify: true,
		}
		change(sig)
		if err := sig.SignUserId(uid, &priv.PublicKey, priv, config); err != nil {
			t.Fatal(err)
		}
		for _, p := range []interface{ Serialize(io.Writer) error }{&priv.PublicKey, &packet.UserId{Id: uid}, sig} {
			if err := p.Serialize(&buf); err != nil {
				t.Fatal(err)
			}
		}
		keys = append(keys, &judgedKey{label: l, userID: uid})
	}
	return buf.Bytes(), keys
}

// The second library alone holds the flags, the hash and the type of each self-signature.
func TestCompanySecondLibraryHoldsTheSelfSignature(t *testing.T) {
	k := cmNew(t, true, false)
	const flags, form = "not for certification only", "not a positive certification with SHA-384"
	for name, c := range map[string]struct {
		change func(*packet.Signature)
		want   string
	}{
		"as the records say":      {func(*packet.Signature) {}, ""},
		"it signs too":            {func(s *packet.Signature) { s.FlagSign = true }, flags},
		"it does not certify":     {func(s *packet.Signature) { s.FlagCertify = false }, flags},
		"no flags":                {func(s *packet.Signature) { s.FlagsValid = false }, flags},
		"it encrypts mail":        {func(s *packet.Signature) { s.FlagEncryptCommunications = true }, flags},
		"it encrypts storage":     {func(s *packet.Signature) { s.FlagEncryptStorage = true }, flags},
		"it authenticates":        {func(s *packet.Signature) { s.FlagAuthenticate = true }, flags},
		"a split key":             {func(s *packet.Signature) { s.FlagSplitKey = true }, flags},
		"a group key":             {func(s *packet.Signature) { s.FlagGroupKey = true }, flags},
		"SHA-512":                 {func(s *packet.Signature) { s.Hash = crypto.SHA512 }, form},
		"a generic certification": {func(s *packet.Signature) { s.SigType = packet.SigTypeGenericCert }, form},
	} {
		keyring, keys := cmKeyring(t, k, c.change)
		err := judgeBySecondLibrary(k.in, keyring, keys)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Error(name, err)
		}
	}
}

// The ceremony time may be in any zone, and on 29 February: the files hold the instant, and the 36 months are counted
// in UTC and clamped to 28 February.
func TestCompanyCeremonyTimeInAnotherZoneAndOn29February(t *testing.T) {
	east := time.FixedZone("east", 5*3600+1800)
	for name, c := range map[string]struct{ at, end time.Time }{
		"another zone": {time.Date(2027, 1, 1, 2, 0, 0, 0, east), time.Date(2029, 12, 31, 20, 30, 0, 0, time.UTC)},
		"29 February":  {time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC), time.Date(2031, 2, 28, 10, 0, 0, 0, time.UTC)},
		"29 February in UTC, 1 March in the zone": {time.Date(2028, 3, 1, 2, 0, 0, 0, east),
			time.Date(2031, 2, 28, 20, 30, 0, 0, time.UTC)},
	} {
		k := cmNew(t, true, false)
		k.in.Time = c.at
		made := k.make(t)
		block, _ := pem.Decode(cmFile(t, made.Files, "ca-bundle.pem")[len("# trust-sequence: 1\n"):])
		if block == nil {
			t.Fatal(name, "no certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(name, err)
		}
		if !cert.NotBefore.Equal(c.at) || !cert.NotAfter.Equal(c.end) {
			t.Error(name, cert.NotBefore, cert.NotAfter)
		}
		if err := verifier.OpenSSLVerify(t, block.Bytes, block.Bytes, c.at); err != nil {
			t.Error(name, err)
		}
		signedAt := `"signed_at":"` + c.at.UTC().Format(time.RFC3339) + `"`
		if !bytes.Contains(cmFile(t, made.Files, "root-list.json"), []byte(signedAt)) {
			t.Error(name, "the list has another time")
		}
	}
}
