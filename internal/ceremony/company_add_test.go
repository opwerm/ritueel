//go:build linux || darwin

package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/verifier"
)

// caKit is the input of a ceremony that adds the key C to the set of a cmKit.
type caKit struct {
	birth *cmKit
	keys  map[CompanyKey]crypto.Signer
	in    CompanyAddIn
	asked []CompanyKey
	done  []CompanySignature
}

func caSet(t *testing.T, made *CompanyMade) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range made.Files {
		if name, ok := strings.CutPrefix(f.Path, made.SetDir+"/"); ok {
			out[name] = f.Data
		}
	}
	return out
}

func caNew(t *testing.T, voucher string, test, recovery bool) *caKit {
	t.Helper()
	k := &caKit{birth: cmNew(t, test, false), keys: map[CompanyKey]crypto.Signer{}}
	first := k.birth.make(t)
	maps.Copy(k.keys, k.birth.keys)
	born := k.birth.in
	k.in = CompanyAddIn{
		Name: born.Name, Address: born.Address, Test: born.Test, Time: born.Time.AddDate(0, 7, 0), Sequence: 2,
		LastRecordSHA256: digestHex([]byte("the record of the birth")),
		Previous:         caSet(t, first),
		Earlier:          []history.RootList{crHistory(t, first.SetDir[len("trust/"):], cmFile(t, first.Files, "root-list.json"))},
		Label:            "C", Voucher: voucher,
		Serial: new(big.Int).Lsh(big.NewInt(77), 100), CrossSerial: new(big.Int).Lsh(big.NewInt(78), 100),
		Attested: map[CompanyKey][]byte{},
	}
	for _, p := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
		key := cmKey(t)
		k.keys[CompanyKey{"C", p}], k.in.Attested[CompanyKey{"C", p}] = key, cmSPKI(t, key)
	}
	if recovery {
		der := cmSPKI(t, cmKey(t))
		k.in.Attested[CompanyKey{"C", port.PurposeBackupRecovery}] = der
		k.in.Recovery = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	k.in.Signer = func(_ context.Context, key CompanyKey) (crypto.Signer, error) {
		k.asked = append(k.asked, key)
		return k.keys[key], nil
	}
	k.in.After = func(s CompanySignature, sha string) error {
		if len(sha) != 64 {
			return errors.New("no digest")
		}
		k.done = append(k.done, s)
		return nil
	}
	return k
}

func (k *caKit) make(t *testing.T) *CompanyMade {
	t.Helper()
	made, err := AddCompanyKey(context.Background(), k.in)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func (k *caKit) plan() []CompanySignature {
	return PlanCompanyAddSignatures(k.in.CertificateOnly, []string{"A", "B"}, k.in.Label, k.in.Voucher, k.in.Sequence)
}

func TestCompanyAddPlanListsTheSignatures(t *testing.T) {
	var got []string
	for _, s := range PlanCompanyAddSignatures(false, []string{"A", "B"}, "C", "B", 2) {
		got = append(got, fmt.Sprintf("%d %s %s %s %s %s", s.N, s.Label, s.Purpose, s.Kind, s.Reason, s.File))
	}
	want := []string{
		"1 C openpgp-primary primary-self-signature  trust/2-*/keyring.gpg",
		"2 C openpgp-primary primary-revocation compromised <fingerprint of C>.compromised.asc",
		"3 C openpgp-primary primary-revocation superseded <fingerprint of C>.superseded.asc",
		"4 C x509-root root-certificate  trust/2-*/ca-bundle.pem",
		"5 C x509-root root-removal  <pin of C>.removal.jws",
		"6 B openpgp-primary openpgp-vouch  trust/2-*/vouches/openpgp-C-by-B.pgp",
		"7 B x509-root cross-certificate  trust/2-*/vouches/x509-C-by-B.pem",
		"8 B x509-root crl  trust/2-*/crl-B.pem",
		"9 A x509-root root-list  trust/2-*/root-list.jws",
		"10 B x509-root root-list  trust/2-*/root-list.jws",
		"11 C x509-root root-list  trust/2-*/root-list.jws",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("plan:\n%s", strings.Join(got, "\n"))
	}
}

// The old keys lose nothing: their certificates and primaries stand byte for byte in the new files, their entries are
// in the new list, and nothing is removed.
func TestCompanyAddKeepsEveryOldKeyAsItWas(t *testing.T) {
	for _, c := range []struct {
		voucher        string
		test, recovery bool
	}{{"A", true, false}, {"B", true, true}, {"A", false, true}} {
		k := caNew(t, c.voucher, c.test, c.recovery)
		made := k.make(t)
		if !slices.Equal(k.done, k.plan()) || len(k.done) != 11 {
			t.Fatal("not the signatures of the plan", k.done)
		}
		wantFiles := 7
		if c.recovery {
			wantFiles++
		}
		if len(made.Files) != wantFiles || len(made.Outside) != 3 || !strings.HasPrefix(made.SetDir, "trust/2-") {
			t.Fatal(made.SetDir, len(made.Files), len(made.Outside))
		}
		was, now := crBlocks(t, k.in.Previous["ca-bundle.pem"]), crBlocks(t, cmFile(t, made.Files, "ca-bundle.pem"))
		if len(was) != 2 || len(now) != 3 || !bytes.Equal(was[0], now[0]) || !bytes.Equal(was[1], now[1]) {
			t.Fatal("an old certificate is changed")
		}
		if !bytes.HasPrefix(cmFile(t, made.Files, "keyring.gpg"), k.in.Previous["keyring.gpg"]) {
			t.Fatal("an old primary is changed")
		}
		old, err := rootlist.ParseList(k.in.Previous["root-list.json"])
		if err != nil {
			t.Fatal(err)
		}
		list, err := rootlist.ParseList(cmFile(t, made.Files, "root-list.json"))
		if err != nil || len(list.Removals) != 0 || len(list.Roots) != 3 || !slices.Equal(list.Roots[:2], old.Roots) || list.Roots[2].Label != "C" {
			t.Fatal(list, err)
		}
		// A vouch is no trust anchor: it is in no CA bundle and in no keyring.
		cross, _ := pem.Decode(cmFile(t, made.Files, "x509-C-by-"+c.voucher+".pem"))
		if cross == nil || slices.ContainsFunc(now, func(der []byte) bool { return bytes.Equal(der, cross.Bytes) }) {
			t.Fatal("the cross-certificate is not a file of its own")
		}
	}
}

// caHost asks a host that knows only the previous list about the files.
func caHost(t *testing.T, k *caKit, listJSON, listJWS []byte) rootlist.Verdict {
	t.Helper()
	held, err := rootlist.ParseHeld(k.in.Previous["root-list.json"])
	if err != nil {
		t.Fatal(err)
	}
	return rootlist.Verify(rootlist.Signed{JSON: listJSON, JWS: listJWS}, rootlist.HeldTrust(held), k.in.Time.Add(time.Hour))
}

// caWithout is root-list.jws without the signature at the place i.
func caWithout(t *testing.T, listJWS []byte, i int) []byte {
	t.Helper()
	var g struct {
		Signatures []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(listJWS, &g); err != nil {
		t.Fatal(err)
	}
	g.Signatures = slices.Delete(g.Signatures, i, i+1)
	out, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A host that holds the old list takes the new one, and takes no list that one of the three keys did not sign: so the
// new key is trusted nowhere before the last signature.
func TestCompanyAddAHostWithTheOldListTakesOnlyTheWholeList(t *testing.T) {
	k := caNew(t, "A", true, false)
	made := k.make(t)
	listJSON, listJWS := cmFile(t, made.Files, "root-list.json"), cmFile(t, made.Files, "root-list.jws")
	if v := caHost(t, k, listJSON, listJWS); !v.Accepted || v.Again || v.Wayback || len(v.List.Roots) != 3 {
		t.Fatal(v)
	}
	for i, l := range []string{"A", "B", "C"} {
		part := caWithout(t, listJWS, i)
		if v := caHost(t, k, listJSON, part); v.Accepted {
			t.Error("a host takes the list without the signature of", l)
		}
		files := caChanged(made, "root-list.jws", part)
		if err := judgeCompanyAdd(k.in, files); err == nil {
			t.Error("the judge takes the list without the signature of", l)
		}
	}
	// Only the old keys on the list and the new key's signature: a stranger adds itself to nothing.
	if v := caHost(t, k, k.in.Previous["root-list.json"], listJWS); v.Accepted {
		t.Error("the signatures of the new list are taken for the old one")
	}
}

// OpenSSL builds a path from a server certificate under the new root to the old root, through the cross-certificate,
// and checks both CRL and roots.
func TestCompanyAddOpenSSLFollowsTheVouch(t *testing.T) {
	for _, voucher := range []string{"A", "B"} {
		k := caNew(t, voucher, true, false)
		made := k.make(t)
		blocks := crBlocks(t, cmFile(t, made.Files, "ca-bundle.pem"))
		old, added := blocks[strings.Index("AB", voucher)], blocks[2]
		crossPEM := cmFile(t, made.Files, "x509-C-by-"+voucher+".pem")
		cross, _ := pem.Decode(crossPEM)
		at := k.in.Time.AddDate(0, 6, 0)
		if err := verifier.OpenSSLVerify(t, added, added, at); err != nil {
			t.Fatal(err)
		}
		if err := verifier.OpenSSLVerify(t, old, cross.Bytes, at); err != nil {
			t.Fatal(err)
		}
		parent, err := x509.ParseCertificate(added)
		if err != nil {
			t.Fatal(err)
		}
		server := cmKey(t)
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(91), Subject: pkix.Name{CommonName: "server"}, NotBefore: k.in.Time,
			NotAfter: k.in.Time.AddDate(0, 8, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		}, parent, &server.PublicKey, k.keys[CompanyKey{"C", port.PurposeX509Root}])
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		write := func(name string, data []byte) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		block := func(der []byte) []byte {
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		oldFile, leafFile, crossFile := write("old.pem", block(old)), write("leaf.pem", block(leaf)), write("cross.pem", crossPEM)
		crl := write("crl.pem", cmFile(t, made.Files, "crl-"+voucher+".pem"))
		verify := func(args ...string) (string, error) {
			args = append([]string{"verify", "-attime", strconv.FormatInt(at.Unix(), 10), "-x509_strict", "-check_ss_sig",
				"-no-CApath", "-no-CAstore", "-CAfile", oldFile}, args...)
			out, err := exec.Command(verifier.Require(t, "openssl"), args...).CombinedOutput()
			return string(out), err
		}
		if out, err := verify("-untrusted", crossFile, leafFile); err != nil {
			t.Error("the path through the old root:", err, out)
		}
		if out, err := verify(leafFile); err == nil {
			t.Error("the old root is enough without the cross-certificate:", out)
		}
		if out, err := verify("-crl_check", "-CRLfile", crl, crossFile); err != nil {
			t.Error("the CRL of the key that vouches:", err, out)
		}
	}
}

// caChanged is made with the data of the file that ends in suffix changed.
func caChanged(made *CompanyMade, suffix string, data []byte) *CompanyMade {
	out := &CompanyMade{SetDir: made.SetDir}
	for _, f := range made.Files {
		if strings.HasSuffix(f.Path, suffix) {
			f.Data = data
		}
		out.Files = append(out.Files, f)
	}
	for _, f := range made.Outside {
		if strings.HasSuffix(f.Path, suffix) {
			f.Data = data
		}
		out.Outside = append(out.Outside, f)
	}
	return out
}

func TestCompanyAddJudgeRefusesEveryChangedByte(t *testing.T) {
	k := caNew(t, "A", true, true)
	made := k.make(t)
	if err := judgeCompanyAdd(k.in, made); err != nil {
		t.Fatal(err)
	}
	for _, f := range slices.Concat(made.Files, made.Outside) {
		name := f.Path[strings.LastIndex(f.Path, "/")+1:]
		t.Run(name[max(0, len(name)-32):], func(t *testing.T) {
			t.Parallel()
			var accepted []int
			for at := range f.Data {
				data := slices.Clone(f.Data)
				data[at] ^= 1
				if judgeCompanyAdd(k.in, caChanged(made, f.Path, data)) == nil {
					accepted = append(accepted, at)
				}
			}
			for _, data := range [][]byte{append(slices.Clone(f.Data), '\n'), f.Data[:len(f.Data)-1], nil} {
				if judgeCompanyAdd(k.in, caChanged(made, f.Path, data)) == nil {
					accepted = append(accepted, len(data))
				}
			}
			if len(accepted) != 0 {
				t.Errorf("accepted with a change at %v of %d", accepted, len(f.Data))
			}
		})
	}
}

func TestCompanyAddJudgeHoldsTheFilesToTheInput(t *testing.T) {
	k := caNew(t, "A", true, true)
	made := k.make(t)
	other := caNew(t, "A", true, true)
	otherMade := other.make(t)
	for name, change := range map[string]func(*CompanyAddIn){
		"another name":                 func(in *CompanyAddIn) { in.Name = "Other Co" },
		"another address":              func(in *CompanyAddIn) { in.Address = "other@example.com" },
		"another time":                 func(in *CompanyAddIn) { in.Time = in.Time.Add(time.Second) },
		"another serial":               func(in *CompanyAddIn) { in.Serial = big.NewInt(1) },
		"another cross serial":         func(in *CompanyAddIn) { in.CrossSerial = big.NewInt(1) },
		"another key that vouches":     func(in *CompanyAddIn) { in.Voucher = "B" },
		"another label":                func(in *CompanyAddIn) { in.Label = "D" },
		"another sequence":             func(in *CompanyAddIn) { in.Sequence = 3 },
		"another record":               func(in *CompanyAddIn) { in.LastRecordSHA256 = digestHex([]byte("x")) },
		"not a test root":              func(in *CompanyAddIn) { in.Test = false },
		"other new keys":               func(in *CompanyAddIn) { in.Attested = other.in.Attested },
		"no recovery key":              func(in *CompanyAddIn) { in.Recovery = nil },
		"another set before":           func(in *CompanyAddIn) { in.Previous = other.in.Previous },
		"a set before with more in it": func(in *CompanyAddIn) { in.Previous = caSet(t, made) },
	} {
		in := k.in
		change(&in)
		if judgeCompanyAdd(in, made) == nil {
			t.Error(name, "is accepted")
		}
	}
	// One file of another run, and a file too many or too few.
	for _, f := range made.Files {
		suffix := f.Path[len(made.SetDir):]
		if !strings.HasPrefix(f.Path, made.SetDir) {
			suffix = f.Path
		}
		if judgeCompanyAdd(k.in, caChanged(made, suffix, cmFile(t, otherMade.Files, suffix))) == nil {
			t.Error(suffix, "of another run is accepted")
		}
	}
	short, long := *made, *made
	short.Files = made.Files[1:]
	long.Files = append(slices.Clone(made.Files), CompanyFile{Path: made.SetDir + "/crl-B.pem", Data: cmFile(t, made.Files, "crl-A.pem")})
	for name, bad := range map[string]*CompanyMade{"a file too few": &short, "a file too many": &long} {
		if judgeCompanyAdd(k.in, bad) == nil {
			t.Error(name, "is accepted")
		}
	}
}

func TestCompanyAddRefusals(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(t *testing.T, k *caKit)
	}{
		{"a label that a key has", "has already had", func(_ *testing.T, k *caKit) { k.in.Label = "B" }},
		{"a label that a key had once", "has already had", func(_ *testing.T, k *caKit) {
			k.in.Earlier[0].Keys = append(k.in.Earlier[0].Keys, history.RootKey{Label: "C", Pin: digestHex([]byte("x"))})
		}},
		{"no key that vouches", "no key of the label", func(_ *testing.T, k *caKit) { k.in.Voucher = "D" }},
		{"the new key vouches for itself", "no key of the label", func(_ *testing.T, k *caKit) { k.in.Voucher = "C" }},
		{"another name", "changes no subject", func(_ *testing.T, k *caKit) { k.in.Name = "Other Co" }},
		{"a real key beside a test key", "changes no subject", func(_ *testing.T, k *caKit) { k.in.Test = false }},
		{"a number that is not above", "not above", func(_ *testing.T, k *caKit) { k.in.Sequence = 1 }},
		{"a list that has ended", "has ended", func(_ *testing.T, k *caKit) { k.in.Time = k.in.Time.AddDate(1, 1, 0) }},
		{"a time before the list", "before", func(_ *testing.T, k *caKit) { k.in.Time = k.birth.in.Time.Add(-time.Hour) }},
		{"a time with parts of a second", "whole seconds", func(_ *testing.T, k *caKit) { k.in.Time = k.in.Time.Add(1) }},
		{"one serial twice", "one serial", func(_ *testing.T, k *caKit) { k.in.CrossSerial = k.in.Serial }},
		{"the serial of an old certificate", "has already", func(_ *testing.T, k *caKit) { k.in.CrossSerial = k.birth.in.Serials["B"] }},
		{"an old key again", "given twice", func(_ *testing.T, k *caKit) {
			k.in.Attested[CompanyKey{"C", port.PurposeX509Root}] = k.birth.in.Attested[CompanyKey{"A", port.PurposeX509Root}]
		}},
		{"an old primary again", "given twice", func(_ *testing.T, k *caKit) {
			k.in.Attested[CompanyKey{"C", port.PurposeOpenPGPPrimary}] = k.birth.in.Attested[CompanyKey{"B", port.PurposeOpenPGPPrimary}]
		}},
		{"the X.509 key of an earlier list under another label", ReasonRootReturns + ": the new key", func(t *testing.T, k *caKit) {
			*k = *caAfterRenewal(t)
			first := &k.in.Earlier[0]
			first.Keys = append(slices.Clone(first.Keys), history.RootKey{Label: "Z", Pin: digestHex(k.in.Attested[CompanyKey{"C", port.PurposeX509Root}]),
				Fingerprint: strings.Repeat("a", 40)})
		}},
		{"a set before with a CRL that is none", "the CRL of A in the previous trust set cannot be read", func(_ *testing.T, k *caKit) { k.in.Previous["crl-A.pem"] = []byte("x") }},
		{"a set before with a file too few", "four files", func(_ *testing.T, k *caKit) { delete(k.in.Previous, "ca-bundle.pem") }},
		{"the set of a certificate root", "four files", func(_ *testing.T, k *caKit) { delete(k.in.Previous, "keyring.gpg") }},
		{"the set of a root with a GPG half as that of a certificate root", "three files", func(_ *testing.T, k *caKit) { k.in.CertificateOnly, k.in.Address = true, "" }},
		{"a lost history", "from this history", func(_ *testing.T, k *caKit) { k.in.Earlier = nil }},
		{"no digest of the last record", "last record", func(_ *testing.T, k *caKit) { k.in.LastRecordSHA256 = "" }},
		{"the card of another key", "holds another key", func(_ *testing.T, k *caKit) {
			k.keys[CompanyKey{"C", port.PurposeOpenPGPPrimary}] = k.keys[CompanyKey{"A", port.PurposeOpenPGPPrimary}]
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := caNew(t, "A", true, false)
			c.change(t, k)
			made, err := AddCompanyKey(context.Background(), k.in)
			if err == nil || made != nil || !strings.Contains(err.Error(), c.want) || len(k.done) != 0 {
				t.Fatalf("made %v, %d signatures, error %v, want %q", made != nil, len(k.done), err, c.want)
			}
		})
	}
}

// The window names the cards of the keys that sign, and then the new one.
func TestTheWindowNamesTheCardsOfAnAddedRootKey(t *testing.T) {
	got := windowCards(&PlanOut{Plan: &files.Plan{CompanyAdd: &files.CompanyAddPlan{
		Signers: []files.CompanyAddSigner{{Card: "root-a", CardSerial: "101"}, {Card: "root-b", CardSerial: "202"}},
		Key:     files.CompanyKeyPlan{Card: "root-c", Serial: "303"}}}})
	if want := []WindowCard{{"root-a", "101"}, {"root-b", "202"}, {"root-c", "303"}}; !slices.Equal(got, want) {
		t.Errorf("the cards %+v", got)
	}
}

// caOnce is a signer that ends when another key is asked for, as a card does that is taken out for the next one.
type caOnce struct {
	crypto.Signer
	key CompanyKey
	now *CompanyKey
}

func (s caOnce) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if *s.now != s.key {
		return nil, errors.New("test: this card is no longer in")
	}
	return s.Signer.Sign(r, digest, opts)
}

// Only one card is in at a time. A key that signs again after another one is asked for again.
func TestCompanyAddWithOneCardAtATime(t *testing.T) {
	for _, voucher := range []string{"A", "B"} {
		k := caNew(t, voucher, true, true)
		var now CompanyKey
		k.in.Signer = func(_ context.Context, key CompanyKey) (crypto.Signer, error) {
			now = key
			return caOnce{Signer: k.keys[key], key: key, now: &now}, nil
		}
		if _, err := AddCompanyKey(context.Background(), k.in); err != nil {
			t.Errorf("by %s: %v", voucher, err)
		}
	}
}

// CheckCompanyAdd is asked before a plan is made: it takes what stands before a key of the new label is made, and refuses
// what no such key can change.
func TestCheckCompanyAddJudgesTheOldKeysAlone(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(k *caKit)
	}{
		{"what stands", "", func(*caKit) {}},
		{"a label that a key has", "has already had", func(k *caKit) { k.in.Label = "B" }},
		{"no key that vouches", "no key of the label", func(k *caKit) { k.in.Voucher = "D" }},
		{"another name", "changes no subject", func(k *caKit) { k.in.Name = "Other Co" }},
		{"a list that has ended", "has ended", func(k *caKit) { k.in.Time = k.in.Time.AddDate(1, 1, 0) }},
		{"a number that is not above", "not above", func(k *caKit) { k.in.Sequence = 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := caNew(t, "A", true, false)
			k.in.Attested, k.in.Signer = nil, nil
			c.change(k)
			err := CheckCompanyAdd(k.in)
			if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v, want %q", err, c.want)
			}
		})
	}
}

// A fault or a stop at any signature gives nothing out: no list, no vouch, no file for the folder apart.
func TestCompanyAddAFaultAtEachSignatureGivesNothingOut(t *testing.T) {
	for _, how := range []string{"fails", "signs something else", "stops"} {
		for at := 1; at <= 11; at++ {
			k := caNew(t, "B", true, false)
			count := 0
			for key, s := range k.keys {
				if how != "stops" {
					k.keys[key] = cmFault{Signer: s, count: &count, at: at, fail: how == "fails"}
				}
			}
			if how == "stops" {
				k.in.Before = func(s CompanySignature) error {
					if s.N == at {
						return errors.New("stop here")
					}
					return nil
				}
			}
			made, err := AddCompanyKey(context.Background(), k.in)
			if err == nil || made != nil || len(k.done) != at-1 || (how != "stops" && count != at) {
				t.Errorf("%s at %d: made %v, error %v, %d asked, %d counted", how, at, made != nil, err, count, len(k.done))
			}
		}
	}
}

// After a renewal the primary of the key that vouches has two self-signatures, and its certificate is a new one.
func TestCompanyAddAfterARenewalOfTheKeyThatVouches(t *testing.T) {
	k := caAfterRenewal(t)
	made := k.make(t)
	if v := caHost(t, k, cmFile(t, made.Files, "root-list.json"), cmFile(t, made.Files, "root-list.jws")); !v.Accepted {
		t.Fatal(v)
	}
}

// caAfterRenewal is the kit of an adding on the second list, which a renewal of A made.
func caAfterRenewal(t *testing.T) *caKit {
	t.Helper()
	r := crNew(t, "A", true)
	renewed := r.make(t)
	k := caNew(t, "A", true, false)
	for key, s := range r.birth.keys {
		k.keys[key] = s
	}
	list := cmFile(t, renewed.Files, "root-list.json")
	k.in.Previous = caSet(t, renewed)
	k.in.Earlier = append(slices.Clone(r.in.Earlier), crHistory(t, renewed.SetDir[len("trust/"):], list))
	k.in.Sequence, k.in.Time = 3, r.in.Time.AddDate(0, 2, 0)
	return k
}
