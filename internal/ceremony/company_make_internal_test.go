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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/verifier"
)

// cmKit is the input of a birth with software keys that stand in for the two cards.
type cmKit struct {
	in    CompanyMakeIn
	keys  map[CompanyKey]crypto.Signer
	asked []CompanyKey
	done  []CompanySignature
}

var cmLabels = [2]string{"A", "B"}

func cmKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func cmSPKI(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func cmNew(t *testing.T, test, recovery bool) *cmKit {
	t.Helper()
	k := &cmKit{keys: map[CompanyKey]crypto.Signer{}}
	k.in = CompanyMakeIn{
		Name: "Example Co", Address: "release@example.com", Test: test, Time: time.Date(2027, 1, 31, 10, 0, 0, 0, time.UTC),
		Sequence: 1, Labels: cmLabels, Serials: map[string]*big.Int{}, Attested: map[CompanyKey][]byte{}, Recovery: map[string][]byte{},
	}
	for i, l := range cmLabels {
		k.in.Serials[l] = new(big.Int).Lsh(big.NewInt(int64(i)+5), 100)
		for _, p := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
			key := cmKey(t)
			k.keys[CompanyKey{l, p}], k.in.Attested[CompanyKey{l, p}] = key, cmSPKI(t, key)
		}
		if recovery {
			der := cmSPKI(t, cmKey(t))
			k.in.Attested[CompanyKey{l, port.PurposeBackupRecovery}] = der
			k.in.Recovery[l] = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		}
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

func (k *cmKit) make(t *testing.T) *CompanyMade {
	t.Helper()
	made, err := MakeCompany(context.Background(), k.in)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

// refused requires that nothing is given out, and that the text says why.
func (k *cmKit) refused(t *testing.T, want string) {
	t.Helper()
	made, err := MakeCompany(context.Background(), k.in)
	if err == nil || made != nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("made %v, error %v, want %q", made != nil, err, want)
	}
}

func cmFile(t *testing.T, files []CompanyFile, suffix string) []byte {
	t.Helper()
	for _, f := range files {
		if strings.HasSuffix(f.Path, suffix) {
			return f.Data
		}
	}
	t.Fatalf("no file %s", suffix)
	return nil
}

func TestCompanyPlanListsElevenSignatures(t *testing.T) {
	var got []string
	for _, s := range PlanCompanySignatures(cmLabels, 1) {
		got = append(got, fmt.Sprintf("%d %s %s %s %s", s.N, s.Label, s.Purpose, s.Kind, s.Reason))
	}
	want := []string{
		"1 A openpgp-primary primary-self-signature ", "2 A openpgp-primary primary-revocation compromised",
		"3 A openpgp-primary primary-revocation superseded", "4 A x509-root root-certificate ", "5 A x509-root root-removal ",
		"6 B openpgp-primary primary-self-signature ", "7 B openpgp-primary primary-revocation compromised",
		"8 B openpgp-primary primary-revocation superseded", "9 B x509-root root-certificate ", "10 B x509-root root-removal ",
		"11 B x509-root root-list ",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("plan:\n%s", strings.Join(got, "\n"))
	}
}

func TestCompanyArtifactsAreMadeAndOpenSSLReadsTheRoots(t *testing.T) {
	for _, test := range []bool{true, false} {
		k := cmNew(t, test, true)
		made := k.make(t)
		if !slices.Equal(k.done, PlanCompanySignatures(cmLabels, 1)) {
			t.Fatal("not the signatures of the plan", k.done)
		}
		if len(made.Files) != 6 || len(made.Outside) != 6 || !strings.HasPrefix(made.SetDir, "trust/1-") {
			t.Fatal(made.SetDir, len(made.Files), len(made.Outside))
		}
		for _, f := range made.Outside {
			if strings.Contains(f.Path, "/") {
				t.Fatal("a file that goes outside has a folder of the bundle", f.Path)
			}
		}
		rest := cmFile(t, made.Files, "ca-bundle.pem")
		for _, l := range cmLabels {
			block, after := pem.Decode(rest)
			if block == nil {
				t.Fatal("no certificate")
			}
			rest = after
			if err := verifier.OpenSSLVerify(t, block.Bytes, block.Bytes, k.in.Time); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(verifier.OpenSSLText(t, block.Bytes), "Example Co Root "+l+" (TEST ONLY)"); got != test {
				t.Fatal("the test mark", got)
			}
		}
		if got := bytes.Contains(cmFile(t, made.Files, "keyring.gpg"), []byte("(TEST ONLY)")); got != test {
			t.Fatal("the test mark of the primaries", got)
		}
	}
	k := cmNew(t, true, false)
	if made := k.make(t); len(made.Files) != 4 {
		t.Fatal(len(made.Files))
	}
}

// The first trusted list may stand at a later number, after sets that no host trusts, and names the record before
// it. At number 1 it may name one too. The judge reads each with the host's reader.
func TestCompanyFirstListAtANumberAndAfterARecord(t *testing.T) {
	anchor := digestHex([]byte("the last record"))
	for _, c := range []struct {
		sequence int64
		anchor   string
	}{{1, anchor}, {3, anchor}} {
		k := cmNew(t, true, true)
		k.in.Sequence, k.in.LastRecordSHA256 = c.sequence, c.anchor
		made := k.make(t)
		if !slices.Equal(k.done, PlanCompanySignatures(cmLabels, c.sequence)) || !strings.HasPrefix(made.SetDir, fmt.Sprintf("trust/%d-", c.sequence)) {
			t.Fatal(made.SetDir, k.done)
		}
		list, err := rootlist.ParseList(cmFile(t, made.Files, "root-list.json"))
		if err != nil || list.Sequence != c.sequence || list.LastRecordSHA256 != c.anchor {
			t.Fatal(list, err)
		}
		if !bytes.HasPrefix(cmFile(t, made.Files, "ca-bundle.pem"), fmt.Appendf(nil, "# trust-sequence: %d\n", c.sequence)) {
			t.Fatal("the CA bundle has another number")
		}
	}
}

func TestCompanyRefusesANumberAndADigestThatAreNone(t *testing.T) {
	anchor := digestHex([]byte("the last record"))
	for name, c := range map[string]struct {
		sequence int64
		anchor   string
		want     string
	}{
		"number 0":                   {0, "", "below 1"},
		"a number below 0":           {-1, anchor, "below 1"},
		"number 2 with no record":    {2, "", "missing after sequence 1"},
		"a short digest at number 1": {1, anchor[1:], "not one"},
		"a digest in upper case":     {2, strings.ToUpper(anchor), "not one"},
	} {
		k := cmNew(t, true, false)
		k.in.Sequence, k.in.LastRecordSHA256 = c.sequence, c.anchor
		k.refused(t, c.want)
		if len(k.asked) != 0 {
			t.Error(name, "a signer was asked for")
		}
	}
}

// TestCompanyJudgeRefusesEveryChangedByte changes each byte of each artifact.
func TestCompanyJudgeRefusesEveryChangedByte(t *testing.T) {
	k := cmNew(t, true, true)
	made := k.make(t)
	for part, files := range [][]CompanyFile{made.Files, made.Outside} {
		for i, f := range files {
			name := f.Path[strings.LastIndexAny(f.Path, "/")+1:]
			if len(name) > 40 {
				name = name[len(name)-32:]
			}
			t.Run(fmt.Sprintf("%d-%d-%s", part, i, name), func(t *testing.T) {
				t.Parallel()
				masks := []byte{0x01}
				if name == "keyring.gpg" {
					masks = []byte{0x01, 0x40}
				}
				var accepted []int
				for at := range f.Data {
					for _, mask := range masks {
						data := slices.Clone(f.Data)
						data[at] ^= mask
						list := slices.Clone(files)
						list[i] = CompanyFile{Path: f.Path, Data: data}
						changed := *made
						if part == 0 {
							changed.Files = list
						} else {
							changed.Outside = list
						}
						if judgeCompany(k.in, &changed) == nil {
							accepted = append(accepted, at)
						}
					}
				}
				if len(accepted) != 0 {
					t.Errorf("%s: accepted with a changed byte at %v of %d: %q", f.Path, accepted, len(f.Data), f.Data)
				}
			})
		}
	}
}

// A byte more or a byte less at the end of any file is refused too.
func TestCompanyJudgeRefusesAByteMoreOrLess(t *testing.T) {
	k := cmNew(t, true, true)
	made := k.make(t)
	for _, files := range [][]CompanyFile{made.Files, made.Outside} {
		for i, f := range files {
			for how, data := range map[string][]byte{"more": append(slices.Clone(f.Data), '\n'), "less": f.Data[:len(f.Data)-1]} {
				files[i].Data = data
				if judgeCompany(k.in, made) == nil {
					t.Error(f.Path, "is accepted with a byte", how)
				}
				files[i].Data = f.Data
			}
		}
	}
}

// The other header form of a packet reads as the same key: the judge holds the one that ritueel writes.
func TestCompanyJudgeRefusesAnotherPacketHeader(t *testing.T) {
	k := cmNew(t, true, false)
	made := k.make(t)
	for i, f := range made.Files {
		if strings.HasSuffix(f.Path, "keyring.gpg") {
			data := slices.Clone(f.Data)
			data[0] = 0x98 // the old form of a public key packet with one length octet
			made.Files[i].Data = data
		}
	}
	if err := judgeCompany(k.in, made); err == nil || !strings.Contains(err.Error(), "the one form") {
		t.Fatal(err)
	}
}

// A keyring that the reader takes, of the right keys, with another lifetime or another user ID than the company's.
func TestCompanyJudgeHoldsThePrimariesToTheirProfile(t *testing.T) {
	k := cmNew(t, true, false)
	end := k.in.Time.AddDate(3, 0, 0)
	for name, c := range map[string]struct {
		company string
		end     time.Time
		want    string
	}{
		"a shorter life":  {k.in.Name, end.AddDate(-1, 0, 0), "36 calendar months"},
		"another user ID": {"Other Co", end, "the one user ID"},
	} {
		var keyring []byte
		var keys []*judgedKey
		for _, l := range cmLabels {
			key := k.keys[CompanyKey{l, port.PurposeOpenPGPPrimary}]
			uid, err := openpgp.UserID(c.company, l, k.in.Address, true)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := openpgp.NewPrimary(nil, openpgp.PrimaryParams{Key: key, CreationTime: k.in.Time, CeremonyTime: k.in.Time, ExpiresAt: c.end, UserID: uid})
			if err != nil {
				t.Fatal(err)
			}
			print, err := openpgp.Fingerprint(key.Public().(*ecdsa.PublicKey), k.in.Time)
			if err != nil {
				t.Fatal(err)
			}
			keyring = append(keyring, cert...)
			keys = append(keys, &judgedKey{label: l, print: print, userID: "Example Co Release Root " + l + " (TEST ONLY) <release@example.com>"})
		}
		if err := judgeCompanyKeyring(k.in, keyring, keys); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Error(name, err)
		}
	}
}

func TestCompanyJudgeHoldsTheFilesToTheInput(t *testing.T) {
	k := cmNew(t, true, true)
	made := k.make(t)
	other := cmNew(t, true, true)
	for name, change := range map[string]func(*CompanyMakeIn){
		"another name":     func(in *CompanyMakeIn) { in.Name = "Other Co" },
		"another address":  func(in *CompanyMakeIn) { in.Address = "other@example.com" },
		"another time":     func(in *CompanyMakeIn) { in.Time = in.Time.Add(time.Second) },
		"another serial":   func(in *CompanyMakeIn) { in.Serials = other.in.Serials; in.Serials["A"] = big.NewInt(1 << 62) },
		"not a test root":  func(in *CompanyMakeIn) { in.Test = false },
		"other keys":       func(in *CompanyMakeIn) { in.Attested = other.in.Attested },
		"no recovery keys": func(in *CompanyMakeIn) { in.Recovery = nil },
		"another sequence": func(in *CompanyMakeIn) { in.Sequence = 2 },
		"another record":   func(in *CompanyMakeIn) { in.LastRecordSHA256 = digestHex([]byte("x")) },
	} {
		in := k.in
		change(&in)
		if judgeCompany(in, made) == nil {
			t.Error(name, "is accepted")
		}
	}
	swapped := k.in
	swapped.Attested = map[CompanyKey][]byte{}
	for key, der := range k.in.Attested {
		swapped.Attested[key] = der
	}
	a, b := CompanyKey{"A", port.PurposeBackupRecovery}, CompanyKey{"B", port.PurposeBackupRecovery}
	swapped.Attested[a], swapped.Attested[b] = swapped.Attested[b], swapped.Attested[a]
	if err := judgeCompany(swapped, made); err == nil || !strings.Contains(err.Error(), "recovery") {
		t.Error("swapped recovery keys:", err)
	}
}

func TestCompanyRefusesKeysThatAreNotTheAttestedOnes(t *testing.T) {
	swap := func(k *cmKit, a, b CompanyKey) { k.keys[a], k.keys[b] = k.keys[b], k.keys[a] }
	for name, change := range map[string]func(*cmKit){
		"the OpenPGP keys of A and B swapped": func(k *cmKit) {
			swap(k, CompanyKey{"A", port.PurposeOpenPGPPrimary}, CompanyKey{"B", port.PurposeOpenPGPPrimary})
		},
		"the X.509 and the OpenPGP key of A swapped": func(k *cmKit) {
			swap(k, CompanyKey{"A", port.PurposeX509Root}, CompanyKey{"A", port.PurposeOpenPGPPrimary})
		},
	} {
		k := cmNew(t, true, false)
		change(k)
		k.refused(t, "another key than the attested one")
		if len(k.done) != 0 {
			t.Error(name, "a signature was made")
		}
	}
	// MakeCompany gives nothing out that the judge refuses: here the input changes after the last signature, so that
	// only the judge can see it.
	r := cmNew(t, true, true)
	after := r.in.After
	r.in.After = func(s CompanySignature, sha string) error {
		if s.Kind == kindRootList {
			a, b := CompanyKey{"A", port.PurposeBackupRecovery}, CompanyKey{"B", port.PurposeBackupRecovery}
			r.in.Attested[a], r.in.Attested[b] = r.in.Attested[b], r.in.Attested[a]
		}
		return after(s, sha)
	}
	r.refused(t, "not the public file of the attested recovery key")
	if len(r.done) != 11 {
		t.Error("the judge was not reached", len(r.done))
	}
	k := cmNew(t, true, false)
	k.in.Attested[CompanyKey{"B", port.PurposeOpenPGPPrimary}] = k.in.Attested[CompanyKey{"A", port.PurposeX509Root}]
	k.refused(t, "one key is given twice")
	if len(k.asked) != 0 {
		t.Error("a signer was asked for")
	}
}

// cmFault signs something else than what it is given, or fails, at its n-th signature over all keys.
type cmFault struct {
	crypto.Signer
	count *int
	at    int
	fail  bool
}

func (f cmFault) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	*f.count++
	if *f.count == f.at {
		if f.fail {
			return nil, errors.New("the card failed")
		}
		digest = slices.Clone(digest)
		digest[0] ^= 1
	}
	return f.Signer.Sign(r, digest, opts)
}

func TestCompanyAFaultAtEachSignatureGivesNothingOut(t *testing.T) {
	for _, fail := range []bool{true, false} {
		for at := 1; at <= 11; at++ {
			k := cmNew(t, true, false)
			count := 0
			for key, s := range k.keys {
				k.keys[key] = cmFault{Signer: s, count: &count, at: at, fail: fail}
			}
			made, err := MakeCompany(context.Background(), k.in)
			if err == nil || made != nil || count != at || len(k.done) != at-1 {
				t.Errorf("fail=%v at %d: made %v, error %v, %d asked, %d counted", fail, at, made != nil, err, count, len(k.done))
			}
		}
	}
}

func TestCompanyAStopOfTheCallerStops(t *testing.T) {
	k := cmNew(t, true, false)
	k.in.Before = func(s CompanySignature) error {
		if s.N == 7 {
			return errors.New("stop here")
		}
		return nil
	}
	k.refused(t, "stop here")
	if len(k.done) != 6 {
		t.Error(len(k.done))
	}
}

// TestCompanyOnSimulatedCards makes the keys on two simulated root cards and signs with them: each card is opened once
// for each of its two keys, all of A before B, with a touch for each signature.
func TestCompanyOnSimulatedCards(t *testing.T) {
	const pin, puk = "246813", "13572468"
	mgmt := []byte("old management key 24 by")
	ctx := context.Background()
	sims := map[string]*rootcardtest.Card{}
	k := cmNew(t, true, false)
	open := func(key CompanyKey, job rootcard.Job) *rootcard.Card {
		o := sims[key.Label].Options(job)
		o.Purpose, o.Row = key.Purpose, 3
		c, err := rootcard.Open(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	for i, l := range cmLabels {
		sims[l] = rootcardtest.New(t, rootcardtest.Options{Serial: uint32(1000001 + i), Row: 3, PIN: pin, PUK: puk, ManagementKey: mgmt, ManagementKeyTouch: true})
		for _, p := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary, port.PurposeBackupRecovery} {
			key := CompanyKey{l, p}
			c := open(key, rootcard.JobBirth)
			born, _, err := c.MakeKey(ctx, mgmt)
			if err != nil {
				t.Fatal(err)
			}
			k.in.Attested[key] = born.SPKI
			if p == port.PurposeBackupRecovery {
				a, err := c.ProveAgreement(ctx, []byte(pin), func() {})
				if err != nil {
					t.Fatal(err)
				}
				k.in.Recovery[l] = a.PublicKey
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	var events []string
	var held *rootcard.Card
	k.in.Signer = func(_ context.Context, key CompanyKey) (crypto.Signer, error) {
		if held != nil {
			if err := held.Close(); err != nil {
				return nil, err
			}
		}
		events = append(events, "open "+key.Label+" "+key.Purpose)
		held = open(key, rootcard.JobSign)
		if err := held.Unlock(ctx, []byte(pin)); err != nil {
			return nil, err
		}
		return held.Signer(ctx, k.in.Attested[key], func() { events = append(events, "touch "+key.Label) })
	}
	made := k.make(t)
	want := []string{
		"open A openpgp-primary", "touch A", "touch A", "touch A", "open A x509-root", "touch A", "touch A",
		"open B openpgp-primary", "touch B", "touch B", "touch B", "open B x509-root", "touch B", "touch B", "touch B",
	}
	if !slices.Equal(events, want) {
		t.Fatal(events)
	}
	if len(made.Files) != 6 || made.SetDir == "" || !bytes.Contains(cmFile(t, made.Files, "A/recovery.pub.pem"), []byte("PUBLIC KEY")) {
		t.Fatal(made.SetDir, len(made.Files))
	}
}
