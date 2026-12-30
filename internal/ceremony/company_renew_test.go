//go:build linux || darwin

package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/verifier"
)

// crKit is the input of a renewal that follows the birth of a cmKit, by the card of one label.
type crKit struct {
	birth *cmKit
	first *CompanyMade
	in    CompanyRenewIn
	done  []CompanySignature
}

func crHistory(t *testing.T, name string, list []byte) history.RootList {
	t.Helper()
	l, err := rootlist.ParseList(list)
	if err != nil {
		t.Fatal(err)
	}
	out := history.RootList{Name: name}
	for _, r := range l.Roots {
		out.Keys = append(out.Keys, history.RootKey{Label: r.Label, Pin: r.X509SPKISHA256, Fingerprint: r.OpenPGPFingerprint})
	}
	return out
}

func crNew(t *testing.T, label string, test bool) *crKit {
	t.Helper()
	k := &crKit{birth: cmNew(t, test, false)}
	k.first = k.birth.make(t)
	list := cmFile(t, k.first.Files, "root-list.json")
	born := k.birth.in
	k.in = CompanyRenewIn{
		Name: born.Name, Address: born.Address, Test: born.Test, Time: born.Time.AddDate(0, 11, 0), Sequence: 2,
		LastRecordSHA256: digestHex([]byte("the record of the birth")),
		PreviousList:     list, PreviousCABundle: cmFile(t, k.first.Files, "ca-bundle.pem"), PreviousKeyring: cmFile(t, k.first.Files, "keyring.gpg"),
		Earlier: []history.RootList{crHistory(t, k.first.SetDir[len("trust/"):], list)},
		Label:   label, Serial: new(big.Int).Lsh(big.NewInt(99), 100),
		Signer: func(_ context.Context, key CompanyKey) (crypto.Signer, error) {
			if key.Label != label {
				return nil, errors.New("the card of the other label is not used")
			}
			return k.birth.keys[key], nil
		},
		After: func(s CompanySignature, _ string) error { k.done = append(k.done, s); return nil },
	}
	return k
}

// next makes the input of the renewal after made, by the same card.
func (k *crKit) next(t *testing.T, made *CompanyMade, after time.Duration) {
	t.Helper()
	list := cmFile(t, made.Files, "root-list.json")
	k.in.PreviousList, k.in.PreviousCABundle, k.in.PreviousKeyring = list, cmFile(t, made.Files, "ca-bundle.pem"), cmFile(t, made.Files, "keyring.gpg")
	k.in.Earlier = append(k.in.Earlier, crHistory(t, made.SetDir[len("trust/"):], list))
	k.in.Sequence++
	k.in.Time = k.in.Time.Add(after)
	k.in.Serial = new(big.Int).Add(k.in.Serial, big.NewInt(1))
	k.done = nil
}

func (k *crKit) make(t *testing.T) *CompanyMade {
	t.Helper()
	made, err := RenewCompany(context.Background(), k.in)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func crBlocks(t *testing.T, bundle []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		out = append(out, block.Bytes)
	}
	return out
}

func TestCompanyRenewalSignsThreeAndCopiesTheOtherRoot(t *testing.T) {
	for _, c := range []struct {
		label string
		test  bool
	}{{"A", true}, {"B", true}, {"A", false}} {
		k := crNew(t, c.label, c.test)
		made := k.make(t)
		if !slices.Equal(k.done, PlanCompanyRenewalSignatures(c.label, 2)) || len(k.done) != 3 {
			t.Fatal("not the signatures of the plan", k.done)
		}
		if len(made.Files) != 4 || len(made.Outside) != 0 || !strings.HasPrefix(made.SetDir, "trust/2-") {
			t.Fatal(made.SetDir, len(made.Files))
		}
		was, now := crBlocks(t, k.in.PreviousCABundle), crBlocks(t, cmFile(t, made.Files, "ca-bundle.pem"))
		at := slices.Index(cmLabels[:], c.label)
		if len(now) != 2 || !bytes.Equal(now[1-at], was[1-at]) || bytes.Equal(now[at], was[at]) {
			t.Fatal("the certificates")
		}
		// The new certificate is a root that OpenSSL accepts, after the end of the one before too.
		if err := verifier.OpenSSLVerify(t, now[at], now[at], k.in.Time.AddDate(0, 30, 0)); err != nil {
			t.Fatal(err)
		}
		// A host that holds the first list takes the second.
		held, err := rootlist.ParseHeld(k.in.PreviousList)
		if err != nil {
			t.Fatal(err)
		}
		v := rootlist.Verify(rootlist.Signed{JSON: cmFile(t, made.Files, "root-list.json"), JWS: cmFile(t, made.Files, "root-list.jws")}, rootlist.HeldTrust(held), k.in.Time)
		if !v.Accepted || v.Again || v.List.Sequence != 2 {
			t.Fatal(v)
		}
		// A renewal after a renewal, when the keyring holds two self-signatures of one key.
		k.next(t, made, 300*24*time.Hour)
		if second := k.make(t); !strings.HasPrefix(second.SetDir, "trust/3-") || len(k.done) != 3 {
			t.Fatal(second.SetDir)
		}
	}
}

func TestCompanyRenewalRefusals(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(t *testing.T, k *crKit)
		signatures int
	}{
		{"another name", "a renewal changes no subject", func(_ *testing.T, k *crKit) { k.in.Name = "Other Co" }, 0},
		{"another release address", "a renewal changes neither", func(_ *testing.T, k *crKit) { k.in.Address = "other@example.com" }, 0},
		{"another test mark", "a renewal changes no subject", func(_ *testing.T, k *crKit) { k.in.Test = false }, 0},
		{"no later end", "a later end", func(_ *testing.T, k *crKit) { k.in.Time = k.birth.in.Time }, 0},
		{"a number that is not above", "not above", func(_ *testing.T, k *crKit) { k.in.Sequence = 1 }, 0},
		{"a serial that is taken", "has already", func(_ *testing.T, k *crKit) { k.in.Serial = k.birth.in.Serials["B"] }, 0},
		{"a label that is not there", "no key of the label", func(_ *testing.T, k *crKit) { k.in.Label = "C" }, 0},
		{"a bundle of another list", "does not fit", func(t *testing.T, k *crKit) {
			k.in.PreviousCABundle = cmFile(t, crNew(t, "A", true).first.Files, "ca-bundle.pem")
		}, 0},
		{"the card of another key", "holds another key", func(_ *testing.T, k *crKit) {
			k.in.Signer = func(context.Context, CompanyKey) (crypto.Signer, error) {
				return k.birth.keys[CompanyKey{"B", port.PurposeOpenPGPPrimary}], nil
			}
		}, 0},
		{"a keyring that is gone", "does not fit the previous root list", func(_ *testing.T, k *crKit) { k.in.PreviousKeyring = nil }, 0},
		{"a certificate root of a set with a keyring", "a certificate root has no release address, no keyring", func(_ *testing.T, k *crKit) {
			k.in.CertificateOnly, k.in.Address = true, ""
		}, 0},
		{"a certificate root of a set that lost its keyring", "no OpenPGP fingerprint", func(_ *testing.T, k *crKit) {
			k.in.CertificateOnly, k.in.Address, k.in.PreviousKeyring = true, "", nil
		}, 0},
		{"a lost history", "from this history", func(_ *testing.T, k *crKit) { k.in.Earlier = nil }, 0},
		{"a stop at the second touch", "stop here", func(_ *testing.T, k *crKit) {
			k.in.Before = func(s CompanySignature) error {
				if s.N == 2 {
					return errors.New("stop here")
				}
				return nil
			}
		}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := crNew(t, "A", true)
			c.change(t, k)
			made, err := RenewCompany(context.Background(), k.in)
			if err == nil || made != nil || !strings.Contains(err.Error(), c.want) || len(k.done) != c.signatures {
				t.Fatalf("made %v, %d signatures, error %v, want %q", made != nil, len(k.done), err, c.want)
			}
		})
	}
}

// The judges take the kind of the root from the input alone: the files of a root with both halves are not those of a certificate root, with the
// keyring and without it, and a set without its keyring is not one of a root with both halves.
func TestCompanyJudgesHoldTheFilesToTheKindOfTheRoot(t *testing.T) {
	k := crNew(t, "A", true)
	made := k.make(t)
	less := func(made *CompanyMade) *CompanyMade {
		out := *made
		out.Files = slices.DeleteFunc(slices.Clone(made.Files), func(f CompanyFile) bool { return strings.HasSuffix(f.Path, "/keyring.gpg") })
		return &out
	}
	birth, renewal := k.birth.in, k.in
	birth.CertificateOnly, renewal.CertificateOnly = true, true
	for name, err := range map[string]error{
		"a birth with a keyring as a certificate root":      judgeCompany(birth, k.first),
		"a birth without its keyring as a certificate root": judgeCompany(birth, less(k.first)),
		"a birth without its keyring":                       judgeCompany(k.birth.in, less(k.first)),
		"a renewal with a keyring as a certificate root":    judgeCompanyRenewal(renewal, made),
		"a renewal without its keyring":                     judgeCompanyRenewal(k.in, less(made)),
	} {
		if err == nil || !strings.Contains(err.Error(), "files: are not") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The judge alone refuses what the maker never writes.
func TestCompanyRenewalJudge(t *testing.T) {
	k := crNew(t, "A", true)
	made := k.make(t)
	with := func(suffix string, data []byte) *CompanyMade {
		out := &CompanyMade{SetDir: made.SetDir}
		for _, f := range made.Files {
			if strings.HasSuffix(f.Path, suffix) {
				f.Data = data
			}
			out.Files = append(out.Files, f)
		}
		return out
	}
	file := func(suffix string) []byte { return slices.Clone(cmFile(t, made.Files, suffix)) }
	flip := func(data []byte, at int) []byte { data[at] ^= 1; return data }

	// The other root changed by one byte, in each of its two files.
	otherKey := bytes.Index(file("keyring.gpg"), []byte("Release Root B"))
	bundle := file("ca-bundle.pem")
	last := bytes.LastIndex(bundle, []byte("-----END"))
	bundle[last-5] ^= 1
	// A shorter end: the certificate of the renewing key as it was, and its self-signature as it was.
	old := crBlocks(t, k.in.PreviousCABundle)
	now := crBlocks(t, file("ca-bundle.pem"))
	shorter := []byte("# trust-sequence: 2\n")
	for _, der := range [][]byte{old[0], now[1]} {
		shorter = append(shorter, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	head, rest, _ := bytes.Cut(file("root-list.json"), []byte(`,{"label":"B"`))
	_, tail, _ := bytes.Cut(rest, []byte(`],"sequence"`))
	dropped := slices.Concat(head, []byte(`],"sequence"`), tail)
	for name, bad := range map[string]*CompanyMade{
		"the other primary by one byte":     with("keyring.gpg", flip(file("keyring.gpg"), otherKey)),
		"the other certificate by one byte": with("ca-bundle.pem", bundle),
		"a certificate that ends as before": with("ca-bundle.pem", shorter),
		"the keyring as it was":             with("keyring.gpg", k.in.PreviousKeyring),
		"a list that drops a root":          with("root-list.json", dropped),
		"the previous list again":           with("root-list.json", k.in.PreviousList),
		"a missing file":                    {SetDir: made.SetDir, Files: made.Files[1:]},
	} {
		if err := judgeCompanyRenewal(k.in, bad); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	if err := judgeCompanyRenewal(k.in, made); err != nil {
		t.Fatal(err)
	}
	// The same files judged against another input.
	for name, change := range map[string]func(*CompanyRenewIn){
		"another serial": func(in *CompanyRenewIn) { in.Serial = big.NewInt(1) },
		"another time":   func(in *CompanyRenewIn) { in.Time = in.Time.Add(time.Hour) },
		"another card":   func(in *CompanyRenewIn) { in.Label = "B" },
	} {
		in := k.in
		change(&in)
		if err := judgeCompanyRenewal(in, made); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
