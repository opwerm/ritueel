//go:build linux || darwin

package ceremony

import (
	"context"
	"crypto"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/pki"
)

// rsNew is the input that revokes the key B after C was added beside A and B, vouched for by A.
func rsNew(t *testing.T) (*caKit, CompanyRevocationIn) {
	t.Helper()
	k := caNew(t, "A", true, false)
	first := k.birth.make(t)
	k.in.Previous = caSet(t, first)
	k.in.Earlier = []history.RootList{crHistory(t, first.SetDir[len("trust/"):], cmFile(t, first.Files, "root-list.json"))}
	made := k.make(t)
	k.done, k.asked = nil, nil
	return k, CompanyRevocationIn{Name: k.in.Name, Address: k.in.Address, Test: true, Time: k.in.Time.AddDate(0, 1, 0), Sequence: 3,
		LastRecordSHA256: digestHex([]byte("the record of the added key")),
		PreviousList:     cmFile(t, made.Files, "root-list.json"), PreviousCABundle: cmFile(t, made.Files, "ca-bundle.pem"),
		PreviousKeyring: cmFile(t, made.Files, "keyring.gpg"), PreviousCRLs: map[string][]byte{"A": cmFile(t, made.Files, "crl-A.pem")},
		PreviousVouches: map[string][]byte{"vouches/openpgp-C-by-A.pgp": cmFile(t, made.Files, "openpgp-C-by-A.pgp"), "vouches/x509-C-by-A.pem": cmFile(t, made.Files, "x509-C-by-A.pem")},
		Earlier:         append(slices.Clone(k.in.Earlier), crHistory(t, made.SetDir[len("trust/"):], cmFile(t, made.Files, "root-list.json"))),
		Label:           "B", Removal: cmFile(t, first.Outside, k.birthPin(t, "B")+".removal.jws")}
}

func (k *caKit) birthPin(t *testing.T, label string) string {
	t.Helper()
	return digestHex(k.birth.in.Attested[CompanyKey{label, port.PurposeX509Root}])
}

func (k *caKit) x509(_ context.Context, label string) (crypto.Signer, error) {
	k.asked = append(k.asked, CompanyKey{label, port.PurposeX509Root})
	return k.keys[CompanyKey{label, port.PurposeX509Root}], nil
}

func TestRevokeWhileTwoKeysStay(t *testing.T) {
	k, in := rsNew(t)
	d, err := DraftCompanyRevocationBySeveral(in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Signers(), []string{"A", "C"}) || d.SignerSPKI("A") == nil || d.SignerSPKI("B") != nil {
		t.Errorf("the signers are %v", d.Signers())
	}
	made, signed, err := d.Sign(context.Background(), k.x509)
	if err != nil {
		t.Fatal(err)
	}
	// A has a CRL and signs it too, with its card plugged in once. The two vouches of A for C are carried on.
	if len(made) != 7 || len(signed) != 2 || signed[0].Label != "A" || signed[1].Label != "C" || signed[0].CRL == "" || signed[1].CRL != "" || len(k.asked) != 2 ||
		len(d.Touches("A")) != 2 || len(d.Touches("C")) != 1 {
		t.Errorf("%d files, signatures %v, asked %v", len(made), signed, k.asked)
	}
	again, err := d.Judge(made)
	if err != nil || !slices.Equal(again, signed) {
		t.Errorf("the set that stands is judged %v, %v", again, err)
	}
	for i := range made {
		changed := slices.Clone(made)
		data := slices.Clone(changed[i].Data)
		data[len(data)/2] ^= 1
		changed[i].Data = data
		if _, err := d.Judge(changed); err == nil {
			t.Errorf("a changed %s is accepted", made[i].Path)
		}
		if _, err := d.Judge(slices.Delete(slices.Clone(made), i, i+1)); err == nil {
			t.Errorf("a set without %s is accepted", made[i].Path)
		}
	}
}

func TestRevokeWhileTwoKeysStayRefusals(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(k *caKit, in *CompanyRevocationIn)
	}{
		{"a label that is not there", "no key of the label", func(_ *caKit, in *CompanyRevocationIn) { in.Label = "D" }},
		{"a number that is not above", "not above", func(_ *caKit, in *CompanyRevocationIn) { in.Sequence = 2 }},
		{"no removal", "not whole", func(_ *caKit, in *CompanyRevocationIn) { in.Removal = nil }},
		{"one signer", "not whole", func(_ *caKit, in *CompanyRevocationIn) { in.Signer = "A" }},
		{"the removal of another key", "cannot be made", func(_ *caKit, in *CompanyRevocationIn) { in.Label = "C" }},
		{"the CRL of another key", "the CRL of C", func(_ *caKit, in *CompanyRevocationIn) { in.PreviousCRLs["C"] = in.PreviousCRLs["A"] }},
		{"one vouch of a pair", "the two vouches of A for C", func(_ *caKit, in *CompanyRevocationIn) { delete(in.PreviousVouches, "vouches/openpgp-C-by-A.pgp") }},
		{"a vouch of another name", "not one of a key of its root list for another", func(_ *caKit, in *CompanyRevocationIn) { in.PreviousVouches["vouches/x509-D-by-A.pem"] = []byte("x") }},
		{"a cross-certificate that does not read", "the two vouches of A for C", func(_ *caKit, in *CompanyRevocationIn) { in.PreviousVouches["vouches/x509-C-by-A.pem"] = []byte("x") }},
		{"a set of two keys", "leaves two or more", func(k *caKit, in *CompanyRevocationIn) {
			in.PreviousList, in.PreviousCABundle, in.PreviousKeyring = k.in.Previous["root-list.json"], k.in.Previous["ca-bundle.pem"], k.in.Previous["keyring.gpg"]
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, in := rsNew(t)
			c.change(k, &in)
			if d, err := DraftCompanyRevocationBySeveral(in); d != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// An entry of the CRL before cannot be left out, and one whose certificate has ended is.
func TestRevokeKeepsTheEntriesOfTheCRLBefore(t *testing.T) {
	k, in := rsNew(t)
	old, err := readCompanyOld(CompanyRenewIn{Name: in.Name, Address: in.Address, Test: true, Label: "A",
		PreviousList: in.PreviousList, PreviousCABundle: in.PreviousCABundle, PreviousKeyring: in.PreviousKeyring})
	if err != nil {
		t.Fatal(err)
	}
	was, err := pki.ReadCRL(in.PreviousCRLs["A"], old.certs[0])
	if err != nil {
		t.Fatal(err)
	}
	entry := pki.CRLEntry{Serial: new(big.Int).Lsh(big.NewInt(77), 100), RevokedAt: was.ThisUpdate, Reason: pki.CRLSuperseded, NotAfter: in.Time.AddDate(0, 3, 0)}
	first := &revocationCRL{label: "A", params: pki.CRLParams{Root: old.certs[0], RootIssuedAgain: true, Sequence: 2, CeremonyTime: was.ThisUpdate, Entries: []pki.CRLEntry{entry}}}
	if first.tbs, err = pki.CRLTBS(first.params); err != nil {
		t.Fatal(err)
	}
	if in.PreviousCRLs["A"], err = first.sign(k.keys[CompanyKey{"A", port.PurposeX509Root}]); err != nil {
		t.Fatal(err)
	}
	if _, err := DraftCompanyRevocationBySeveral(in); err == nil || !strings.Contains(err.Error(), "the next CRL of A cannot be made") {
		t.Errorf("a lost entry: %v", err)
	}
	for want, end := range map[int]time.Time{1: entry.NotAfter, 0: in.Time.AddDate(0, 0, -1)} {
		entry.NotAfter = end
		in.Entries = map[string][]pki.CRLEntry{"A": {entry}}
		d, err := DraftCompanyRevocationBySeveral(in)
		if err != nil {
			t.Fatal(err)
		}
		made, _, err := d.Sign(context.Background(), k.x509)
		if err != nil {
			t.Fatal(err)
		}
		crl, err := pki.ReadCRL(cmFile(t, made, "crl-A.pem"), old.certs[0])
		if err != nil || len(crl.Entries) != want {
			t.Errorf("a certificate that ends %v: %+v, %v", end, crl, err)
		}
	}
}

// A stop or a wrong card at either signature gives no file out, and the second card is not asked after the first failed.
func TestRevokeWhileTwoKeysStayAFaultGivesNothingOut(t *testing.T) {
	absent := errors.New("the card is not there")
	for at := 1; at <= 2; at++ {
		for name, bad := range map[string]func(k *caKit) (crypto.Signer, error){
			"no card":        func(*caKit) (crypto.Signer, error) { return nil, absent },
			"no key":         func(*caKit) (crypto.Signer, error) { return nil, nil },
			"the wrong card": func(k *caKit) (crypto.Signer, error) { return k.keys[CompanyKey{"B", port.PurposeX509Root}], nil },
			"a fault": func(k *caKit) (crypto.Signer, error) {
				label := []string{"A", "C"}[at-1]
				return cmFault{Signer: k.keys[CompanyKey{label, port.PurposeX509Root}], count: new(int), at: 1, fail: true}, nil
			},
		} {
			k, in := rsNew(t)
			d, err := DraftCompanyRevocationBySeveral(in)
			if err != nil {
				t.Fatal(err)
			}
			made, signed, err := d.Sign(context.Background(), func(ctx context.Context, label string) (crypto.Signer, error) {
				s, err := k.x509(ctx, label)
				if len(k.asked) == at {
					return bad(k)
				}
				return s, err
			})
			if made != nil || signed != nil || err == nil || len(k.asked) != at || name == "no card" && !errors.Is(err, absent) {
				t.Errorf("%s at %d: made %v, asked %v, %v", name, at, made != nil, k.asked, err)
			}
		}
	}
}
