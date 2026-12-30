//go:build linux || darwin

package ceremony

import (
	"context"
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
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
		Earlier: append(slices.Clone(k.in.Earlier), crHistory(t, made.SetDir[len("trust/"):], cmFile(t, made.Files, "root-list.json"))),
		Label:   "B", Removal: cmFile(t, first.Outside, k.birthPin(t, "B")+".removal.jws")}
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
	if len(made) != 5 || len(signed) != 2 || signed[0].Label != "A" || signed[1].Label != "C" || len(k.asked) != 2 {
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
