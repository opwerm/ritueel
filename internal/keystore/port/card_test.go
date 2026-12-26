package port_test

import (
	"context"
	"crypto"
	"crypto/sha512"
	"errors"
	"reflect"
	"testing"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/purpose"
	"atoom.id/key/signer"

	"ritueel.id/ritueel/internal/keystore"
	"ritueel.id/ritueel/internal/keystore/port"
)

// The card store of the table. No card and no driver: the simulated card of atom cannot be given to its
// driver from outside, so the port is the fake.

// card is a scripted store that says it is atom's card driver and lists one purpose as the arguments say.
type card struct {
	*scripted
	listed *keyv1alpha1.PurposeInfo
}

func (c card) Capabilities(ctx context.Context, req *connect.Request[keyv1alpha1.CapabilitiesRequest]) (*connect.Response[keyv1alpha1.CapabilitiesResponse], error) {
	res, err := c.scripted.Capabilities(ctx, req)
	if err == nil {
		res.Msg.Purposes = []*keyv1alpha1.PurposeInfo{c.listed}
	}
	return res, err
}

func newCard(t *testing.T, listed *keyv1alpha1.PurposeInfo) card {
	t.Helper()
	s := newScripted(t)
	s.store, s.exists = "yubikey-piv", true
	return card{scripted: s, listed: listed}
}

func primary() *keyv1alpha1.PurposeInfo {
	return &keyv1alpha1.PurposeInfo{Name: port.PurposeOpenPGPPrimary, Algorithm: "ES384", Operations: []string{"sign"}, Touch: true}
}

// named is the scripted store with its one key under the name of the primary.
type named struct{ card }

func (n named) PublicKey(ctx context.Context, req *connect.Request[keyv1alpha1.PublicKeyRequest]) (*connect.Response[keyv1alpha1.PublicKeyResponse], error) {
	if req.Msg.GetPurpose() == port.PurposeOpenPGPPrimary {
		req.Msg.Purpose = purposeName
	}
	return n.card.PublicKey(ctx, req)
}

func TestTheTableHoldsTheCardStore(t *testing.T) {
	info, ok := port.Lookup("yubikey-piv")
	// The word of the kind is the member `store` of root.json, so the test spells it.
	if !ok || string(info.Kind) != "piv" || info.Copyable || len(info.Warnings) != 0 {
		t.Errorf("Lookup(yubikey-piv) = %+v, %v", info, ok)
	}
}

func TestCardPurposeIsTheOpenPGPPrimaryOfARow(t *testing.T) {
	for row, slot := range map[int]string{2: "83", 3: "87", 4: "8b", 5: "8f", 6: "93"} {
		got, err := port.CardPurpose(row)
		want := purpose.Declaration{
			Name: "openpgp-primary", Algorithm: "ES384", Operations: []purpose.Operation{purpose.Sign},
			Slot: slot, PINPolicy: "always", TouchPolicy: "always",
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("CardPurpose(%d) = %+v, %v, want %+v", row, got, err, want)
		}
		if _, err := purpose.New([]purpose.Declaration{got}); err != nil {
			t.Errorf("the declaration of row %d is not one that atom accepts: %v", row, err)
		}
	}
	for _, row := range []int{-1, 0, 1, 7} {
		if got, err := port.CardPurpose(row); !errors.Is(err, port.ErrCardPurpose) || got.Slot != "" {
			t.Errorf("CardPurpose(%d) = %+v, %v, want ErrCardPurpose", row, got, err)
		}
	}
}

func TestCardPurposeNamedOfEveryRow(t *testing.T) {
	slots := map[int][4]string{
		2: {"82", "83", "84", "85"}, 3: {"86", "87", "88", "89"}, 4: {"8a", "8b", "8c", "8d"},
		5: {"8e", "8f", "90", "91"}, 6: {"92", "93", "94", "95"},
	}
	built := []struct {
		name      string
		column    int
		algorithm string
		operation purpose.Operation
	}{
		{"x509-root", 0, "ES384", purpose.Sign},
		{"openpgp-primary", 1, "ES384", purpose.Sign},
		{"backup-recovery", 3, "ECDH-P384", purpose.Agree},
	}
	for row, in := range slots {
		for _, b := range built {
			got, err := port.CardPurposeNamed(row, b.name)
			want := purpose.Declaration{
				Name: b.name, Algorithm: b.algorithm, Operations: []purpose.Operation{b.operation},
				Slot: in[b.column], PINPolicy: "always", TouchPolicy: "always",
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("row %d, %s: %+v, %v, want %+v", row, b.name, got, err, want)
			}
			if _, err := purpose.New([]purpose.Declaration{got}); err != nil {
				t.Errorf("row %d, %s: atom does not accept the declaration: %v", row, b.name, err)
			}
		}
		got, err := port.CardPurposeNamed(row, "ssh-break-glass")
		if !errors.Is(err, port.ErrCardNotBuilt) || !errors.Is(err, port.ErrCardPurpose) || got.Slot != "" {
			t.Errorf("row %d, ssh-break-glass: %+v, %v, want ErrCardNotBuilt", row, got, err)
		}
		for _, name := range []string{"", "empty", "wrapping", "X509-root"} {
			got, err := port.CardPurposeNamed(row, name)
			if !errors.Is(err, port.ErrCardPurpose) || errors.Is(err, port.ErrCardNotBuilt) || got.Slot != "" {
				t.Errorf("row %d, %q: %+v, %v, want ErrCardPurpose", row, name, got, err)
			}
		}
	}
	for _, row := range []int{-1, 0, 1, 7} {
		for _, b := range built {
			if got, err := port.CardPurposeNamed(row, b.name); !errors.Is(err, port.ErrCardPurpose) || got.Slot != "" {
				t.Errorf("row %d, %s: %+v, %v, want ErrCardPurpose", row, b.name, got, err)
			}
		}
	}
}

// Each purpose of a card is judged by its own algorithm and operation. The signer of the port signs only: the
// backup recovery key that is served as it should be gets no signer.
func TestNewKeyJudgesEachCardPurposeByItsOwn(t *testing.T) {
	listed := func(name, algorithm, operation string) *keyv1alpha1.PurposeInfo {
		return &keyv1alpha1.PurposeInfo{Name: name, Algorithm: algorithm, Operations: []string{operation}, Touch: true}
	}
	for label, tc := range map[string]struct {
		listed *keyv1alpha1.PurposeInfo
		want   error
	}{
		"backup-recovery as it is":   {listed("backup-recovery", "ECDH-P384", "agree"), signer.ErrOperation},
		"backup-recovery that signs": {listed("backup-recovery", "ES384", "sign"), port.ErrCardPurpose},
		"backup-recovery, sign":      {listed("backup-recovery", "ECDH-P384", "sign"), port.ErrCardPurpose},
		"x509-root that agrees":      {listed("x509-root", "ECDH-P384", "agree"), port.ErrCardPurpose},
		"x509-root, another":         {listed("x509-root", "ES256", "sign"), port.ErrCardPurpose},
		"ssh-break-glass":            {listed("ssh-break-glass", "ES384", "sign"), port.ErrCardPurpose},
	} {
		c := newCard(t, tc.listed)
		k, err := port.NewKey(context.Background(), c, tc.listed.Name)
		if k != nil || !errors.Is(err, tc.want) {
			t.Errorf("%s: NewKey = %v, %v, want %v", label, k, err, tc.want)
		}
		if c.count("Sign") != 0 {
			t.Errorf("%s: a signature was asked for: %v", label, c.calls)
		}
	}
	// The root of X.509 is served like the primary: the signer asks on for its public key.
	c := newCard(t, listed("x509-root", "ES384", "sign"))
	if _, err := port.NewKey(context.Background(), c, "x509-root"); errors.Is(err, port.ErrCardPurpose) || c.count("PublicKey") != 1 {
		t.Errorf("x509-root: %v, calls %v", err, c.calls)
	}
}

func TestNewKeyOfTheCardPrimarySigns(t *testing.T) {
	k, err := port.NewKey(context.Background(), named{newCard(t, primary())}, port.PurposeOpenPGPPrimary)
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	if k.Kind() != keystore.KindPIV || k.Copyable() {
		t.Errorf("the key says kind %q, copyable %v", k.Kind(), k.Copyable())
	}
	digest := sha512.Sum384([]byte("x"))
	if _, err := k.Sign(nil, digest[:], crypto.SHA384); err != nil {
		t.Errorf("Sign: %v", err)
	}
}

func TestNewKeyInACardStoreRefusesWhatTheTableDoesNotName(t *testing.T) {
	cases := map[string]func(p *keyv1alpha1.PurposeInfo){
		"another name":      func(p *keyv1alpha1.PurposeInfo) { p.Name = purposeName },
		"another algorithm": func(p *keyv1alpha1.PurposeInfo) { p.Algorithm = "ES256" },
		"no touch":          func(p *keyv1alpha1.PurposeInfo) { p.Touch = false },
		"no operation":      func(p *keyv1alpha1.PurposeInfo) { p.Operations = nil },
		"agree too":         func(p *keyv1alpha1.PurposeInfo) { p.Operations = []string{"agree", "sign"} },
	}
	for label, edit := range cases {
		listed := primary()
		edit(listed)
		c := newCard(t, listed)
		k, err := port.NewKey(context.Background(), c, listed.Name)
		if k != nil || !errors.Is(err, port.ErrCardPurpose) {
			t.Errorf("%s: NewKey = %v, %v, want ErrCardPurpose", label, k, err)
		}
		if c.count("PublicKey") != 0 || c.count("Sign") != 0 {
			t.Errorf("%s: the store was asked for more than what it is: %v", label, c.calls)
		}
	}
	other := primary()
	other.Name = "another"
	if _, err := port.NewKey(context.Background(), newCard(t, other), port.PurposeOpenPGPPrimary); !errors.Is(err, signer.ErrPurpose) {
		t.Errorf("a primary that the store does not serve: %v, want ErrPurpose", err)
	}
}

func TestBirthInACardStoreMakesNoKey(t *testing.T) {
	c := newCard(t, primary())
	c.exists = false
	k, err := port.Birth(context.Background(), c, port.PurposeOpenPGPPrimary)
	if k != nil || !errors.Is(err, port.ErrCardBirth) {
		t.Errorf("Birth = %v, %v, want ErrCardBirth", k, err)
	}
	if c.count("PublicKey") != 0 || c.count("Ensure") != 0 {
		t.Errorf("the store was asked for more than what it is: %v", c.calls)
	}
}
