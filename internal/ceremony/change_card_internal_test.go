package ceremony

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// A plan with births for a card whose records name no sealed file is refused: there is no Admin PIN to read.
func TestARunWithNoRecordOfASealedFileIsRefused(t *testing.T) {
	t.Parallel()
	r := &run{
		plan:        &PlanOut{Bindings: &Bindings{CardSerial: "1", Subkeys: []PlanSubkey{{Card: "day"}}}},
		changeFacts: &personalstate.Facts{},
	}
	err := r.findCardSealed(&changePrep{})
	var refusal *RefusedError
	if !errors.As(err, &refusal) || len(refusal.Reasons) != 1 || refusal.Reasons[0] != ReasonSealedMissing {
		t.Fatalf("got %v", err)
	}
	if strings.Count(refusal.Msg, "nothing was written") != 1 {
		t.Errorf("words: %s", refusal.Msg)
	}
}

// Each rule of holdSlot: which key in the slot of a birth a run may destroy.
func TestASlotIsHeldToWhatThePlanNames(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := spkiDigest(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := openpgpapp.PublicKey{Algorithm: openpgpapp.ECDSAP384, Bytes: raw}
	named := CardBirth{Place: "12345678/signature", Destroys: []OldKey{{PublicKeySHA256: digest}}}
	other := CardBirth{Place: "12345678/signature", Destroys: []OldKey{{PublicKeySHA256: "0000"}}}
	lost := CardBirth{Place: "12345678/signature", Unjournaled: []string{"x"}}
	held := func(fp byte, mismatch bool) daycard.State {
		var st daycard.State
		s := &st.Slots[0]
		s.Origin, s.Touch, s.Public, s.FingerprintMismatch = openpgpapp.KeyGenerated, openpgpapp.TouchOff, public, mismatch
		s.Fingerprint = [20]byte{fp}
		return st
	}
	imported := func(fp byte) daycard.State {
		st := held(fp, false)
		st.Slots[0].Origin = openpgpapp.KeyImported
		return st
	}
	for name, x := range map[string]struct {
		birth     CardBirth
		state     daycard.State
		bound     bool
		ok, noted bool
		journal   bool // the key that may be destroyed is one that a journal lists
	}{
		"a key that the plan names":               {birth: named, state: held(1, false), ok: true, journal: true},
		"a key that the plan names, bound":        {birth: named, state: held(1, false), bound: true},
		"another key":                             {birth: other, state: held(1, false)},
		"an imported key that the plan names":     {birth: named, state: imported(1)},
		"an imported key with no fingerprint":     {birth: lost, state: imported(0)},
		"another key with no fingerprint":         {birth: other, state: held(0, true)},
		"a lost key with no fingerprint":          {birth: lost, state: held(0, false), ok: true},
		"a lost key under a wrong fingerprint":    {birth: lost, state: held(1, true), ok: true},
		"a key with its own fingerprint":          {birth: lost, state: held(1, false)},
		"a subkey with no fingerprint":            {birth: lost, state: held(0, false), bound: true},
		"an empty slot":                           {birth: CardBirth{Place: named.Place}, state: emptySlot(), ok: true},
		"an empty slot where a key was to go":     {birth: named, state: emptySlot(), ok: true, noted: true},
		"an empty slot where a key may have been": {birth: lost, state: emptySlot(), ok: true, noted: true},
	} {
		bound := map[string]bool{}
		if x.bound {
			bound[digest] = true
		}
		replaced, note, err := holdSlot(x.birth, x.state, bound)
		var refusal *RefusedError
		if !x.ok {
			if !errors.As(err, &refusal) || refusal.Reasons[0] != ReasonSlotOccupied || replaced != nil {
				t.Errorf("%s: %+v, %v", name, replaced, err)
			}
			// a bound key is refused as a key of the certificate, whatever fingerprint the slot shows
			if x.bound && !strings.Contains(err.Error(), "holds a subkey of the certificate") {
				t.Errorf("%s: the words %v", name, err)
			}
			continue
		}
		if err != nil || (note != "") != x.noted {
			t.Errorf("%s: note %q, %v", name, note, err)
			continue
		}
		empty := x.state.Slots[0].Origin == openpgpapp.KeyAbsent
		switch {
		case empty && replaced != nil:
			t.Errorf("%s: a key to destroy in an empty slot", name)
		case !empty && x.journal && (replaced.DestroyKeyInNoJournal != nil || replaced.Public.Algorithm == 0):
			t.Errorf("%s: %+v", name, replaced)
		case !empty && !x.journal && (replaced.DestroyKeyInNoJournal == nil || replaced.Public.Algorithm != 0):
			t.Errorf("%s: %+v", name, replaced)
		}
	}
}

func emptySlot() daycard.State {
	var st daycard.State
	st.Slots[0].Origin, st.Slots[0].Touch = openpgpapp.KeyAbsent, openpgpapp.TouchOff
	return st
}
