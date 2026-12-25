package ceremony_test

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// A card that was used before its set-up: it holds keys that another program made, and no set-up is on record. apply plans the set-up, takes the typed
// Admin PIN and leaves the keys of the card as they were.
func TestASetUpRunOfACardThatAlreadyHasAKey(t *testing.T) {
	ceremony.PlanCardSetups(t, true)
	w := cgNew(t)
	w.asNew = true
	w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
	k := cdNewCard(t, w.now, openpgpcardtest.Options{})
	for i, slot := range []openpgpcardtest.Slot{openpgpcardtest.Signature, openpgpcardtest.Authentication} {
		k.card.SetKey(slot, openpgpcardtest.Key{Fingerprint: [20]byte{byte(i + 1)}, Created: time.Unix(1_700_000_000, 0)})
	}
	signing := cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature))
	authentication := cdDigest(t, k.card.PublicKey(openpgpcardtest.Authentication))
	h := &suHand{card: k.card}
	written := h.sent(0xDA)
	a := suPerson()
	a.pin = cdAdminPIN
	_, done, err := w.suRun(h, a)
	if err != nil {
		t.Fatalf("the set-up: %v", err)
	}
	path, pin := w.suSetUp("after the set-up", h, done)
	if a.count("current false") != 1 || signing == "" {
		t.Errorf("the calls %v, the signing key %q", a.calls, signing)
	}
	if cdDigest(t, k.card.PublicKey(openpgpcardtest.Signature)) != signing ||
		cdDigest(t, k.card.PublicKey(openpgpcardtest.Authentication)) != authentication || h.sent(0xDA) != written {
		t.Error("the set-up touched the keys of the card")
	}
	w.suNoSecret(nil, pin, suPass, cdAdminPIN)
	if files := w.suFiles(); len(files) != 1 || files[0] != path {
		t.Errorf("the sealed files %v", files)
	}
}
