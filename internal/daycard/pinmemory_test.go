package daycard

import (
	"testing"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// Two runs digest the same PIN of the same card differently: the digest is salted. Nothing outside of the package can
// see this.
func TestTheDigestOfAPINIsSalted(t *testing.T) {
	pin := apdu.NewSecret([]byte("qx7Kw2-tz9"))
	defer pin.Wipe()
	a, b := new(PINMemory), new(PINMemory)
	if a.digest(1, false, pin) == b.digest(1, false, pin) {
		t.Error("two runs have one digest")
	}
}

// After a card was emptied, both of its PINs can be typed again. What is known of another card stays.
func TestTheMemoryForgetsOneCard(t *testing.T) {
	pin := apdu.NewSecret([]byte("qx7Kw2-tz9"))
	defer pin.Wipe()
	m := new(PINMemory)
	m.ForgetCard(1) // nothing is remembered yet
	m.note(1, false, pin)
	m.note(1, true, pin)
	m.note(2, false, pin)
	m.ForgetCard(1)
	if m.has(1, false, pin) || m.has(1, true, pin) || !m.has(2, false, pin) {
		t.Error("not the one card was forgotten")
	}
	m.Wipe()
	m.ForgetCard(2)
	if !m.has(2, false, pin) || !m.ended() {
		t.Error("a wiped memory takes a PIN again")
	}
}
