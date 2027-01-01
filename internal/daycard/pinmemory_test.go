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
