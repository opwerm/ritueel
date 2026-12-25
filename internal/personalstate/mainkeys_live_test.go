package personalstate

import (
	"testing"
	"time"
)

func TestAKeyOrASubkeyMadeAfterNowIsNotLive(t *testing.T) {
	now := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	key := func(primary, subkey time.Time) *MainKey {
		return &MainKey{Created: primary, Subkeys: []Subkey{{Capabilities: []string{"sign"}, Created: subkey}}}
	}
	within, beyond := now.Add(ClockSkewTolerance), now.Add(ClockSkewTolerance+time.Second)
	if !key(within, within).live("sign", now) {
		t.Error("a key made within the tolerance is live")
	}
	if key(beyond, now).live("sign", now) {
		t.Error("a primary made after now is not live")
	}
	if key(now, beyond).live("sign", now) {
		t.Error("a subkey made after now is not live")
	}
}
