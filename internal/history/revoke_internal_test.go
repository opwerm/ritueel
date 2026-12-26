package history

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// The refusals of a record of revoke that come before any certificate is read. No set that is judged whole reaches
// them all, so they are held here.
func TestARecordOfRevokeIsHeldToTheSetBefore(t *testing.T) {
	ck := &checker{mainKeys: []personalset.MainKey{{Label: "A", Fingerprint: "a", Adopted: true}, {Label: "B", Fingerprint: "b"}}}
	n := &revokeNote{key: files.RevokedKey{Label: "B", Fingerprint: "b", BaseSet: "trust/base"}, root: files.PlanRoot{Label: "B", OpenPGP: "b"}}
	set := map[string][]byte{"a": {1}, "b": {2}}
	vouches := map[string]personalset.Vouch{"v": {SHA256: "1"}}
	for name, c := range map[string]struct {
		before, certs map[string][]byte
		vouches       map[string]personalset.Vouch
		says          string
	}{
		"no set before":             {nil, set, vouches, "base_set"},
		"a set of one key before":   {map[string][]byte{"a": {1}}, set, vouches, "base_set"},
		"a key that is gone":        {set, map[string][]byte{"b": {2}}, vouches, "does not hold the keys"},
		"a key that is new":         {set, map[string][]byte{"a": {1}, "b": {2}, "c": {3}}, vouches, "does not hold the keys"},
		"the key is in neither":     {map[string][]byte{"a": {1}, "c": {3}}, map[string][]byte{"a": {1}, "c": {3}}, vouches, "does not hold the keys"},
		"another vouch file":        {set, set, map[string]personalset.Vouch{"v": {SHA256: "2"}}, "vouch files"},
		"a vouch file that is gone": {set, set, nil, "vouch files"},
		"a vouch file that is new":  {set, set, map[string]personalset.Vouch{"v": {SHA256: "1"}, "w": {SHA256: "1"}}, "vouch files"},
	} {
		if got := ck.revokeDiffers(n, "base", c.before, c.certs, vouches, c.vouches); !strings.Contains(got, c.says) {
			t.Errorf("%s: %q, want %q", name, got, c.says)
		}
	}
}
