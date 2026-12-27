package personalstate_test

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The state after a renewal holds the new ends and the subkeys that were bound, each once.
func TestTheStateAfterARenewal(t *testing.T) {
	b := mkBorn(t)
	card := severaltest.Card{Name: "day", Serial: "7000001"}
	sign := b.BindCard("B", "sign", "work", card, true, severaltest.Born.AddDate(0, 0, 1))
	made := b.Make("B", 1, severaltest.Born.AddDate(0, 0, 2))
	before := mkState(t, b)
	for n := 1; n <= 2; n++ {
		at := severaltest.Born.AddDate(n, 0, 0)
		b.Renew(severaltest.Renewal{By: "B", At: at, Self: n == 2, Standbys: []string{"C"}, Subkeys: []severaltest.RenewedItem{
			{Object: "delegations/work", Key: sign}, {Object: "openpgp/encryption", Key: made.Fingerprint},
		}})
		st := mkState(t, b)
		subkeys := st.Published().Subkeys
		if len(subkeys) != len(before.Published().Subkeys) {
			t.Fatalf("renewal %d: %d subkeys, before %d", n, len(subkeys), len(before.Published().Subkeys))
		}
		for _, fp := range []string{sign, made.Fingerprint} {
			i := slices.IndexFunc(subkeys, func(s personalstate.Subkey) bool { return s.Fingerprint == fp })
			if i < 0 || subkeys[i].Revoked || !subkeys[i].End.Equal(at.AddDate(0, 13, 0)) {
				t.Errorf("renewal %d: %s: %+v", n, fp, subkeys)
			}
		}
		if !slices.Equal(st.OldCards, before.OldCards) || st.Fingerprint != before.Fingerprint {
			t.Errorf("renewal %d: old cards %v, fingerprint %s", n, st.OldCards, st.Fingerprint)
		}
		if cur := st.EncryptionOf(st.Published()).Current; cur == nil || cur.Fingerprint != made.Fingerprint {
			t.Errorf("renewal %d: the encryption key is %+v", n, cur)
		}
	}
}
