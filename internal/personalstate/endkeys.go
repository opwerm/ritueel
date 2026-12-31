package personalstate

import (
	"slices"
	"time"
)

// This file says of day-to-day keys what a plan needs that ends them one by one (record 0021, rule 11).

// NamedPlace is the delegation that a completed ceremony bound a subkey for, and the name that its card file had then. Card
// is "" for a key that is not on a card. [BoundDelegations] gives the serial of the card, which a plan of the end of a key
// does not hold.
type NamedPlace struct {
	Delegation, Card string
}

// SubkeyDelegations gives, by the fingerprint of the subkey, what it was bound for. An encryption subkey is not in it, and
// neither is a subkey that the adopted key had when it was adopted.
func (st *State) SubkeyDelegations() map[string]NamedPlace {
	out := map[string]NamedPlace{}
	if st.Facts == nil {
		return out
	}
	for _, c := range st.Facts.ran {
		// a renewal binds nothing: its requests are those of the bindings before it
		if c.rec.Closes != nil || kindOfChanges(c.rec) == KindRenewal {
			continue
		}
		for _, r := range c.rec.Requests {
			if r.Policy != nil {
				out[r.Key] = NamedPlace{Delegation: r.Stem, Card: r.Policy.Delegation.Card}
			}
		}
	}
	return out
}

// SubkeyRevoked reports whether a main key of the bundle has revoked its subkey with the fingerprint.
func (st *State) SubkeyRevoked(fingerprint string) bool {
	return slices.ContainsFunc(st.MainKeys, func(k MainKey) bool {
		return slices.ContainsFunc(k.Subkeys, func(s Subkey) bool { return s.Revoked && s.Fingerprint == fingerprint })
	})
}

// EndedAt reports whether the main key is of no use at the time now, because it ended.
func (k *MainKey) EndedAt(now time.Time) bool { return k.HasEnd && !k.End.After(now) }

// LeftWithout gives the capabilities for which the main key has a live subkey at now, and none once the subkeys with the
// fingerprints are revoked. They stand in the order sign, encrypt, authenticate.
func (k *MainKey) LeftWithout(ended []string, now time.Time) []string {
	after := *k
	after.Subkeys = slices.Clone(k.Subkeys)
	for i := range after.Subkeys {
		if slices.Contains(ended, after.Subkeys[i].Fingerprint) {
			after.Subkeys[i].Revoked = true
		}
	}
	var out []string
	for _, what := range []string{"sign", "encrypt", "authenticate"} {
		if k.live(what, now) && !after.live(what, now) {
			out = append(out, what)
		}
	}
	return out
}
