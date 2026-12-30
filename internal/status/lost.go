package status

import (
	"slices"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// Lost says of one card whose subkeys were revoked what is left to do about it: facts, not findings.
type Lost struct {
	Serial string
	// HoldsKey is true when the history records that the card was loaded with the current encryption key. The revocation
	// does not revoke that key.
	HoldsKey bool
	// Card is the name of the card file that still has the serial, and "" when none has. Delegations are those that name
	// that card file.
	Card        string
	Delegations []string
	// Live is true when only a part of the keys of the card was ended, one by one, and another key on it is still valid.
	Live bool
}

// liveOnLost says which of the cards still has a valid key. A card file of the history that cannot be read says nothing here.
func (r *Result) liveOnLost(fsys fsx.FS, st *personalstate.State, now time.Time) {
	for i := range r.Lost {
		live, err := st.CardSubkeys(fsys, r.Lost[i].Serial, now)
		r.Lost[i].Live = err == nil && len(live) > 0
	}
}

// judgeLost adds the cards whose subkeys were revoked, as the history says.
func (r *Result) judgeLost(st *personalstate.State) {
	f := st.Facts
	for _, serial := range st.LostCards {
		l := Lost{Serial: serial}
		if f != nil && f.Encryption.Current != nil {
			current := f.Encryption.Current.Fingerprint
			if p := st.Published(); p != nil {
				if k := st.EncryptionOf(p).Current; k != nil {
					current = k.Fingerprint
				}
			}
			for id := range f.Cards {
				if wanted.SerialKey(id.Serial) != serial {
					continue
				}
				if loaded, ok := f.LoadedOf(id.Name, id.Serial); ok && loaded.Key.Fingerprint == current && !st.SubkeyRevoked(current) {
					l.HoldsKey = true
				}
			}
		}
		r.Lost = append(r.Lost, l)
	}
}

// nameLost says which card file and which delegations still name a lost card. Status judges no wanted file: one that
// cannot be read is not named, and apply says what is wrong with it.
func (r *Result) nameLost(fsys fsx.FS) {
	if len(r.Lost) == 0 {
		return
	}
	names, err := wanted.ListCardNames(fsys)
	if err != nil {
		return
	}
	var delegations []*wanted.Delegation
	if settings, err := wanted.LoadSettings(fsys); err == nil {
		delegations, _ = wanted.ListDelegations(fsys, settings)
	}
	for _, name := range names {
		card, err := wanted.LoadCard(fsys, name)
		if err != nil {
			continue
		}
		i := slices.IndexFunc(r.Lost, func(l Lost) bool { return l.Serial == card.SerialKey() })
		if i < 0 {
			continue
		}
		r.Lost[i].Card = name
		for _, d := range delegations {
			if d.Card == name {
				r.Lost[i].Delegations = append(r.Lost[i].Delegations, d.Name)
			}
		}
		slices.Sort(r.Lost[i].Delegations)
	}
}
