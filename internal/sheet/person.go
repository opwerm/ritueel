package sheet

import (
	"errors"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// person adds the sheets of a person's GPG keys and cards. It reports false when the files of the key cannot be held to
// the history.
func (r *reader) person(insp *history.Inspection) bool {
	st, err := personalstate.ReadFrom(r.fsys, insp)
	if err != nil {
		var fault *personalstate.Error
		if errors.As(err, &fault) && errors.Is(err, personalstate.ErrNoAdoption) && !fault.Unverified.FilesStand {
			return true // there is no key yet
		}
		return false
	}
	cardFiles := r.cardFiles()
	// With one key, it is the adopted key, in the key file that ritueel keeps.
	top := personalstate.MainKey{
		Label: st.Label, Fingerprint: st.Fingerprint, Role: personalstate.RoleAdopted, End: st.End, HasEnd: st.HasEnd,
		Revoked: st.Revoked, Subkeys: st.Subkeys,
	}
	place, kind := "file", "file"
	var standby, brought *personalstate.MainKey
	if p := st.Published(); p != nil {
		top, place, kind = *p, "cards", "card"
		standby = st.LiveStandby()
		brought = st.Adopted()
	}
	if top.Revoked {
		r.note("Your main key is ended. Its sheet is not shown.")
		return true
	}

	mainID := r.id("main")
	k := Key{ID: mainID, Kind: "top", Way: string(guide.KeyGPG), Place: place, Test: st.Test}
	ends := []time.Time{}
	if top.HasEnd {
		ends = append(ends, top.End)
	}
	k.Until = day(earliest(ends...))
	for _, s := range top.Subkeys {
		if !s.Revoked && s.HasEnd {
			ends = append(ends, s.End)
		}
	}
	k.RenewBy = day(earliest(ends...))
	mains := []*personalstate.MainKey{&top}
	if standby != nil {
		mains = append(mains, standby)
	}
	for i, m := range mains {
		name := "key " + m.Label
		if place == "cards" {
			name = rootCardName(m.CardSerial, st.Facts, cardFiles)
			if name == "" {
				name = NotKnown
				r.note(saysCardName)
			} else {
				text := []string{"Your published main key", "Your standby main key"}[i]
				r.onCard(name, rootCardPin, CardKey{ID: mainID, Text: text})
				if !slices.ContainsFunc(k.Cards, func(c KeyCard) bool { return c.ID == name }) {
					k.Cards = append(k.Cards, KeyCard{ID: name, Name: name, Others: []string{}})
				}
			}
		}
		k.Names = append(k.Names, name)
		k.Things = append(k.Things, Thing{Name: name, Kind: kind, Role: "root"})
		k.Fingerprints = append(k.Fingerprints, Fingerprint{Name: name, Text: m.Fingerprint})
	}
	k.Doings = []Doing{
		doing("renew", guide.GoalRenew, guide.KeyGPG, place),
		doing("add-card", guide.GoalAddCard, guide.KeyGPG, place),
		doing("replace", guide.GoalReplace, guide.KeyGPG, place),
		doing("end", guide.GoalEnd, guide.KeyGPG, ""), // the goal ends only a key that was brought along
		doing("publish", guide.GoalPublish, guide.KeyGPG, place),
	}
	lost := doing("lost-card", guide.GoalLostCard, guide.KeyGPG, place)
	if place == "cards" {
		k.Doings = append(k.Doings, lost)
	}

	held := map[string]bool{} // the fingerprints of the subkeys that stand on a card
	signed := r.days(st, cardFiles, &top, lost, held)
	k.Signs = signed
	r.add(k)

	if brought != nil && !brought.Revoked {
		old := Key{
			ID: r.id("old"), Kind: "brought", Way: string(guide.KeyGPG), Place: "file", Test: st.Test,
			Names: []string{NotKnown}, Things: []Thing{{Name: "old key", Kind: "old", Role: "old"}},
			Until: NotKnown, RenewBy: NotKnown,
			Fingerprints: []Fingerprint{{Name: "old key", Text: brought.Fingerprint}},
			Signs:        []string{mainID},
			Doings:       []Doing{doing("end", guide.GoalEnd, guide.KeyGPG, place)},
		}
		if brought.HasEnd {
			old.Until = day(brought.End)
		}
		r.add(old)
	}

	if k := st.Replaced(); k != nil && k.Role == personalstate.RoleReplaced {
		r.add(r.replaced(st, k, mainID, cardFiles))
	}
	r.rootCards(lost)

	places := st.SubkeyDelegations()
	if slices.ContainsFunc(top.Subkeys, func(s personalstate.Subkey) bool {
		if s.Revoked || held[s.Fingerprint] || slices.Contains(s.Capabilities, "encrypt") || s.HasEnd && !s.End.After(r.now) {
			return false
		}
		if places[s.Fingerprint].KeyARN != "" {
			r.note(saysCloudSigning)
			return false
		}
		return true
	}) {
		r.note("Your main key signed for keys that are on no card that ritueel knows.")
	}
	// The day-to-day keys come after the main key in the list.
	slices.SortStableFunc(r.facts.Keys, func(a, b Key) int { return rank(a.Kind) - rank(b.Kind) })
	return true
}

func rank(kind string) int { return slices.Index([]string{"top", "old", "brought", "day"}, kind) }

// replaced is the sheet of the born key k that a new pair of main keys replaced and that is not ended yet. It signed for the
// new main keys and for the day-to-day cards that still work under it.
func (r *reader) replaced(st *personalstate.State, k *personalstate.MainKey, mainID string, cardFiles []*wanted.Card) Key {
	id := r.id("old")
	old := Key{
		ID: id, Kind: "old", Way: string(guide.KeyGPG), Place: "cards", Test: st.Test, Until: NotKnown, RenewBy: NotKnown,
		Signs: []string{mainID}, Doings: []Doing{doing("end", guide.GoalEnd, guide.KeyGPG, "")},
	}
	if k.HasEnd {
		old.Until = day(k.End)
	}
	name := rootCardName(k.CardSerial, st.Facts, cardFiles)
	if name == "" {
		name = NotKnown
		r.note(saysCardName)
	} else {
		r.onCard(name, rootCardPin, CardKey{ID: id, Text: "Your earlier main key"})
		old.Cards = []KeyCard{{ID: name, Name: name, Others: []string{}}}
	}
	old.Names = []string{name}
	old.Things = []Thing{{Name: name, Kind: "card", Role: "root"}}
	old.Fingerprints = []Fingerprint{{Name: name, Text: k.Fingerprint}}
	for _, other := range r.facts.Keys {
		if other.Kind == "day" && other.SignedBy == id {
			old.Signs = append(old.Signs, other.ID)
		}
	}
	return old
}

// days adds the sheets of the day-to-day cards, and returns the ids of those that the main key top signed for. lost is
// what can be done after a loss.
func (r *reader) days(st *personalstate.State, cardFiles []*wanted.Card, top *personalstate.MainKey, lost Doing, held map[string]bool) []string {
	// the cards that a set-up was recorded for, and those that have a card file
	cards := []personalstate.CardID{}
	if st.Facts != nil {
		for id := range st.Facts.Cards {
			cards = append(cards, id)
		}
	}
	for _, c := range cardFiles {
		if c.Kind == wanted.CardDayToDay || c.Kind == wanted.CardRehearsal {
			id := personalstate.CardID{Name: c.Name, Serial: c.SerialKey()}
			if !slices.Contains(cards, id) {
				cards = append(cards, id)
			}
		}
	}
	slices.SortFunc(cards, func(a, b personalstate.CardID) int {
		return strings.Compare(a.Name+" "+a.Serial, b.Name+" "+b.Serial)
	})
	signed := []string{}
	for _, c := range cards {
		subkeys, err := st.CardSubkeys(r.fsys, c.Serial, r.now)
		switch {
		case errors.Is(err, personalstate.ErrNoSuchCard), errors.Is(err, personalstate.ErrRootCard):
			continue // no ceremony wrote this card with a day-to-day key
		case errors.Is(err, personalstate.ErrNothingToRevoke):
			r.note("A day-to-day card holds no valid key. Why its keys ended is not shown.")
			r.onCard(c.Name, dayCardPin, CardKey{})
			continue
		case err != nil:
			r.note("Which keys a day-to-day card holds is not known.")
			continue
		}
		id := r.id(c.Name)
		if slices.ContainsFunc(r.facts.Keys, func(k Key) bool { return k.ID == id }) {
			r.note("Two cards have one name. Only one of them is shown.")
			continue
		}
		k := Key{
			ID: id, Kind: "day", Way: string(guide.KeyGPG), Place: "cards", Test: st.Test,
			Names: []string{c.Name}, Things: []Thing{{Name: c.Name, Kind: "card", Role: "day"}},
			SignedBy: r.id("main"), Doings: []Doing{lost},
		}
		var ends []time.Time
		for _, s := range subkeys {
			held[s.Fingerprint] = true
			k.Fingerprints = append(k.Fingerprints, Fingerprint{Name: s.Capability, Text: s.Fingerprint})
			if s.Under != top.Fingerprint {
				k.SignedBy, k.Under = r.id("old"), true
			}
			for _, m := range append([]personalstate.MainKey{*top}, st.MainKeys...) {
				for _, own := range m.Subkeys {
					if own.Fingerprint == s.Fingerprint && own.HasEnd {
						ends = append(ends, own.End)
					}
				}
			}
		}
		k.Until = day(earliest(ends...))
		k.RenewBy = k.Until
		if !k.Under {
			signed = append(signed, id)
		}
		r.add(k)
		card := r.onCard(c.Name, dayCardPin, CardKey{ID: id, Text: "Your day-to-day keys"})
		card.Under = k.Under
		card.Doings = []Doing{lost}
		if lost.Built {
			card.Lost = &Loss{Keys: len(card.Keys), Cards: "A new day-to-day card takes its place."}
		}
	}
	return signed
}

// rootCards says for the root cards of the main keys what a loss takes. A key that a new pair replaced gets no new card.
func (r *reader) rootCards(lost Doing) {
	for i := range r.facts.Cards {
		card := &r.facts.Cards[i]
		if card.Pin.Which != rootCardPin.Which {
			continue
		}
		card.Doings = []Doing{lost}
		if !lost.Built {
			continue
		}
		card.Lost = &Loss{Keys: len(card.Keys), Cards: "A new card takes its place."}
		if !slices.ContainsFunc(card.Keys, func(k CardKey) bool { return k.ID != r.id("old") }) {
			card.Lost.Cards = "It needs no new card: your new main keys took its place."
		}
	}
}
