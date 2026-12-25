package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether the new main keys of a person are to be born: the published key and the standby, each on its own
// root card, in one ceremony that the adopted key certifies (record 0008, rule 19). All of it is behind the switch [wanted.CardBornKeys].

// ReasonBirthStopped is a history with a closed attempt of a birth: the card may hold a key of that attempt, and this version cannot plan its removal.
const ReasonBirthStopped = "birth-stopped"

// mainKeyNote starts every note about a birth that is not planned.
const mainKeyNote = "the birth of the new main keys "

// dueMainKeys is a birth that is to be planned: everything of the plan that does not depend on the ceremony time.
type dueMainKeys struct {
	plan files.MainKeyBirthPlan
	// root is the name of the root file, and overlap the day that the overlap ends.
	root    string
	overlap wanted.Date
}

// BearsMainKeys reports whether the plan that this Found makes is the birth of the new main keys.
func (f *Found) BearsMainKeys() bool { return f != nil && f.mainKeys != nil }

// planMainKeys turns found into the birth of the two main keys of the root file, when it is due: the root file lists a published key and a standby,
// the adopted key can certify them, both of their root cards are adopted and nothing else is to be applied. A birth that the root file asks for and
// that is not due gets a note that says why. It comes after [planRootCard]: a card is adopted before a key is born on it.
func planMainKeys(found *Found, cardFiles []*wanted.Card, userIDs *wanted.UserIDs, sealed map[string]personalstate.RootCardSealed) error {
	if !wanted.CardBornKeys() {
		return nil
	}
	root, key, facts := found.Root, found.Key, found.Facts
	var published, standby *wanted.Key
	keys := root.Keys()
	for i := range keys {
		switch keys[i].Role {
		case wanted.RolePublished:
			published = &keys[i]
		case wanted.RoleStandby:
			standby = &keys[i]
		}
	}
	if published == nil {
		return nil // the reader of the root file refuses a standby with no published key
	}
	note := func(format string, args ...any) {
		found.Notes = append(found.Notes, mainKeyNote+fmt.Sprintf(format, args...))
	}
	if standby == nil {
		note("is not due: the root file lists no key of the role standby, and one ceremony makes it with the key %s; add the standby and its root card", published.Label)
		return nil
	}
	if key.Revoked {
		note("is not due: the adopted key is revoked, so it cannot certify new keys")
		return nil
	}
	born := []*wanted.Key{published, standby}
	cards := make([]*wanted.Card, len(born))
	adopted := make([]*personalstate.SealedRootCard, len(born))
	waits := false
	for i, k := range born {
		j := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == k.Card })
		if j < 0 {
			return fmt.Errorf("the card file of %s was not read, so the birth is not planned; nothing was written", jsonset.EscapeExact(k.Card))
		}
		c := cardFiles[j]
		s := sealed[c.SerialKey()].Current
		if s == nil || s.Card != c.Name || s.Generation != int64(c.AdminPINGeneration) {
			note("waits: the root card %s is not adopted", jsonset.EscapeExact(c.Name))
			waits = true
		}
		cards[i], adopted[i] = c, s
	}
	switch {
	case waits:
		return nil
	case len(found.Applies) > 0:
		note("waits: run apply again after this ceremony")
		return nil
	// A defence only: the reader of the wanted files refuses one card for both keys first, so no bundle reaches this.
	case cards[0].SerialKey() == cards[1].SerialKey():
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: cards[1].File.Path, Msg: "the published key and the standby are on one card: each needs a root card of its own"})
	}
	if err := halfBornMainKeys(facts.ClosedBirths); err != nil {
		return err
	}
	ends := ""
	if key.HasEnd {
		ends = timeText(key.End)
	}
	due := &dueMainKeys{root: root.Name, overlap: published.OverlapUntil, plan: files.MainKeyBirthPlan{
		Adopted:      files.MainKeyAdopted{Label: key.Label, Fingerprint: key.Fingerprint, Ends: ends},
		OverlapUntil: published.OverlapUntil.String(),
		Reasons:      reasonWords(root.RevocationReasons()),
	}}
	for i, k := range born {
		c, s := cards[i], adopted[i]
		if slices.Contains(c.OtherRows, int(s.Row)) {
			return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: c.File.Path,
				Msg: fmt.Sprintf("other_rows holds row %d, and the adoption of the card recorded that row for this bundle", s.Row)})
		}
		ids, err := mainKeyUserIDs(*found.Settings.Person, userIDs, k)
		if err != nil {
			return err
		}
		due.plan.Keys = append(due.plan.Keys, files.MainKeyPlan{
			Label: k.Label, Role: string(k.Role), Card: c.Name, Serial: c.SerialKey(), Row: s.Row, Slot: files.RootCardSlots(s.Row)[1],
			Algorithm: files.MainKeyAlgorithm, PINPolicy: files.MainKeyPINPolicy, TouchPolicy: files.MainKeyTouchPolicy,
			UserIDs: ids, Needs: files.NeedsOfMainKey(), SealedFile: s.File, CardSteps: files.StepsOfMainKey(),
		})
		found.Applies = append(found.Applies, Change{Change: files.ChangeMakeMainKey, Object: root.Name + "/" + k.Label})
		found.Wanted = append(found.Wanted, c.File)
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.mainKeys = due
	return nil
}

// mainKeyUserIDs are the texts of the user IDs of a key, in the order of its user_ids: the names are those of the person and of want/openpgp.yaml.
func mainKeyUserIDs(person wanted.Person, further *wanted.UserIDs, k *wanted.Key) ([]string, error) {
	var out []string
	for _, address := range k.UserIDs() {
		text := ""
		if strings.EqualFold(person.Address, address) {
			text = personText(person)
		}
		if further != nil {
			for _, u := range further.Entries() {
				if !u.Retire && strings.EqualFold(u.Address, address) {
					text = openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text()
				}
			}
		}
		if text == "" {
			return nil, fmt.Errorf("a user ID of the key %s has no name in the wanted files, so the birth is not planned; nothing was written", k.Label)
		}
		out = append(out, text)
	}
	return out, nil
}

// halfBornMainKeys is the place where the closed attempts of a birth are judged. A key that such an attempt made is never used, and its slot is to be
// emptied before new keys are born. The journal of the attempt is not read for that yet, so a history with one is refused.
func halfBornMainKeys(closed []string) error {
	if len(closed) == 0 {
		return nil
	}
	return refused(ReasonBirthStopped, "a birth of new main keys was started and closed (history/%s): a root card may hold a key of that attempt, "+
		"and this version cannot plan the removal of that key, so it plans no new birth; nothing was written", jsonset.EscapeExact(closed[len(closed)-1]))
}
