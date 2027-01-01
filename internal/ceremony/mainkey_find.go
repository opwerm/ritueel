package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether main keys of a person are to be born: the published key and the standby, each on its own root card, in
// one ceremony that the adopted key certifies (record 0008, rule 19), or one new standby (rule 34). For a person who had no key before, no adopted key
// certifies anything (record 0027).

// ReasonBirthStopped is a closed birth that stands in the way of a new one: its files hold the labels of the root
// file, or it may have left a key on a card that the new birth does not use.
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
// found.Key is nil only for a root file that says that there was no key before ([findFirstBirth]).
func planMainKeys(found *Found, fsys fsx.FS, cardFiles []*wanted.Card, userIDs *wanted.UserIDs, sealed map[string]personalstate.RootCardSealed) error {
	root, key := found.Root, found.Key
	if publishedOf(key) != nil {
		if pair := wantedPair(root, key); pair != nil {
			return planNewPair(found, fsys, cardFiles, userIDs, sealed, pair)
		}
		// the keys are born, and [checkPublishedRoot] held the root file to them; a standby may be due
		return planStandby(found, fsys, cardFiles, userIDs, sealed)
	}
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
	if published.First != (key == nil) {
		return errors.New("the root file and the history do not agree on the adopted key, so the birth is not planned; nothing was written")
	}
	if key != nil && published.Replaces != key.Label {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path,
			Msg: fmt.Sprintf("replaces of the published key %s is %s, and the key that it replaces is %s: write replaces: %s", published.Label, published.Replaces, key.Label, key.Label)})
	}
	note := func(format string, args ...any) {
		found.Notes = append(found.Notes, mainKeyNote+fmt.Sprintf(format, args...))
	}
	if standby == nil {
		note("is not due: the root file lists no key of the role standby, and one ceremony makes it with the key %s; add the standby and its root card", published.Label)
		return nil
	}
	if key != nil && key.Revoked {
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
	due := &dueMainKeys{root: root.Name, plan: files.MainKeyBirthPlan{Reasons: reasonWords(root.RevocationReasons())}}
	if published.First {
		due.plan.NoEarlierKey = true
	} else {
		ends := ""
		if key.HasEnd {
			ends = timeText(key.End)
		}
		due.overlap = published.OverlapUntil
		due.plan.Adopted = &files.MainKeyAdopted{Label: key.Label, Fingerprint: key.Fingerprint, Ends: ends}
		due.plan.OverlapUntil = published.OverlapUntil.String()
	}
	for i, k := range born {
		if err := addBornKey(found, due, userIDs, k, cards[i], adopted[i]); err != nil {
			return err
		}
	}
	return finishBirth(found, fsys, due)
}

// otherRowsRefusal refuses a card file that declares, as a row of another bundle, the row that the adoption of the card recorded for this one.
func otherRowsRefusal(c *wanted.Card, row int64) error {
	if !slices.Contains(c.OtherRows, int(row)) {
		return nil
	}
	return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: c.File.Path,
		Msg: fmt.Sprintf("other_rows holds row %d, and the adoption of the card recorded that row for this bundle", row)})
}

// addBornKey adds to the birth the key k on the card c, whose adoption is s, and the change and the card file that go with it.
func addBornKey(found *Found, due *dueMainKeys, userIDs *wanted.UserIDs, k *wanted.Key, c *wanted.Card, s *personalstate.SealedRootCard) error {
	ids, err := mainKeyUserIDs(*found.Settings.Person, userIDs, k)
	if err != nil {
		return err
	}
	return appendBornKey(found, due, k, c, s, ids)
}

// appendBornKey is [addBornKey] with the texts of the user IDs that are already known.
func appendBornKey(found *Found, due *dueMainKeys, k *wanted.Key, c *wanted.Card, s *personalstate.SealedRootCard, ids []string) error {
	if err := otherRowsRefusal(c, s.Row); err != nil {
		return err
	}
	due.plan.Keys = append(due.plan.Keys, files.MainKeyPlan{
		Label: k.Label, Role: string(k.Role), Card: c.Name, Serial: c.SerialKey(), Row: s.Row, Slot: files.RootCardSlots(s.Row)[1],
		Algorithm: files.MainKeyAlgorithm, PINPolicy: files.MainKeyPINPolicy, TouchPolicy: files.MainKeyTouchPolicy,
		UserIDs: ids, Needs: files.NeedsOfMainKey(), SealedFile: s.File, CardSteps: files.StepsOfMainKey(false),
	})
	found.Applies = append(found.Applies, Change{Change: files.ChangeMakeMainKey, Object: found.Root.Name + "/" + k.Label})
	found.Wanted = append(found.Wanted, c.File)
	return nil
}

// finishBirth adds what a closed birth left, holds the folders of the birth to be free, and puts the birth into found.
func finishBirth(found *Found, fsys fsx.FS, due *dueMainKeys) error {
	facts := found.Facts
	if err := planHalfBorn(facts, &due.plan); err != nil {
		return err
	}
	if err := checkBirthFolders(fsys, facts, &due.plan); err != nil {
		return err
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.mainKeys = due
	return nil
}

// adoptedCertifies reports whether the adopted key certifies a new key: the bundle has one, and it is not revoked. Every bundle has one but that of a
// person who had no key before, which says so ([personalstate.State.NoEarlierKey]).
func adoptedCertifies(key *personalstate.State) bool {
	return !key.NoEarlierKey && !key.Adopted().Revoked
}

// standbyNote starts every note about a new standby that is not planned.
const standbyNote = "the birth of a new standby main key "

// planStandby turns found into the birth of one new standby (record 0008, rule 34), when it is due: the published key is not revoked, no standby
// stands behind it, and the root file asks for a new one on an adopted root card. The published key certifies it on its card, and the adopted key
// too while that is not revoked. Each fact of the published key comes from the history.
func planStandby(found *Found, fsys fsx.FS, cardFiles []*wanted.Card, userIDs *wanted.UserIDs, sealed map[string]personalstate.RootCardSealed) error {
	root, key := found.Root, found.Key
	if !key.StandbyDue() {
		return nil
	}
	p := key.Published()
	note := func(format string, args ...any) {
		found.Notes = append(found.Notes, standbyNote+fmt.Sprintf(format, args...))
	}
	k := newStandby(root, cardFiles, key)
	if k == nil {
		t, err := Env{Now: found.now}.now()
		if err != nil {
			return err
		}
		why, err := standbyEndsWhy(key, adoptedCertifies(key), t)
		if err != nil {
			return err
		}
		if why != "" {
			note("is due, since no standby stands behind the published key %s, but it cannot be planned: %s", p.Label, why)
			return nil
		}
		note("is due, since no standby stands behind the published key %s: write a key of the role standby in the root file, with a new label, on a root card that has held no key of this bundle. It takes the place of the entry of a revoked standby", p.Label)
		return nil
	}
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(format, args...)})
	}
	if slices.ContainsFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == k.Label }) {
		return refuse("the label %s is that of a main key of the bundle: give the new standby a label that no key has had", k.Label)
	}
	j := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == k.Card })
	if j < 0 {
		return fmt.Errorf("the card file of %s was not read, so the birth is not planned; nothing was written", jsonset.EscapeExact(k.Card))
	}
	c := cardFiles[j]
	serial, name := c.SerialKey(), jsonset.EscapeExact(c.Name)
	// A defence only for the published key: the reader of the wanted files refuses one card for both keys first.
	if i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.CardSerial == serial && !m.Revoked }); i >= 0 {
		return refuse("the card %s of the key %s holds the key %s, which is not revoked: name another root card for the new standby", name, k.Label, key.MainKeys[i].Label)
	}
	day, err := dayCardSerial(fsys, found, serial)
	if err != nil {
		return err
	}
	if day {
		return refuse("the card %s of the key %s was written as a day-to-day card, and such a card is never a root card: name another root card", name, k.Label)
	}
	s := sealed[serial].Current
	if s == nil || s.Card != c.Name || s.Generation != int64(c.AdminPINGeneration) {
		note("waits: the root card %s is not adopted", name)
		return nil
	}
	if len(found.Applies) > 0 {
		note("waits: run apply again after this ceremony")
		return nil
	}
	slots := files.RootCardSlots(s.Row)
	if slots == nil {
		return refuse("the adoption of the card %s names no row of a root card: name another root card for the new standby", name)
	}
	for _, m := range key.MainKeys {
		if other := files.RootCardSlots(m.Row); m.CardSerial == serial && other != nil && other[1] == slots[1] {
			return refuse("the slot of the card %s that the new standby %s would take holds the key %s in the history: name another root card", name, k.Label, m.Label)
		}
	}
	certifier, card, err := standbyCertifier(found, cardFiles, sealed, p)
	if err != nil {
		return err
	}
	due := &dueMainKeys{root: root.Name, plan: files.MainKeyBirthPlan{Certifier: certifier, NoEarlierKey: key.NoEarlierKey,
		Reasons: reasonWords(root.RevocationReasons())}}
	if a := key.Adopted(); adoptedCertifies(key) {
		ends := ""
		if a.HasEnd {
			ends = timeText(a.End)
		}
		due.plan.Adopted = &files.MainKeyAdopted{Label: a.Label, Fingerprint: a.Fingerprint, Ends: ends}
	}
	found.Wanted = append(found.Wanted, card.File)
	if err := addBornKey(found, due, userIDs, k, c, s); err != nil {
		return err
	}
	return finishBirth(found, fsys, due)
}

// dayCardSerial reports whether the history holds a set-up, a load or a subkey of the card with the serial, as of a day-to-day card.
func dayCardSerial(fsys fsx.FS, found *Found, serial string) (bool, error) {
	for id := range found.Facts.Cards {
		if id.Serial == serial {
			return true, nil
		}
	}
	for id := range found.Facts.Loads {
		if id.Serial == serial {
			return true, nil
		}
	}
	written, err := found.Key.WrittenCards(fsys)
	if err != nil {
		return false, fmt.Errorf("nothing was written: %w", err)
	}
	return found.Key.OldCard(serial) || slices.Contains(written, serial), nil
}

// standbyCertifier is the published key p and its root card as a plan names them. The label, the fingerprint, the serial and the row are those of the
// trust set, and the card file that the root file names must be the one that the adoption of that card names, for that row.
func standbyCertifier(found *Found, cardFiles []*wanted.Card, sealed map[string]personalstate.RootCardSealed, p *personalstate.MainKey) (*files.MainKeyCertifier, *wanted.Card, error) {
	name := jsonset.EscapeExact(found.publishedCard)
	j := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == found.publishedCard })
	s, slots := sealed[p.CardSerial].Current, files.RootCardSlots(p.Row)
	if j < 0 || cardFiles[j].SerialKey() != p.CardSerial || s == nil || s.Card != found.publishedCard || s.Row != p.Row || slots == nil {
		return nil, nil, refused(ReasonBirthNotDue, "the published key %s is on the card with serial %s, row %d, and the card file %s and the adoption of that card do not say the same: write the card file of the adoption in the root file",
			p.Label, jsonset.EscapeExact(p.CardSerial), p.Row, name)
	}
	if err := otherRowsRefusal(cardFiles[j], p.Row); err != nil {
		return nil, nil, err
	}
	return &files.MainKeyCertifier{Label: p.Label, Fingerprint: p.Fingerprint, Card: found.publishedCard, Serial: p.CardSerial, Row: p.Row,
		Slot: slots[1]}, cardFiles[j], nil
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
