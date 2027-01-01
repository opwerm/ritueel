package ceremony

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether a new pair of main keys is to be born: a new published key and its standby, which replace the
// published key of today (record 0035). One ceremony makes both, as the first birth does. The published key of today certifies both on its card.

// newPairNote starts every note about a new pair that is not planned.
const newPairNote = "the birth of a new pair of main keys "

// hasLabel reports whether a main key of the bundle has the label. A label names one key for ever.
func hasLabel(key *personalstate.State, label string) bool {
	return slices.ContainsFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == label })
}

// wantedPair is the entry of the root file that asks for a new pair: a key of the role published that the bundle does not hold, whose member replaces
// names the published key of today. It is nil when the root file asks for none.
func wantedPair(root *wanted.Root, key *personalstate.State) *wanted.Key {
	p := publishedOf(key)
	if p == nil {
		return nil
	}
	for _, k := range root.Keys() {
		if k.Role == wanted.RolePublished && k.Replaces == p.Label && !hasLabel(key, k.Label) {
			return &k
		}
	}
	return nil
}

// checkPairRoot holds a root file that asks for a new pair to the bundle, and returns the name of the card file of the published key of today. The
// file lists the new pair, and may still list the published key of today. That key has its card in the history, so the card file is found by its
// serial number.
func checkPairRoot(root *wanted.Root, cards []*wanted.Card, key *personalstate.State) (string, error) {
	p := key.Published()
	refuse := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(format, args...)})
	}
	for _, k := range root.Keys() {
		if k.Role == wanted.RoleStandby && hasLabel(key, k.Label) {
			return refuse("key %s is a main key of the bundle already, and a new pair has a standby of its own. Take the entry of key %s out, which ends nothing, and write a new standby with a label that no key has had",
				k.Label, k.Label)
		}
	}
	if err := checkReplacedEntry(root, cards, key); err != nil {
		return "", err
	}
	i := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.SerialKey() == p.CardSerial })
	if i < 0 {
		return refuse("the published key %s certifies the new pair on its root card, serial %s, and no card file in %s has that serial: keep the card file of that card",
			p.Label, jsonset.EscapeExact(p.CardSerial), wanted.CardsDir)
	}
	return cards[i].Name, nil
}

// checkReplacedEntry holds the entry of the published key that a new pair replaces, when the root file still lists it, to the card of that key.
func checkReplacedEntry(root *wanted.Root, cards []*wanted.Card, key *personalstate.State) error {
	old, ok := root.Replaced()
	if !ok {
		return nil
	}
	i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == old.Label && m.Role != personalstate.RoleAdopted })
	j := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.Name == old.Card })
	if i >= 0 && j >= 0 && cards[j].SerialKey() == key.MainKeys[i].CardSerial {
		return nil
	}
	return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path,
		Msg: fmt.Sprintf("the entry of the key %s, which a new pair replaces, does not name the root card that holds that key: write it as it was, or take it out, which ends nothing", old.Label)})
}

// planNewPair turns found into the birth of the new pair that the root file asks for, when it is due: no earlier published key waits for its end, the
// published key of today and its day-to-day keys live through the overlap, both new root cards are adopted, and nothing else is to be applied. A birth
// that is not due gets a note that says why.
func planNewPair(found *Found, fsys fsx.FS, cardFiles []*wanted.Card, userIDs *wanted.UserIDs, sealed map[string]personalstate.RootCardSealed, published *wanted.Key) error {
	root, key, p := found.Root, found.Key, found.Key.Published()
	note := func(format string, args ...any) {
		found.Notes = append(found.Notes, newPairNote+fmt.Sprintf(format, args...))
	}
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(format, args...)})
	}
	keys := root.Keys()
	i := slices.IndexFunc(keys, func(k wanted.Key) bool { return k.Role == wanted.RoleStandby })
	if i < 0 {
		note("is not due: the root file lists no key of the role standby, and one ceremony makes it with the key %s; add the standby, with a new label and a root card of its own", published.Label)
		return nil
	}
	born := []*wanted.Key{published, &keys[i]}
	t, err := Env{Now: found.now}.now()
	if err != nil {
		return err
	}
	why, renew, err := pairEndsWhy(key, published.Label, published.OverlapUntil, t)
	if err != nil {
		return err
	}
	if why != "" {
		note("is not due: %s", why)
		if renew {
			found.pairUntil = overlapEnd(published.OverlapUntil)
		}
		return nil
	}
	var cards []*wanted.Card
	var adopted []*personalstate.SealedRootCard
	waits := false
	for _, k := range born {
		j := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == k.Card })
		if j < 0 {
			return fmt.Errorf("the card file of %s was not read, so the birth is not planned; nothing was written", jsonset.EscapeExact(k.Card))
		}
		c := cardFiles[j]
		serial, name := c.SerialKey(), jsonset.EscapeExact(c.Name)
		if i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.CardSerial == serial && !m.Revoked }); i >= 0 {
			return refuse("the card %s of the key %s holds the key %s, which is not revoked: name another root card for the new key", name, k.Label, key.MainKeys[i].Label)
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
			waits = true
			continue
		}
		slots := files.RootCardSlots(s.Row)
		if slots == nil {
			return refuse("the adoption of the card %s names no row of a root card: name another root card for the new key", name)
		}
		for _, m := range key.MainKeys {
			if other := files.RootCardSlots(m.Row); m.CardSerial == serial && other != nil && other[1] == slots[1] {
				return refuse("the slot of the card %s that the new key %s would take holds the key %s in the history: name another root card", name, k.Label, m.Label)
			}
		}
		cards, adopted = append(cards, c), append(adopted, s)
	}
	switch {
	case waits:
		return nil
	case len(found.Applies) > 0:
		note("waits: run apply again after this ceremony")
		return nil
	// A defence only: the reader of the wanted files refuses one card for two keys first.
	case cards[0].SerialKey() == cards[1].SerialKey():
		return refuse("the two new keys are on one card: each needs a root card of its own")
	}
	certifier, card, err := standbyCertifier(found, cardFiles, sealed, p)
	if err != nil {
		return err
	}
	due := &dueMainKeys{root: root.Name, overlap: published.OverlapUntil, plan: files.MainKeyBirthPlan{Certifier: certifier,
		OverlapUntil: published.OverlapUntil.String(), Reasons: reasonWords(root.RevocationReasons())}}
	found.Wanted = append(found.Wanted, card.File)
	for i, k := range born {
		if err := addBornKey(found, due, userIDs, k, cards[i], adopted[i]); err != nil {
			return err
		}
	}
	return finishBirth(found, fsys, due)
}

// overlapEnd is the end of the day until, from which on the overlap is over.
func overlapEnd(until wanted.Date) time.Time { return until.Time().Add(24 * time.Hour) }

// pairEndsWhy says why the new pair with the published key of the label cannot be born at the time t, or "" (record 0035): one replacement goes on at a
// time, and nothing under the published key of today is renewed after the birth, so that key and the day-to-day keys that it binds live to the end of the
// overlap. renew is true when a renewal before the birth can give them the later end.
func pairEndsWhy(key *personalstate.State, label string, until wanted.Date, t time.Time) (why string, renew bool, err error) {
	p, ends := key.Published(), overlapEnd(until)
	if old := key.Replaced(); old != nil {
		return fmt.Sprintf("the key %s, whose place the key %s took, is not ended yet, and one replacement goes on at a time: end it first with ritueel revoke %s, when its day is over", old.Label, p.Label, old.Label), false, nil
	}
	if !until.Time().After(t) {
		return fmt.Sprintf("overlap_until of the key %s is %s, and that day is not after this ceremony: write the day the overlap ends, as YYYY-MM-DD, in the root file", label, until), false, nil
	}
	var early []string
	if p.HasEnd && p.End.Before(ends) {
		early = append(early, fmt.Sprintf("the key %s itself at %s", p.Label, timeText(p.End)))
	}
	current := ""
	if c := key.EncryptionOf(p).Current; c != nil {
		current = c.Fingerprint
	}
	for _, s := range p.Subkeys {
		old := slices.Contains(s.Capabilities, "encrypt") && !strings.EqualFold(s.Fingerprint, current) // a newer one replaced it, and it ends as it is
		if s.Revoked || !s.HasEnd || !s.End.After(t) || !s.End.Before(ends) || old {
			continue
		}
		early = append(early, fmt.Sprintf("its key %s (%s) at %s", s.Fingerprint, strings.Join(s.Capabilities, ", "), timeText(s.End)))
	}
	if len(early) == 0 {
		return "", false, nil
	}
	why = fmt.Sprintf("the overlap ends on %s, and under the key %s these end before that day is over: %s. Nothing under that key is renewed after the birth", until, p.Label, strings.Join(early, "; "))
	reach, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return "", false, fmt.Errorf("the end of a renewal cannot be computed: %w", err)
	}
	if ends.After(reach) {
		return why + fmt.Sprintf(", and a renewal now would end at %s, so write an earlier day in overlap_until", timeText(reach)), false, nil
	}
	return why + ", so ritueel apply renews them first. A key that it cannot renew, end with ritueel revoke, or write an earlier day in overlap_until", true, nil
}
