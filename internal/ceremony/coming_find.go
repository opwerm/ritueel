package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that says what waits for a published main key that the root file asks for and that is not born: new daily keys, the
// set-up of their cards and a new encryption key are for that key, and are made after its birth (record 0008, rule 19).

// comingKey is a published main key that the root file asks for and that is not born yet.
type comingKey struct {
	label string
	// present names the main key of today: the adopted key, or the published key that a new pair replaces.
	present string
	// old are the serials of the cards of that key, on which its work goes on.
	old []string
}

// comingKeyOf is the main key that the root file asks to be born and published, or nil when there is none: the first published key, or that of a new pair
// ([wantedPair]), for which everything below holds with the published key of today in the place of the adopted key.
//
// A card is one of the adopted key when a ceremony that ran, a stopped one included, bound a subkey for it or loaded an encryption key onto it, or when a
// request stands for a subkey on it: a request names the key that it was made for, and no request can name a key that is not born. The published key will
// write nothing to such a card (record 0008, rules 26 and 27), so what is wanted on it is for the adopted key. Every other card is for the coming key. A
// card that is only set up holds no key of either, so it is free.
func comingKeyOf(fsys fsx.FS, root *wanted.Root, pf personalFiles, facts *personalstate.Facts, key *personalstate.State, requests []string) (*comingKey, error) {
	next := wantedPair(root, key)
	if key.Published() == nil {
		keys := root.Keys()
		if i := slices.IndexFunc(keys, func(k wanted.Key) bool { return k.Role == wanted.RolePublished }); i >= 0 {
			next = &keys[i]
		}
	}
	if next == nil {
		return nil, nil
	}
	old, err := key.WrittenCards(fsys)
	if err != nil {
		return nil, fmt.Errorf("nothing was written: %w", err)
	}
	for _, d := range pf.delegations {
		if !slices.Contains(requests, d.Name) || slices.Contains(facts.Bound, leftOutDelegationPrefix+d.Name) {
			continue
		}
		card, err := cardOf(pf.cards, d)
		if err != nil {
			return nil, err
		}
		old = append(old, card.SerialKey())
	}
	return &comingKey{label: next.Label, present: signerWords(key), old: old}, nil
}

// waits reports whether what is wanted on the card waits for the coming key.
func (c *comingKey) waits(card *wanted.Card) bool {
	return c != nil && !slices.Contains(c.old, card.SerialKey())
}

// The reason with which a plan leaves out what waits for the coming key, around its label.
const (
	comingReasonStart = "it is for the new main key "
	comingReasonEnd   = ", which is not born yet: run apply again after the birth of that key"
)

func (c *comingKey) reason() string { return comingReasonStart + c.label + comingReasonEnd }

// leftComing reports whether a plan leaves something out because it waits for a main key that is not born.
func leftComing(reason string) bool {
	label, start := strings.CutPrefix(reason, comingReasonStart)
	label, end := strings.CutSuffix(label, comingReasonEnd)
	return start && end && len(label) == 1 && label[0] >= 'A' && label[0] <= 'Z'
}

// setUpNow are the cards of cardFiles whose set-up does not wait. A note names each card that is to be set up and waits.
func (c *comingKey) setUpNow(found *Found, cardFiles []*wanted.Card, facts *personalstate.Facts, test bool) ([]*wanted.Card, error) {
	if c == nil {
		return cardFiles, nil
	}
	due, err := dueCards(cardFiles, sealedOf(facts), test)
	if err != nil {
		return nil, err
	}
	for _, d := range due {
		if c.waits(d.card) {
			found.Notes = append(found.Notes, "the set-up of the card "+jsonset.EscapeExact(d.card.Name)+" waits: "+c.reason())
		}
	}
	return slices.DeleteFunc(slices.Clone(cardFiles), c.waits), nil
}

// loadNow are the loads of the encryption key of the present key that do not wait. A note names each card that waits for the key of the coming one.
func (c *comingKey) loadNow(found *Found, loads []dueLoad) []dueLoad {
	if c == nil {
		return loads
	}
	var now []dueLoad
	for _, l := range loads {
		if c.waits(l.card) {
			found.Notes = append(found.Notes, "the card "+jsonset.EscapeExact(l.card.Name)+" gets no encryption key yet: "+c.reason())
			continue
		}
		now = append(now, l)
	}
	return now
}

// noteGeneration says that the root file asks for no encryption key of the coming key: the one of its encryption_generation stands under the present key,
// and the coming key needs one of its own (record 0008, rule 28).
func (c *comingKey) noteGeneration(found *Found, root *wanted.Root, current *personalstate.EncryptionKey) {
	if c == nil || current == nil || int64(root.EncryptionGeneration()) > current.Generation {
		return
	}
	found.Notes = append(found.Notes, fmt.Sprintf("the encryption key of generation %d is of %s, and the new main key %s needs one of its own: write encryption_generation: %d in %s",
		current.Generation, c.present, c.label, current.Generation+1, jsonset.EscapeExact(root.File.Path)))
}
