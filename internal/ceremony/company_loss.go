package ceremony

import (
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the way back after a root key of a company was revoked (record 0007, rules 6 and 11): a new key in the place
// of the one that is gone, and a new certificate for each intermediate that only a key signed that signs no more. Both are
// ceremonies of their own that exist already, so this file plans nothing: it says what is left to do, and refuses a card
// that was lost.

// companyKeyTarget is how many root keys a company on root cards has when none is short: the reader of ritueel.yaml takes
// two, and a third only while it replaces one of them.
const companyKeyTarget = 2

// EmptyPlaces are the labels of the revoked root keys whose place is empty, the oldest first: as many as root keys are
// missing. A key that the holder ended and named none for is not missed, nor is what was revoked before it.
func (c *CompanyState) EmptyPlaces() []string {
	return emptyPlaces(len(c.Keys), c.Revoked, c.Retired)
}

// emptyPlaces are those labels for a root with active keys that sign. The ceremonies are compared by their names, which
// start with their times.
func emptyPlaces(active int, revoked []CompanyRevokedKey, retired []CompanyRetiredKey) (labels []string) {
	missing := companyKeyTarget - active
	if missing <= 0 {
		return nil
	}
	smaller := "" // the last ceremony that made the set smaller because the holder wanted so
	for _, k := range retired {
		if k.ReplacedBy == "" {
			smaller = k.Ceremony
		}
	}
	for _, k := range revoked {
		if k.Ceremony >= smaller {
			labels = append(labels, k.Label)
		}
	}
	return labels[max(0, len(labels)-missing):]
}

// lossNotes say what is left to do after a root key of this company was revoked, beside what this apply does: that one key
// is left and how the next one is asked for, and each intermediate that waits for a new request.
func lossNotes(w companyWanted) (notes []string, err error) {
	past := w.past
	if past.made == nil || len(past.revoked) == 0 || w.in.FS == nil || w.in.Now == nil {
		return nil, nil
	}
	added, same := w.asksForMade()
	if !same {
		return nil, nil // the renewal says what is wrong with the wanted files
	}
	if active := past.active(); len(added) == 0 {
		for _, label := range emptyPlaces(len(active), past.revoked, past.retired) {
			notes = append(notes, fmt.Sprintf("root key %s is revoked and no key is in its place. The root keys that are left: %s. Losing that card too ends this root. "+
				"Add a new root key soon: in root_keys of ritueel.yaml write a new label with a new card in the place of %s, then run ritueel apply",
				label, keysOnCards(active), label))
		}
	}
	at, err := Env{Now: w.in.Now}.now()
	if err != nil {
		return nil, err
	}
	list, err := wantedIntermediatesOf(w.in.FS, past.signed, past.isActive)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		if i.RevokedOnly && i.NoRequest && i.End.After(at) {
			notes = append(notes, fmt.Sprintf("only a root key that signs no more signed the intermediate of the service %s, so a host with the new root list refuses it: %s, then run ritueel apply; %s",
				jsonset.EscapeExact(i.Delegation), askNewRequest, TakeOutWords(i.Delegation)))
		}
	}
	return notes, nil
}

// TakeOutWords says the other way out for the intermediate of a service that only a root key signed that signs no more: the
// service does not go on, and its wanted file goes. The delegation is a word of the bundle.
func TakeOutWords(delegation string) string {
	return "if the service must not go on, take its file " + jsonset.EscapeExact(wanted.DelegationsDir+"/"+delegation+".yaml") + " out"
}

// refuseLostCard refuses a new root key on a card that has the keys of a root key that signs no more. A card that was
// lost and came back may have been in other hands, so no row of it serves again. On the card of a key that ended in good
// order only the row of that key is taken: nothing deletes it.
func refuseLostCard(past companyPast, card *wanted.Card, row int64) error {
	for _, k := range past.keys() {
		if k.Serial != card.SerialKey() || past.isActive(k.Label) {
			continue
		}
		held := fmt.Sprintf("the card %s, serial %s, held the root key %s", jsonset.EscapeExact(card.Name), jsonset.EscapeExact(k.Serial), k.Label)
		switch {
		case isRevoked(past, k):
			return refused(ReasonCardUnknown, "%s, which is revoked. Such a card gets no new root key, also when it was found again: "+
				"take a new card, write its card file, and name it in root_keys of ritueel.yaml", held)
		case k.Row == row:
			return refused(ReasonCardUnknown, "%s, which has ended, and its keys still take row %d: take another card, and name it in root_keys of ritueel.yaml", held, row)
		}
	}
	return nil
}

func isRevoked(past companyPast, k files.CompanyKeyPlan) bool {
	return slices.ContainsFunc(past.revoked, func(r CompanyRevokedKey) bool { return r.Label == k.Label })
}
