package app

import (
	"context"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
)

// This file is what the pages and the goals say of a bundle in which the end of a key stopped half way: its new files stand, and
// no record lists them. That end comes before all other work, and only the goal that ends the same key for the same reason
// finishes it, with the yes of the person. An older copy of a folder, without the newest record, looks the same, so the words
// speak of that too.

// leftEndStopped is the line of "Left to do" for such an end. Card is the name of the card of the key, "" for the GPG key that
// was brought along. Why is the page that finishes it, and Key the ID of the card or of the key whose page that is.
const leftEndStopped = "end-stopped"

// The pages that finish an end: see [leftEndStopped].
const (
	finishLost      = "lost"
	finishEnd       = wantEnd
	finishStolen    = wantStolen
	finishElsewhere = "elsewhere"
)

// halfEndedCard is the card of the key whose end stopped, "" when there is none or the key is on no card.
func (f *Facts) halfEndedCard() string {
	if f.HalfEnded == nil {
		return ""
	}
	if f.Company != nil {
		i := slices.IndexFunc(f.Company.Keys, func(k ceremony.CompanyStateKey) bool { return k.Label == f.HalfEnded.Label })
		if i < 0 {
			return ""
		}
		return f.Company.Keys[i].Card
	}
	return f.Labels[f.HalfEnded.Label]
}

// finishesEnd is the page that finishes the end that stopped.
func (f *Facts) finishesEnd() string {
	compromised := f.HalfEnded.Reason == openpgp.Compromised
	switch brought := f.Brought != nil && f.Brought.Label == f.HalfEnded.Label; {
	case brought && compromised:
		return finishStolen
	case brought:
		return finishEnd
	case compromised && f.halfEndedCard() != "":
		return finishLost
	}
	return finishElsewhere // this window ends a key on a card as compromised only
}

// halfEndedKey names the key in a sentence.
func (f *Facts) halfEndedKey() string {
	if card := f.halfEndedCard(); card != "" {
		return "the key on " + card
	}
	return "your old GPG key"
}

// endFirst is why no other work is done with the keys of this bundle: the end of a key stopped half way. "" when none did.
func (f *Facts) endFirst() string {
	if f.HalfEnded == nil {
		return ""
	}
	said := "The end of " + f.halfEndedKey() + " stopped half way: its new files are in the folder of your keys, and no record lists them. "
	switch f.finishesEnd() {
	case finishLost:
		said += "Finish that end first, from the page of " + f.halfEndedCard() + ": “It is lost or stolen”."
	case finishStolen:
		said += "Finish that end first, as stolen, from the page of your old key."
	case finishEnd:
		said += "Finish that end first, from the page of your old key."
	default:
		said += "This window cannot finish it. The command ritueel revoke " + f.HalfEnded.Label + " does, with the reason " + f.HalfEnded.Reason.Text + "."
	}
	return said + " If another copy of this folder is newer, use that one instead."
}

// otherEndFirst is [Facts.endFirst] for a goal that ends the key of the label for the reason itself: "" when that is the end that stopped.
func (f *Facts) otherEndFirst(label string, reason openpgp.Reason) string {
	if h := f.HalfEnded; h != nil && h.Label == label && h.Reason == reason {
		return ""
	}
	return f.endFirst()
}

// stopFor says why the step cannot go on, and stops the plan there. With "" it does nothing.
func (l *Leader) stopFor(ctx context.Context, why string) error {
	if why == "" {
		return nil
	}
	if err := l.Say(ctx, haltTitle, why); err != nil {
		return err
	}
	return errHalt
}

// halfEndedCardState is what the page of a card of the bundle says in place of "Up to date".
func (f *Facts) halfEndedCardState(name string) string {
	if f.halfEndedCard() == name {
		return "The end of its key stopped half way. Finish it."
	}
	return "The end of " + f.halfEndedKey() + " stopped half way, and comes first."
}

// halfDone is what stays of an end that stopped, for the words before a plan is ended.
const halfDone = "Its end stands half done in the folder of your keys: the new files are there, and no record lists them. " +
	"Nothing else can be done with these keys until you finish it. “Left to do” leads to the page for that."

// stoppedEnds are the lines of "Left to do" about ends that stopped half way. While a plan is there, its page says what comes. The
// caller holds the lock.
func (s *Sitting) stoppedEnds() (out []Left) {
	if s.goal != nil || s.facts == nil {
		return nil
	}
	at := s.sight()
	for _, f := range s.bundles {
		owner := at.owner(f.Dir)
		if f.HalfEnded == nil || owner == "" {
			continue
		}
		l := Left{Kind: leftEndStopped, Card: f.halfEndedCard(), Why: f.finishesEnd()}
		switch l.Why {
		case finishLost:
			l.Key = at.cardID(f.Cards[l.Card])
		case finishEnd, finishStolen:
			l.Key = owner + broughtKeyID
		}
		if len(s.owners) > 1 {
			for _, o := range s.owners {
				if o.ID == owner {
					l.Owner = o.Name
				}
			}
		}
		out = append(out, l)
	}
	return out
}
