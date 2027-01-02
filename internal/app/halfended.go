package app

import (
	"context"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file is what the pages and the goals say of a bundle in which the end of a key stopped half way: its new files stand, and
// no record lists them. That end comes before all other work, and only a goal that ends the same key finishes it, with the yes of
// the person. The files of a root key do not always say why it ends. Then nothing here says it either: the person chooses, because
// the record keeps the reason for ever. An older copy of a folder, without the newest record, looks the same, so the words speak of
// that too.

// leftEndStopped is the line of "Left to do" for such an end. Card is the name of the card of the key, "" for the GPG key that
// was brought along. Why is the page that finishes it, Key the ID of the key and On the ID of the card. Either is true when the
// files do not say why the key ends: Why is then the page for a key that is lost or stolen, and [finishEnd] is the other one.
const leftEndStopped = "end-stopped"

// The pages that finish an end: see [leftEndStopped].
const (
	// finishLost is the page of a lost card. It ends every key on the card.
	finishLost = "lost"
	// finishEnd is the page of the key, for one that another key replaced, and finishStolen for one that is lost or stolen.
	finishEnd       = wantEnd
	finishStolen    = wantStolen
	finishElsewhere = "elsewhere"
)

// halfEndedRoot is the root key whose end stopped, nil when none did or when it is a key of a GPG key.
func (f *Facts) halfEndedRoot() *ceremony.CompanyStateKey {
	if f.HalfEnded == nil || f.Company == nil {
		return nil
	}
	if i := slices.IndexFunc(f.Company.Keys, func(k ceremony.CompanyStateKey) bool { return k.Label == f.HalfEnded.Label }); i >= 0 {
		return &f.Company.Keys[i]
	}
	return nil
}

// halfEndedCard is the card of the key whose end stopped, "" when there is none or the key is on no card.
func (f *Facts) halfEndedCard() string {
	switch k := f.halfEndedRoot(); {
	case f.HalfEnded == nil:
		return ""
	case k != nil:
		return k.Card
	}
	return f.Labels[f.HalfEnded.Label]
}

// halfEnds reports whether the end that stopped is that of the key of the label, and can be one for the reason.
func (f *Facts) halfEnds(label string, reason openpgp.Reason) bool {
	h := f.HalfEnded
	return h != nil && h.Label == label && slices.Contains(h.Reasons, reason)
}

// eitherReason reports whether the files of the end that stopped do not say why the key ends.
func (f *Facts) eitherReason() bool { return f.HalfEnded != nil && len(f.HalfEnded.Reasons) > 1 }

// finishesEnd is the page that finishes the end that stopped. besides says that the card of the key holds a GPG main key that still
// signs: the page of a lost card would end that key too, so it is never the page for this.
func (f *Facts) finishesEnd(besides bool) string {
	label := f.HalfEnded.Label
	compromised := f.halfEnds(label, openpgp.Compromised)
	switch brought, root := f.Brought != nil && f.Brought.Label == label, f.halfEndedRoot() != nil; {
	case brought && compromised, root && compromised && besides:
		return finishStolen
	case brought, root && !compromised:
		return finishEnd
	case compromised && f.halfEndedCard() != "":
		return finishLost
	}
	return finishElsewhere // this window ends a GPG main key on a card as compromised only
}

// holdsMainKey reports whether the card holds a GPG main key that signs.
func holdsMainKey(bundles []*Facts, serial openpgpapp.Serial) bool {
	return slices.ContainsFunc(bundles, func(f *Facts) bool {
		name := f.nameOf(serial)
		return name != "" && f.Ended[name] == "" && (name == f.Published || name == f.Standby)
	})
}

// halfEndedKey names the key in a sentence.
func (f *Facts) halfEndedKey() string {
	if card := f.halfEndedCard(); card != "" {
		return "the key on " + card
	}
	return "your old GPG key"
}

const (
	// newerCopy is said wherever an end that stopped is finished or comes first.
	newerCopy = "If another copy of this folder is newer, use that one instead."
	// finishUnderLeft says where the end of a root key is finished, in the window and at the terminal.
	finishUnderLeft = "Finish that end first, under “Left to do” or with the command ritueel keys end."
	// whatStolenMeans and whatReplacedMeans are what each reason of the end of a root key says for ever.
	whatStolenMeans   = "Lost or stolen: the record says for ever that somebody else may have the key."
	whatReplacedMeans = "Only replaced: the record says for ever that another key took its place, and that nothing was wrong with it."
)

// endFirst is why no other work is done with the keys of this bundle: the end of a key stopped half way. "" when none did.
func (f *Facts) endFirst() string {
	if f.HalfEnded == nil {
		return ""
	}
	said := "The end of " + f.halfEndedKey() + " stopped half way: its new files are in the folder of your keys, and no record lists them. "
	// of a root key the page depends on what else its card holds, which "Left to do" knows
	switch page := f.finishesEnd(false); {
	case f.halfEndedRoot() != nil && f.eitherReason():
		said += finishUnderLeft + " Its files do not say why it ends, so you say it there. " + whatStolenMeans + " " + whatReplacedMeans
	case f.halfEndedRoot() != nil && page == finishEnd:
		said += finishUnderLeft + " It ends because another key took its place."
	case f.halfEndedRoot() != nil:
		said += finishUnderLeft + " It ends as lost or stolen."
	case page == finishLost:
		said += "Finish that end first, from the page of " + f.halfEndedCard() + ": “It is lost or stolen”."
	case page == finishStolen:
		said += "Finish that end first, as stolen, from the page of your old key."
	case page == finishEnd:
		said += "Finish that end first, from the page of your old key."
	default:
		said += "This window cannot finish it. Type this command, with the folder of your keys as --dir: " + f.finishCommand()
	}
	return said + " " + newerCopy
}

// finishCommand is the command that finishes an end that this window cannot finish.
func (f *Facts) finishCommand() string {
	files := "--material FILE"
	if f.Company != nil {
		files = "--removal FILE"
	}
	return "ritueel revoke " + f.HalfEnded.Label + " --reason " + f.HalfEnded.Reasons[0].Text + " " + files + ". FILE is the file that can end that key."
}

// otherEndFirst is [Facts.endFirst] for a goal that ends the key of the label for the reason itself: "" when that is the end that stopped.
func (f *Facts) otherEndFirst(label string, reason openpgp.Reason) string {
	if f.halfEnds(label, reason) {
		return ""
	}
	return f.endFirst()
}

// stopFor says why the step cannot go on, and stops the plan there. With "" it does nothing.
func (l *Leader) stopFor(ctx context.Context, why string, more ...string) error {
	if why == "" {
		return nil
	}
	if err := l.Say(ctx, haltTitle, append([]string{why}, more...)...); err != nil {
		return err
	}
	return errHalt
}

// endPlanFirst follows [Facts.endFirst] in a plan: “Left to do” shows no end that stopped while a plan is there.
const endPlanFirst = "This plan cannot go on before that. End this plan first. “Left to do” then shows that end."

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
		l := Left{Kind: leftEndStopped, Card: f.halfEndedCard(), Either: f.eitherReason()}
		on := f.Cards[l.Card]
		if l.Card != "" {
			l.On = at.cardID(on)
		}
		switch l.Why = f.finishesEnd(f.halfEndedRoot() != nil && holdsMainKey(s.bundles, on.Serial)); {
		case f.halfEndedRoot() != nil:
			l.Key = owner + rootKeyEnd
		case l.Why == finishEnd, l.Why == finishStolen:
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
