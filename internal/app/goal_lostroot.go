package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the goal "a root card is lost or stolen". A lost, broken or stolen root card is one case: its keys are ended as
// compromised (record 0007, rule 13). A card can hold a main key of a GPG key, a root key of a certificate root, or both, and the
// goal does the GPG key first.
//
// For a GPG key the other root card takes over. When the published key was on the lost card, the day-to-day cards are new ones:
// ritueel never writes over a card that has keys, and an old card still opens old mail. A new root card gets a new standby. For a
// certificate root the lost key goes off the root list, and when one key is left a new root key is made on a new card, so that
// there are two again: see [rootAdd]. With two keys left the set is whole, and no card is asked for.

type lostRootGoal struct{}

const (
	lostRootID   = "lost-root"
	wantLostRoot = "lost-root"
)

// standbyTouches are the touches of the ceremony that makes a standby key, as its plan counts them. A test holds them to the plan.
const standbyTouches = 7

// ID implements [Goal].
func (lostRootGoal) ID() string { return lostRootID }

// Listed says which goal of the list this is: a root card is one of the lost cards.
func (lostRootGoal) Listed() guide.GoalID { return guide.GoalLostCard }

// Read implements [Goal].
func (lostRootGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantLostRoot {
		return nil, nil
	}
	if w.Card == "" {
		return nil, fmt.Errorf("%w: the wish names no card", window.ErrMessage)
	}
	return &lostRootJob{id: w.Card}, nil
}

// Resume implements [Goal]. Roots are the lost card, the other root card and a new root card: that of the standby of a GPG
// key, or, for a certificate root alone, that of its new root key. Days are the new day-to-day cards. The plan is marked as
// of a root when no GPG key was on the lost card.
func (lostRootGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) < 2 || len(p.Roots) > 3 || len(p.Days) > mostDays {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	j := &lostRootJob{card: p.Roots[0], days: p.Days}
	if len(p.Roots) == 3 {
		// also of a GPG key: the root may have its new key already, and the files of it are still to be saved
		j.newKey = p.Roots[2]
		if !p.Root {
			j.newRoot = p.Roots[2]
		}
	}
	return j, nil
}

// lostRootJob is the goal with what stands on the disk about the lost card.
type lostRootJob struct {
	id, card string
	// newRoot is the name of the root card that takes the place, and days those of the new day-to-day cards: none when the
	// published key was not on the lost card.
	newRoot string
	days    []string
	// newKey is the name of the card of the new root key of a certificate root, "" when two keys stay without one.
	newKey string

	gpg, root *Facts
}

// signers are the root keys that sign beside the new one: those that stay without the lost card.
func (j *lostRootJob) signers(f *Facts) []ceremony.CompanyStateKey {
	return slices.DeleteFunc(f.keysThatStay(j.card), func(k ceremony.CompanyStateKey) bool { return k.Card == j.newKey })
}

// needsKey says whether a new root key takes the place of the lost one.
func (j *lostRootJob) needsKey() bool {
	return j.root != nil && j.newKey != "" && len(j.signers(j.root)) == 1
}

// oneCard says whether one new card takes both keys of the lost one: the new standby key, and the new root key.
func (j *lostRootJob) oneCard() bool { return j.gpg != nil && j.newKey != "" && j.newKey == j.newRoot }

// rootWhole says whether the certificate root has two keys again, or never had fewer.
func (j *lostRootJob) rootWhole() bool {
	return j.root == nil || j.rootEnded() && len(j.root.Company.Keys) > 1
}

// seer is a job that reads more bundles than the one that it works in, each time before its steps are asked for.
type seer interface{ see(s sight) }

// see takes the bundles that hold a key of the lost card.
func (j *lostRootJob) see(s sight) {
	j.gpg, j.root = nil, nil
	for _, f := range s.bundles {
		if j.card == "" {
			for name, c := range f.Cards {
				if s.cardID(c) == j.id {
					j.card = name
				}
			}
		}
		if _, ok := f.Cards[j.card]; !ok {
			continue
		}
		switch {
		case f.Company != nil && (f.rootKey(j.card) != nil || f.Ended[j.card] != ""):
			j.root = f
		case f.Company == nil && f.Root == nil && (f.Published == j.card || f.Standby == j.card || f.Ended[j.card] != ""):
			j.gpg = f
		}
	}
	// An earlier plan, or the command line, ended the published key: its place is taken, and the day-to-day cards are still to be made. The
	// new standby key is made after them, so once it is there nothing of them is left to do.
	if j.gpg != nil && len(j.days) == 0 && j.gpg.Standby == "" {
		if _, was := j.gpg.former[j.card]; was {
			j.days = j.gpg.daysAfter(j.card)
		}
	}
	if j.gpg != nil && j.newRoot == "" && j.gpgDone(j.gpg) {
		// an earlier plan made the GPG key whole: a card that it is on takes the new root key too
		for _, name := range j.gpg.mainCards() {
			if j.root != nil && j.root.rootKey(name) == nil {
				j.newRoot = name
			}
		}
	}
	if j.gpg != nil && j.newRoot == "" {
		if free := j.gpg.Book.free("root", 1); len(free) == 1 {
			j.newRoot = free[0]
		}
		if j.gpg.Published == j.card {
			j.days = j.gpg.Book.free("day", min(mostDays, max(1, len(j.gpg.dayCards()))))
		}
	}
	if j.root != nil && j.root.Company != nil && j.newKey == "" && len(j.root.keysThatStay(j.card)) == 1 {
		switch k := pendingRootKey(j.root); {
		case k != nil:
			j.newKey = k.Card
		case j.gpg != nil:
			j.newKey = j.newRoot // a person who lost one card gets one new card
		default:
			if j.newKey = begunRootCard(j.root); j.newKey == "" {
				j.newKey = freeRootName(j.root, j.newRoot)
			}
		}
	}
}

// daysAfter are the day-to-day cards for the key that took the place of the one on the card: first those that have their keys, then
// those that the wanted files name already, and then new ones, until there are as many as the key that ended had.
func (f *Facts) daysAfter(card string) []string {
	var made, begun []string
	for _, name := range slices.Sorted(maps.Keys(f.Cards)) {
		switch c := f.Cards[name]; {
		case !c.Day || c.Lost || c.Over:
		case c.Keys:
			made = append(made, name)
		default:
			begun = append(begun, name)
		}
	}
	days := slices.Concat(made, begun)
	want := min(mostDays, max(1, f.former[card]))
	for _, name := range f.Book.free("day", want+len(f.Cards)) {
		if _, taken := f.Cards[name]; !taken && len(days) < want {
			days = append(days, name)
		}
	}
	return days[:min(mostDays, len(days))]
}

func (j *lostRootJob) find(s sight) (*Facts, error) {
	j.see(s)
	switch {
	case j.gpg != nil && !j.gpgDone(j.gpg):
		return j.gpg, nil
	case j.root != nil:
		return j.root, nil
	case j.gpg != nil:
		return j.gpg, nil
	}
	return nil, window.ErrNotNow
}

// rootKey is the root key of a certificate root that is on the card, nil when there is none.
func (f *Facts) rootKey(card string) *ceremony.CompanyStateKey {
	if f.Company == nil {
		return nil
	}
	if i := slices.IndexFunc(f.Company.Keys, func(k ceremony.CompanyStateKey) bool { return k.Card == card }); i >= 0 {
		return &f.Company.Keys[i]
	}
	return nil
}

// survivor is the root card with the other main key.
func (j *lostRootJob) survivor(f *Facts) string {
	if f.Published == j.card {
		return f.Standby
	}
	return f.Published
}

// publishedLost says whether the published key was on the lost card.
func (j *lostRootJob) publishedLost() bool { return len(j.days) > 0 }

// gpgDone says whether the GPG key is whole again: the lost key is ended, the new day-to-day cards have their keys, and a new
// standby is on the new root card.
func (j *lostRootJob) gpgDone(f *Facts) bool {
	if f.Ended[j.card] == "" || f.Standby == "" || f.Standby == j.card {
		return false
	}
	return !slices.ContainsFunc(j.days, func(name string) bool {
		c := f.Cards[name]
		return !c.Keys || f.Encrypted && !c.Loaded
	})
}

// endedBefore says whether the root key on the lost card was ended before this goal came to it. It is asked while the goal works in the
// folder of the GPG key. This goal ends the root key only after its plan names the folder of the root, see [lostRootJob.endRoot], so an end
// that is on record here is not its own, also after a restart.
func (j *lostRootJob) endedBefore() bool { return j.gpg != nil && j.rootEnded() }

// finishesRoot says whether the end of the root key on the lost card stopped half way, so that this goal finishes it. The other keys
// signed already then.
func (j *lostRootJob) finishesRoot() bool {
	if j.root == nil {
		return false
	}
	k := j.root.rootKey(j.card)
	return k != nil && j.root.halfEnds(k.Label, openpgp.Compromised)
}

// endsMore is why this goal does not go on when the end of a root key stopped half way and a GPG main key on the lost card still
// signs: the goal would end that key too, and nobody may have wanted that. The goal itself ends the GPG key first, so it did not
// begin the end that stopped.
func (j *lostRootJob) endsMore() string {
	if j.gpg == nil || j.gpg.Ended[j.card] != "" || j.root == nil || j.root.HalfEnded == nil {
		return ""
	}
	return j.root.endFirst() + " This goal would end your GPG main key on " + j.card + " too, and that key still signs. If the card is lost, come back here after that."
}

// Preview implements [Job].
func (j *lostRootJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{Guide: &Link{Page: "guide", Slug: lostCardGuide, Place: placeCards},
		Lead: fmt.Sprintf("%s holds a key that can end everything below it. After this goal everybody who gets the new files stops trusting it.", j.card),
		Warn: "This cannot be taken back. A lost, broken or stolen card is treated the same way."}
	var rows []ChangeRow
	var ready []string
	if (j.gpg == nil || j.gpgDone(j.gpg)) && j.rootWhole() {
		return p.cannot("The keys of " + j.card + " are ended already."), nil
	}
	const endFiles = "the files that can end a key"
	gpg, ended := j.gpg != nil && !j.gpgDone(j.gpg), j.rootEnded()
	if g := j.gpg; gpg {
		if g.Ended[j.card] == "" {
			rows = append(rows, ChangeRow{Title: "End the main key on " + j.card,
				Does: "You need the folder with the files that can end a key. No card and no touch. " +
					"Programs that read this stop believing every signature that this key and the keys below it made, older ones too."})
			ready = append(ready, endFiles)
		}
		survivor := j.survivor(g)
		if survivor == "" || g.Ended[survivor] != "" {
			return p.cannot("There is no standby key that could take over. ritueel does not do this yet."), nil
		}
		ready = append(ready, survivor+" and its PIN", "your passphrase for ritueel")
		if j.publishedLost() {
			p.Lead = fmt.Sprintf("%s holds your published main key. The key on %s takes its place.", j.card, survivor)
			if g.Ended[j.card] != "" {
				p.Lead = fmt.Sprintf("The published main key on %s is ended already. The key on %s takes its place.", j.card, survivor)
			}
			if need, touches := j.daysNeed(g); need != "" {
				rows = append(rows, ChangeRow{Title: "New day-to-day cards",
					Does: fmt.Sprintf("You need %s. %s. The old cards are never written again: ritueel does not write over a card that has keys, "+
						"and they still open the mail that was sent to you before.", need, touches)})
				ready = append(ready, need+" for day to day")
			}
		} else {
			p.Lead = fmt.Sprintf("%s holds your standby main key. Your published key on %s and your day-to-day cards stay.", j.card, survivor)
		}
		rows = append(rows, ChangeRow{Title: "A new root card",
			Does: fmt.Sprintf("You need one new card. It gets a new standby key. About %d touches.", 1+standbyTouches)})
		ready = append(ready, "one new card for the root")
	}
	if r := j.root; r != nil {
		switch {
		case gpg && ended:
			p.Lead += " The root key on " + j.card + " is ended already."
		case gpg:
			p.Lead = j.card + " holds a main key of your GPG key and a root key of " + r.Name + ". The GPG key comes first, then the certificate root."
		case ended:
			p.Lead = fmt.Sprintf("The root key on %s is ended already. %s gets a new one in its place.", j.card, r.Name)
		default:
			p.Lead = fmt.Sprintf("%s holds a root key of %s. The key goes off the list of your root.", j.card, r.Name)
		}
		if k := r.rootKey(j.card); k != nil && len(r.Company.Keys) < 2 {
			return p.cannot(j.card + " holds the last root key of " + r.Name + ". Nothing can sign a new list, so ritueel cannot end it here."), nil
		}
		stay, touches, with := j.signers(r), 0, "its PIN"
		if len(stay) > 1 {
			with = "their PINs"
		}
		for _, k := range stay {
			touches += revokeTouches(k)
		}
		end := ChangeRow{Title: "End the root key on " + j.card,
			Does: fmt.Sprintf("You need the folder with the files that can end a key, and %s with %s. %s. "+
				"Certificates that only this key signed stop being trusted on a machine once it has the new files.", cardsOf(stay), with, touchesText(touches))}
		if j.finishesRoot() {
			end = ChangeRow{Title: "Finish the end of the root key on " + j.card, Does: finishNeeds}
			if r.eitherReason() {
				p.Warn += " " + whatStolenMeans + " If the key was only replaced, go back and choose that under “Left to do”."
			}
		}
		if !ended {
			rows = append(rows, end)
		}
		if j.needsKey() { // two that stay are a whole set again
			if !canWriteRootKeys(r.Dir) {
				return p.cannot(handEditedKeys), nil
			}
			if k := pendingRootKey(r); k != nil && k.Card != j.newKey {
				return p.cannot("ritueel.yaml asks for another new root key already, on " + k.Card + "."), nil
			}
			cards, each := addTouches(r, j.card, j.newKey)
			row := ChangeRow{Title: "A new card in its place",
				Does: fmt.Sprintf("You need one new card, %s. It is set up, and gets a new root key, which %s signs for. About these. %s", j.newKey, cardsOf(stay), touchesOfEach(cards, each))}
			card := "one new card for the new root key"
			if r.begunRoot(j.newKey) {
				row.Does = fmt.Sprintf("You need %s, %s. It gets a new root key, which %s signs for. About these. %s", j.newKey, begunWords, cardsOf(stay), touchesOfEach(cards, each))
				card = j.newKey + " for the new root key"
			}
			if j.oneCard() {
				row = ChangeRow{Title: "The same card for your root",
					Does: fmt.Sprintf("%s, your new card, gets a new root key too, which %s signs for. No second new card. About these. %s", j.newKey, cardsOf(stay), touchesOfEach(cards, each))}
				card = ""
				if !gpg { // an earlier plan made that card
					row.Does = fmt.Sprintf("%s, a root card of your GPG key, gets a new root key too, which %s signs for. No other card. About these. %s", j.newKey, cardsOf(stay), touchesOfEach(cards, each))
					ready = append(ready, "your passphrase for ritueel")
				}
			}
			rows = append(rows, row)
			if card != "" {
				ready = append(ready, card)
			}
			ready = append(ready, "two places for files")
		}
		if !ended && !slices.Contains(ready, endFiles) {
			ready = append(ready, endFiles)
		}
		if !ended && !j.finishesRoot() || j.needsKey() {
			ready = append(ready, cardsOf(stay)+" and "+with)
		}
		p.Guide = &Link{Page: "guide", Slug: lostCardGuide, Place: placeCards}
	}
	p.Rows = rows
	for _, b := range []*Facts{j.gpg, j.root} {
		if b == nil {
			continue
		}
		label := b.labelOf(j.card)
		if k := b.rootKey(j.card); k != nil {
			label = k.Label
		}
		why := b.otherEndFirst(label, openpgp.Compromised)
		switch {
		case b.Open != "":
			return p.cannot(unfinished), nil
		case why != "":
			return p.cannot(why), nil
		case j.endsMore() != "":
			return p.cannot(j.endsMore()), nil
		case b.Cards[j.card].Kind != testCard && !b.realRootCards:
			return p.cannot(realRefused), nil
		}
	}
	if j.gpg != nil && j.gpg.HalfEnded != nil || j.root != nil && j.root.HalfEnded != nil {
		p.Warn += " " + newerCopy
	}
	if !f.Publishes && p.NotBuilt == "" {
		p.NotBuilt = notPublished
	}
	p.Who = List[Who]{{Text: "Everybody who trusts these keys needs the new files at once. ritueel sends nothing by itself."}}
	p.Ready, p.CanStart = strings.Join(slices.Compact(ready), ", ")+".", true
	return p, nil
}

const lostCardGuide = "lost-root-card"

// daysNeed says which cards the day-to-day part still needs, and about how many touches: an earlier plan can have made some of them. It is
// "" when all of them are finished.
func (j *lostRootJob) daysNeed(f *Facts) (need, touches string) {
	if f.Ended[j.card] == "" { // nothing of the new cards is made yet, and the key for the mail is that of the key that ends
		return countCards(len(j.days), "new card"), "About " + touchesText(dayTouches*len(j.days)+encryptionTouches)
	}
	fresh, n, known := 0, 0, []string{}
	mail := encrypts(f.Dir)
	for _, name := range j.days {
		c := f.Cards[name]
		if !c.Keys {
			n += dayTouches
		}
		switch {
		case !c.Ready:
			fresh++
		case !c.Keys || mail && !c.Loaded:
			known = append(known, name)
		}
	}
	if mail && !f.Encrypted {
		n += encryptionTouches
	}
	if fresh > 0 {
		known = slices.Insert(known, 0, countCards(fresh, "new card"))
	}
	if n == 0 {
		return strings.Join(known, " and "), "No touch"
	}
	return strings.Join(known, " and "), "About " + touchesText(n)
}

func countCards(n int, what string) string {
	if n == 1 {
		return "one " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func (f *Facts) otherRootCard(card string) string {
	if f.Company != nil {
		if i := slices.IndexFunc(f.Company.Keys, func(k ceremony.CompanyStateKey) bool { return k.Card != card }); i >= 0 {
			return f.Company.Keys[i].Card
		}
	}
	return ""
}

// keysThatStay are the root keys that sign the list without the key on the card: each of them does. They are the same before and after that key is
// ended.
func (f *Facts) keysThatStay(card string) (stay []ceremony.CompanyStateKey) {
	if f.Company != nil {
		stay = slices.DeleteFunc(slices.Clone(f.Company.Keys), func(k ceremony.CompanyStateKey) bool { return k.Card == card })
	}
	return stay
}

// revokeTouches are the touches of the card of a key that stays: one for the list, and one before it for the CRL of a key that signs one.
func revokeTouches(k ceremony.CompanyStateKey) int {
	if k.SignsCRL {
		return 2
	}
	return 1
}

// cardsOf names the cards of the keys.
func cardsOf(keys []ceremony.CompanyStateKey) string {
	var names []string
	for _, k := range keys {
		names = append(names, k.Card)
	}
	return strings.Join(names, " and ")
}

// Outline implements [Job].
func (j *lostRootJob) Outline(f *Facts) Outline {
	out := Outline{Title: "A root card is lost: " + j.card, Way: wayGPG, Place: placeCards, Later: true}
	// Every step of the GPG key stays in the list, also after its keys are whole: the files and the cards that are put away
	// leave nothing in the bundle that would show them done. Only the work in another bundle, for the certificate root, has no
	// use for them.
	gpg := j.gpg != nil && (j.root == nil || f.Dir == j.gpg.Dir || !j.gpgDone(j.gpg))
	if j.gpg == nil {
		out.Way = wayRoot
	}
	if gpg {
		out.Parts = []string{"End", "New day-to-day cards", "New root card"}
		if !j.publishedLost() {
			out.Parts = []string{"End", "New root card"}
		}
		j.gpgSteps(&out, j.gpg)
	}
	if j.root != nil {
		// A step that is done counts every step before it as done. The end of the root key proves nothing about the GPG key when it was
		// there before this goal, so it is no step then.
		before, steps := gpg && j.endedBefore(), len(out.Steps)
		if j.rootSteps(&out, len(out.Parts), before); len(out.Steps) > steps {
			out.Parts = append(out.Parts, "Certificate root")
		}
	}
	return out
}

func (j *lostRootJob) gpgSteps(out *Outline, f *Facts) {
	// The key is over when it is ended and the file of the main keys leaves it out: a program can end between the two.
	over := func(f *Facts) bool { return f.Ended[j.card] != "" && !namesKey(f.Dir, f.Ended[j.card]) }
	add := func(w Work) {
		// what the bundle held before the key was over proves no step after it
		if done := w.Done; done != nil {
			w.Done = func(f *Facts) bool { return over(f) && done(f) }
		}
		out.Steps = append(out.Steps, w)
	}
	survivor := j.survivor(f)
	signer := survivor
	// an ended published key keeps that name until the file leaves it out
	if f.Ended[j.card] != "" && f.Published != j.card {
		signer = f.Published
	}
	end := &EndKeyStep{Base: Base{Kind: "end-key", Part: 0, Title: "End the main key on " + j.card, Needs: "the files that can end a key"},
		Card: j.card, Sure: List[string]{
			"The main key on " + j.card + " is ended as compromised. This cannot be taken back.",
			"Every signature that it and the keys below it made is no longer believed, older ones too.",
			"You type your name to say yes. No card is needed.",
		}}
	add(Work{View: end, Done: over, Do: j.endMain})
	part := 1
	if j.publishedLost() {
		for i, name := range j.days {
			now := *f
			now.Encrypted = false // the mail key has a step of its own here
			for _, w := range newDayCard(name, signer, &now, part, func(ctx context.Context, l *Leader) error { return j.keep(l) }) {
				if ready, ok := w.View.(*NewCardStep); ok {
					ready.Nth = i + 1
				}
				add(w)
			}
		}
		if encrypts(f.Dir) {
			mail := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the new key for your mail", Needs: fmt.Sprintf("%s, %d touch", signer, encryptionTouches)},
				Run: RunDayKeys, Card: j.days[0], Cards: []string{signer}, Touches: encryptionTouches,
				Sure: []string{"ritueel makes a new key that opens mail, and locks a copy of it with your passphrase.", "Your main key on " + signer + " signs for it."}}
			add(Work{View: mail, Done: func(f *Facts) bool { return f.Encrypted }, Do: func(ctx context.Context, l *Leader) error {
				if err := l.open(ctx, l.Facts()); err != nil {
					return err
				}
				return l.Ceremony(ctx, Ceremony{Kind: next.EncryptionKey, Card: signer, Phase: PhaseRun, Name: l.Facts().Name, Step: mail})
			}})
			for _, name := range j.days {
				load := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Put the key for your mail on " + name, Needs: name + ", no touches"},
					Run: RunDayKeys, Card: name, Cards: []string{name}}
				add(Work{View: load, Done: func(f *Facts) bool { return f.Cards[name].Loaded }, Do: func(ctx context.Context, l *Leader) error {
					if err := l.open(ctx, l.Facts()); err != nil {
						return err
					}
					return l.Ceremony(ctx, Ceremony{Kind: next.EncryptionLoad, Card: name, Phase: PhaseWork, Step: load})
				}})
			}
		}
		part++
	}
	name := j.newRoot
	colour := colourOf(RoleRoot, 0)
	add(Work{View: newCardStep(part, 1, name, RoleRoot, colour, "a new card and 1 touch"),
		Done: func(f *Facts) bool { return f.Cards[name].Ready },
		Do: func(ctx context.Context, l *Leader) error {
			if err := l.open(ctx, l.Facts()); err != nil {
				return err
			}
			if err := j.keep(l); err != nil {
				return err
			}
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleRoot, Colour: colour, Want: func(serial openpgpapp.Serial) error {
				return wantStandbyCard(l.s.dir, name, serial, l.Facts(), l.person())
			}})
		}})
	add(Work{View: plain(StepEndPlaces, part, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }})
	keys := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the new standby key", Needs: fmt.Sprintf("%s and %s, about %d touches", name, signer, standbyTouches)},
		Run: RunMainKeys, Cards: []string{name, signer}, Only: true, Touches: standbyTouches,
		Sure: []string{"One new main key is made on " + name + ".", "Your main key on " + signer + " signs for it."}}
	add(Work{View: keys, Done: func(f *Facts) bool { return f.Standby == name }, Do: func(ctx context.Context, l *Leader) error {
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		c := Ceremony{Kind: next.MainKeys, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: keys, EndNotices: l.noticeFolder}
		if f := l.Facts(); f.Adopted && (f.Brought == nil || !f.Brought.Ended) { // an ended old key signs nothing
			c.KeyDir = l.oldKeyFolder
		}
		return l.Ceremony(ctx, c)
	}})
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: part, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		Do: func(ctx context.Context, l *Leader) error { return l.SaveNotices(ctx) }})
	cards := []string{signer, name}
	add(Work{View: &AwayStep{Base: Base{Kind: "root-away", Part: part, Title: "Put the root cards away", Needs: "two different places"}, Cards: cards},
		Do: func(ctx context.Context, l *Leader) error {
			a, err := l.Form(ctx, Now{Phase: PhaseForm}, actRootAway)
			if err != nil {
				return err
			}
			l.putAway(cards, a.there)
			l.left = append(l.left, publishEndedLeft(l.Facts().Book, j.gpg.Dir, l.Facts().Publishes))
			return nil
		}})
}

// rootSteps are the steps for the certificate root. before is true when its key on the lost card was ended before this goal.
func (j *lostRootJob) rootSteps(out *Outline, part int, before bool) {
	r := j.root
	stay := j.signers(r)
	if before {
		if j.needsKey() {
			j.newKeySteps(out, part, stay)
		}
		return
	}
	with := " and its PIN"
	if len(stay) > 1 {
		with = " with their PINs"
	}
	end := &EndKeyStep{Base: Base{Kind: "end-key", Part: part, Title: "End the root key on " + j.card, Needs: "the files that can end a key, " + cardsOf(stay) + with},
		Card: j.card, Sure: List[string]{
			"The root key on " + j.card + " is taken off the list of your root. This cannot be taken back.",
			"You type the name of your root to say yes.",
		}}
	finishes := j.finishesRoot()
	if finishes {
		end.Title, end.Needs = "Finish the end of the root key on "+j.card, "the files that can end a key"
		end.Sure = List[string]{
			"The end of the root key on " + j.card + " stopped half way, and you finish it here as lost or stolen. This cannot be taken back.",
			"You type the name of your root to say yes. " + signedAlready,
		}
	} else {
		for _, k := range stay {
			touches := "one touch"
			if n := revokeTouches(k); n > 1 {
				touches = touchesText(n)
			}
			end.Sure = append(end.Sure, k.Card+" signs the new list: its PIN once and "+touches+".")
		}
	}
	out.Steps = append(out.Steps, Work{View: end, Done: func(*Facts) bool { return j.rootEnded() }, Do: j.endRoot})
	if j.needsKey() {
		j.newKeySteps(out, part, stay)
		return
	}
	if finishes { // no card was used, so none goes back to its place
		last := &out.Steps[len(out.Steps)-1]
		last.Do = func(ctx context.Context, l *Leader) error {
			if err := j.endRoot(ctx, l); err != nil {
				return err
			}
			l.left = append(l.left, Left{Kind: leftPublishEnded, Key: wayRoot})
			return nil
		}
		return
	}
	for i, k := range stay {
		back := cardBack(k.Card, stay[(i+1)%len(stay)].Card, part) // two or more stay here, and the lost card has no place
		if i == len(stay)-1 {
			do := back.Do
			back.Do = func(ctx context.Context, l *Leader) error {
				if err := do(ctx, l); err != nil {
					return err
				}
				l.left = append(l.left, Left{Kind: leftPublishEnded, Key: wayRoot})
				return nil
			}
		}
		out.Steps = append(out.Steps, back)
	}
}

// newKeySteps make a new root key in place of the lost one, beside the one that is left, and put the cards away.
func (j *lostRootJob) newKeySteps(out *Outline, part int, stay []ceremony.CompanyStateKey) {
	name := j.newKey
	add := rootAdd{name: name, dir: j.root.Dir, about: true, without: j.card, drop: j.root.Ended[j.card], keep: j.keep}
	if add.drop == "" {
		add.drop = j.root.rootKey(j.card).Label
	}
	var signers []string
	for _, k := range stay {
		signers = append(signers, k.Card)
	}
	if j.oneCard() {
		add.from = j.gpg.Dir
	}
	add.steps(out, part, j.root, signers)
	files := &out.Steps[len(out.Steps)-1]
	save := files.Do
	files.Do = func(ctx context.Context, l *Leader) error {
		if err := save(ctx, l); err != nil {
			return err
		}
		lines := []string{l.copyRootFiles(), "Every machine and person that trusts your root needs them at once. They hold the new root key."}
		if names := serviceNames(l.Facts(), true); len(names) > 0 {
			lines = append(lines, "Each of these services needs a new certificate: "+strings.Join(names, ", ")+". Make a new request with the same key, and sign it.")
		}
		return l.Say(ctx, "Publish the new files now", append(lines, "ritueel sends nothing by itself.")...)
	}
	out.Steps = append(out.Steps, rootsAway(part, slices.Concat(signers, []string{name}), func(l *Leader) {
		l.left = append(l.left, Left{Kind: leftPublishEnded, Key: wayRoot})
	}))
}

func (j *lostRootJob) rootEnded() bool { return j.root != nil && j.root.Ended[j.card] != "" }

// publishEndedLeft is the line of "Left to do" after a main key of the bundle of dir was ended. It leads to the Publish page of
// that key, when this program has one.
func publishEndedLeft(book Book, dir string, publishes bool) Left {
	l := Left{Kind: leftPublishEnded, Key: wayGPG}
	if i := slices.IndexFunc(book.Owners, func(o BookOwner) bool { return slices.Contains(o.Bundles, dir) }); publishes && i >= 0 {
		l.Publish = book.Owners[i].ID + "/" + mainTile
	}
	return l
}

// keep writes the plan of the goal.
func (j *lostRootJob) keep(l *Leader) error {
	var roots []string
	if j.gpg != nil {
		roots = []string{j.card, j.survivor(j.gpg)}
		if j.newRoot != "" {
			roots = append(roots, j.newRoot)
		}
	} else {
		roots = []string{j.card, j.root.otherRootCard(j.card)}
		if j.newKey != "" {
			roots = []string{j.card, j.signers(j.root)[0].Card, j.newKey}
		}
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: lostRootID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), Roots: roots, Days: j.days,
		Root: j.gpg == nil})
}

// into makes the bundle of dir the one that the goal works in.
func (l *Leader) into(ctx context.Context, dir string) error {
	if l.s.dir == dir {
		return nil
	}
	l.s.setDir(dir)
	return l.s.look(ctx)
}

// endFiles asks for the folder with the files that can end a key, and reads those of the names. nil and no error is a
// person who left the page or a folder without them, and the step asks again.
func (l *Leader) endFiles(ctx context.Context, back Now, names []string) (found map[string][]byte, folder Spot, err error) {
	for {
		if _, err := l.Form(ctx, back, actEndChoose); err != nil {
			return nil, Spot{}, err
		}
		c, err := l.choose(ctx, chooseEndPlace, 0, back, "")
		if err != nil {
			return nil, Spot{}, err
		}
		if c == nil {
			continue
		}
		dirs := []string{c.spot.Path}
		for _, name := range noticeNames() {
			dirs = append(dirs, filepath.Join(c.spot.Path, name), l.in(c.spot, name))
		}
		for _, dir := range dirs {
			if found := readAll(dir, names); found != nil {
				return found, c.spot, nil
			}
		}
		if err := l.Say(ctx, "The files are not there", "ritueel looked for "+strings.Join(names, " and ")+" in the folder that you chose.",
			"Choose the folder where you saved the files that can end a key."); err != nil {
			return nil, Spot{}, err
		}
	}
}

// readAll are the files of the names in dir, nil unless all are there.
func readAll(dir string, names []string) map[string][]byte {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil
	}
	defer func() { _ = fsys.Close() }()
	out := map[string][]byte{}
	for _, name := range names {
		data, err := fsx.ReadFile(fsys, name)
		if err != nil {
			return nil
		}
		out[name] = data
	}
	return out
}

// endMain ends the main key on the lost card, and writes the wanted files for what follows.
func (j *lostRootJob) endMain(ctx context.Context, l *Leader) error {
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	f := l.Facts()
	label, print := f.labelOf(j.card), f.Prints[j.card]
	if label == "" || print == "" {
		return errors.New("app: the lost card has no main key")
	}
	if err := l.stopFor(ctx, f.otherEndFirst(label, openpgp.Compromised), endPlanFirst); err != nil {
		return err
	}
	if err := l.stopFor(ctx, j.endsMore(), endPlanFirst); err != nil {
		return err
	}
	name := print + "." + openpgp.Compromised.Text + ".asc"
	if err := j.keep(l); err != nil {
		return err
	}
	// The program ended after the record of the end and before the wanted file was changed. A key is ended once, so
	// only the file is changed now. The folder that the person chose is not kept, so the words name the bundle.
	if ended := f.Ended[j.card]; ended != "" {
		if err := takeOver(l.s.dir, ended, j.publishedLost()); err != nil {
			return err
		}
		return l.sayPublish(ctx, "The new files are in your bundle, in "+f.trustSet+".")
	}
	for {
		found, folder, err := l.endFiles(ctx, Now{Phase: PhaseForm}, []string{name})
		if err != nil {
			return err
		}
		l.Show(Now{Phase: PhaseWork})
		done, err := l.revoke(ctx, func(w *fsx.Writer, env ceremony.Env, window ceremony.Window) (*ceremony.RevokeDone, error) {
			return ceremony.Revoke(ctx, ceremony.RevokeIn{Writer: w, Env: env, Window: window, Label: label, Reason: openpgp.Compromised, File: found[name]})
		})
		if errors.Is(err, ceremony.ErrNotConfirmed) {
			continue
		}
		if err != nil {
			return err
		}
		if err := takeOver(l.s.dir, label, j.publishedLost()); err != nil {
			return err
		}
		return l.publishEnded(ctx, folder, done, l.needMainKey()...)
	}
}

// needMainKey says who needs the new files after a main key was ended.
func (l *Leader) needMainKey() []string {
	who := []string{"Everybody who has your public key needs these at once: put them where your key is published."}
	if l.Facts().Publishes {
		who = append(who, "“Left to do” leads to the Publish page of your key, for your public key.")
	}
	return who
}

// sayPublish says that the new files are to be published now: lead says where they are.
func (l *Leader) sayPublish(ctx context.Context, lead string, who ...string) error {
	if len(who) == 0 {
		who = l.needMainKey()
	}
	return l.Say(ctx, "Publish the new files now", append([]string{lead}, append(who, "ritueel sends nothing by itself.")...)...)
}

// endRoot ends the root key on the lost card, with the other root card.
func (j *lostRootJob) endRoot(ctx context.Context, l *Leader) error {
	// The plan is kept after the turn to the folder of the root, and before the end: see [lostRootJob.endedBefore].
	if err := l.into(ctx, j.root.Dir); err != nil {
		return err
	}
	if err := j.keep(l); err != nil {
		return err
	}
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	f := l.Facts()
	key := f.rootKey(j.card)
	if key == nil {
		return errors.New("app: the lost card has no root key")
	}
	if err := l.stopFor(ctx, f.otherEndFirst(key.Label, openpgp.Compromised), endPlanFirst); err != nil {
		return err
	}
	folder, done, err := l.endRootKey(ctx, *key, openpgp.Compromised)
	if err != nil {
		return err
	}
	j.root = l.Facts()
	return l.publishEnded(ctx, folder, done, needRootKey, pinsOnly)
}

// Who needs the new files after the end of a root key.
const (
	needRootKey = "Every machine and person that trusts your root needs these at once. Until a machine has them, it still trusts the key that ended."
	pinsOnly    = "A machine that has only the pins of your root, and no list yet, needs new pins."
)

// The words for the end of a root key that stopped half way: the other keys signed its files then, and nothing is signed again.
const (
	signedAlready = "The other keys signed already, so you need no card, no PIN and no touch."
	finishNeeds   = "You need the folder with the files that can end a key, and you type the name of your root. " + signedAlready
)

// signedBefore is the Prompts of an end that was signed already: it never gives a PIN, so nothing can be signed with it.
type signedBefore struct{}

var errSignedBefore = errors.New("app: the end of this key was signed already, and a card is asked for all the same")

// PIN implements [ceremony.RootSignerPrompts].
func (signedBefore) PIN(context.Context, string, string) ([]byte, error) { return nil, errSignedBefore }

// endRootKey asks for the folder with the files that can end a key, and ends the root key for the reason with the yes of the person. The
// keys that stay sign. They do not for an end that stopped half way, which is finished: they signed already. After it the facts are new.
func (l *Leader) endRootKey(ctx context.Context, key ceremony.CompanyStateKey, reason openpgp.Reason) (Spot, *ceremony.RevokeDone, error) {
	names := []string{key.Pin + ".removal.jws"}
	if key.Fingerprint != "" {
		names = append(names, key.Fingerprint+"."+reason.Text+".asc")
	}
	for {
		found, folder, err := l.endFiles(ctx, Now{Phase: PhaseForm}, names)
		if err != nil {
			return Spot{}, nil, err
		}
		in := ceremony.CompanyRevokeIn{Label: key.Label, Reason: reason, Removal: found[names[0]]}
		if len(names) > 1 {
			in.Revocation = found[names[1]]
		}
		if l.Facts().halfEnds(key.Label, reason) {
			in.Prompts = signedBefore{}
			in.Open = func(context.Context, uint32, int, string) (ceremony.RootSignCard, error) { return nil, errSignedBefore }
			l.Show(Now{Phase: PhaseWork})
		} else if err := l.rootSigners(ctx, key.Card, &in); err != nil {
			return Spot{}, nil, err
		}
		done, err := l.revoke(ctx, func(w *fsx.Writer, env ceremony.Env, window ceremony.Window) (*ceremony.RevokeDone, error) {
			in.Writer, in.Env, in.Window = w, env, window
			l.s.cards.use.Lock()
			defer l.s.cards.use.Unlock()
			return ceremony.RevokeCompany(ctx, in)
		})
		if errors.Is(err, ceremony.ErrNotConfirmed) {
			continue
		}
		if err == nil {
			err = l.s.look(ctx)
		}
		if err != nil {
			return Spot{}, nil, err
		}
		l.tidyAfterEnd(key.Label)
		return folder, done, nil
	}
}

// rootSigners gets the cards of the keys that stay ready to sign the end of the key on the card.
func (l *Leader) rootSigners(ctx context.Context, card string, in *ceremony.CompanyRevokeIn) error {
	f := l.Facts()
	stay := f.keysThatStay(card)
	// The cards sign one after the other, in this order. A computer with one port has the others put in when they are asked for.
	if err := l.back(ctx, stay[0].Card); err != nil {
		return err
	}
	tries := pinFor{l: l, tries: map[string]int{}}
	for _, k := range stay {
		if l.s.cards.here(f.Cards[k.Card].Serial) {
			if err := tries.read(ctx, k.Card); err != nil {
				return err
			}
		}
	}
	l.Show(Now{Phase: PhaseTouch})
	in.Prompts = tries
	in.Swap = func(ctx context.Context, ask ceremony.CompanySwap) error {
		// no card is open here, and the one that comes must be asked which one it is
		if err := func() error {
			l.s.cards.use.Unlock()
			defer l.s.cards.use.Lock()
			return l.back(ctx, ask.Card)
		}(); err != nil {
			return err
		}
		l.Show(Now{Phase: PhaseTouch})
		return tries.read(ctx, ask.Card)
	}
	if open := l.s.cfg.Readers.Cards.CompanySign; open != nil {
		in.Open = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error) {
			card, err := open(ctx, serial, row, purpose)
			if err != nil {
				return nil, err
			}
			whole, ok := card.(ceremony.RootSignCard)
			if !ok {
				return nil, errors.Join(errors.New("app: this card cannot be read"), card.Close())
			}
			return whole, nil
		}
	}
	return nil
}

// revoke runs a revocation on the bundle of the goal, with the yes of the person in the window or at the terminal.
func (l *Leader) revoke(ctx context.Context, run func(*fsx.Writer, ceremony.Env, ceremony.Window) (*ceremony.RevokeDone, error)) (done *ceremony.RevokeDone, err error) {
	w, err := next.OpenToWrite(l.s.dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, w.Close()) }()
	env, confirm := l.confirm(yesIn(l.s.cfg.Window))
	return run(w, env, confirm.Window)
}

// publishEnded puts the new public files beside the files that the person chose, and says who needs them.
func (l *Leader) publishEnded(ctx context.Context, folder Spot, done *ceremony.RevokeDone, who ...string) error {
	var names []string
	var err error
	files := map[string][]byte{}
	for _, a := range done.Artifacts {
		name := filepath.Base(a.Path)
		data, readErr := os.ReadFile(filepath.Join(l.s.dir, filepath.FromSlash(a.Path)))
		files[name], err = data, errors.Join(err, readErr)
		names = append(names, name)
	}
	var under string
	if err == nil {
		under, err = l.publishCopy(folder, files)
	}
	lead := "The new files are in the folder that you chose, under " + under + ": " + strings.Join(names, ", ") + "." + olderFiles(under)
	if err != nil {
		lead = "ritueel could not copy the new files to the folder that you chose. They are in your bundle, in " + filepath.ToSlash(filepath.Dir(done.Artifacts[0].Path)) + "."
	}
	return l.sayPublish(ctx, lead, who...)
}

const publishFolderName = "files-to-publish"

// pinFor asks for the PIN of a root card that signs a revocation. tries are the tries that each card had when it was plugged in, by its name.
type pinFor struct {
	l     *Leader
	tries map[string]int
}

// read asks the card how many tries of its PIN are left. No other card is open then.
func (p pinFor) read(ctx context.Context, card string) error {
	n, err := p.l.rootTries(ctx, uint32(p.l.Facts().Cards[card].Serial))
	if err == nil {
		p.tries[card] = n
	}
	return err
}

// PIN implements [ceremony.RootSignerPrompts].
func (p pinFor) PIN(ctx context.Context, card, _ string) ([]byte, error) {
	if p.tries[card] == 0 { // it came by itself after the others were read
		if err := p.read(ctx, card); err != nil {
			return nil, err
		}
	}
	pins, err := p.l.s.cfg.Window.PINs(ctx, question.PINs{Title: "Type the PIN of your card", Button: "Go on",
		Lines: []string{"The card asks for it before it signs. A wrong one uses up a try."},
		PINs:  []question.CardPIN{{What: question.RootCardPIN, Card: card, Tries: p.tries[card]}}})
	if err != nil {
		return nil, err
	}
	return pins[0], nil
}
