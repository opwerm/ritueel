package app

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/handoff"
)

// What "End this plan" leaves behind, goal by goal. The page shows the steps by itself; these are the sentences that the titles of
// the steps cannot say: what is true of the keys and the cards afterwards, and how the rest is done later.

// restorer is a [Job] that puts a wanted file back once the files of the cards that got nothing are gone.
type restorer interface{ restore(f *Facts) error }

// ending is what one goal leaves when its plan is ended now.
type ending struct {
	// stays are sentences about what is there afterwards. later replaces the usual words about a new plan, when it is set.
	stays []string
	later string
	// left are the lines that "Left to do" gets.
	left []Left
}

// ender is a [Job] that has words of its own. Every job of this package is one.
type ender interface{ ending(f *Facts) ending }

// abandoner is a [Job] that takes back a file of its own, so that nothing acts on it after its plan is gone.
type abandoner interface{ abandon(f *Facts) error }

const (
	publishLater = "With real keys you would now publish your public key again yourself."
	applyMakes   = "The command ritueel apply, with the folder of your keys as --dir, "
	noMore       = "This window does not make the rest of this plan later."
	waitsFor     = "Until then this window does not add a card or renew. " + applyMakes
	filesWait    = "The files of your keys still wait for a step. " + waitsFor + "does it."
)

const (
	ownKeysKept   = "These were test keys of a practice run. Your real keys were not touched."
	emptyCaution  = "Do it only with a card that is used for no other key. Before a reset, unplug every other YubiKey, so that only that card is plugged in, and look twice which card it is."
	notSeenOnSrv  = "ritueel has not seen your public key, as it is now, on a key server. The page of your key says where it is, and you publish it there."
	seenOnSrv     = "A key server shows your public key."
	testNotSent   = "Your public key is not published. This is a test key, and a test key is never sent."
	needsRootCert = "No machine trusts your root by this alone: each needs your root certificate."
)

// madeCards are the names of the cards that the plan of the job sets up anew, or uses as new ones.
func madeCards(job Job, f *Facts) []string {
	switch j := job.(type) {
	case *gpgJob:
		roots, days := j.names(f)
		return append(slices.Clone(roots), days...)
	case *rootJob:
		return j.names(f)
	case *softwareJob:
		return j.madeCards(f)
	case *addCardJob:
		return []string{j.name}
	case *lostCardJob:
		return []string{j.name}
	case *lostRootJob:
		names := append(slices.Clone(j.days), j.newRoot)
		if !slices.Contains(names, j.newKey) {
			names = append(names, j.newKey) // one card often takes both keys
		}
		return names
	case *replaceRootJob:
		return []string{j.name}
	case *newPairJob:
		j.settle(f)
		return []string{j.pub, j.standby, j.day}
	}
	return nil
}

// holdsKey reports whether a bundle has a finished key on the card.
func holdsKey(bundles []*Facts, k KnownCard) bool {
	return slices.ContainsFunc(bundles, func(f *Facts) bool {
		for name, c := range f.Cards {
			if c.Serial == k.Serial && (c.Keys || c.Old || f.Pair != nil && name == f.Pair.Card || name != "" && name == f.oldStandby() || name == f.Published || name == f.Standby || f.Ended[name] != "" || f.rootKey(name) != nil || f.softwareHolds(name) != "") {
				return true
			}
		}
		return false
	})
}

// endingOf is what the plan of the job leaves when it is ended now. free are the cards that the plan set up and that hold no
// finished key: ending the plan takes them off the list of cards, so that they can be used again once they are empty. gone are
// the cards whose files it takes back. The caller holds the lock.
func (s *Sitting) endingOf(job Job, f *Facts, out Outline) (words ending, free []KnownCard, gone []goneCard) {
	if j, ok := job.(seer); ok {
		j.see(s.sight())
	}
	// a practised goal is led as the goal inside, so the sitting says that it is practice
	practising := s.practising
	gone = s.goes(job, f)
	after := f.without(gone)
	if j, ok := job.(*lostRootJob); ok {
		gpg, root := j.gpg, j.root
		j.gpg, j.root = gpg.without(gone), root.without(gone)
		defer func() { j.gpg, j.root = gpg, root }()
	}
	if e, ok := job.(ender); ok {
		words = e.ending(after)
	}
	for _, name := range madeCards(job, f) {
		i := slices.IndexFunc(f.Book.Cards, func(k KnownCard) bool { return k.Name == name })
		at := slices.IndexFunc(gone, func(g goneCard) bool { return g.name == name })
		goes := at >= 0
		if goes {
			home := gone[at].home
			known := i >= 0 && f.Book.Cards[i].Serial == home.Cards[name].Serial
			words.stays = append(words.stays, goneWords(name, known, home.MainKeys() || home.hasSoftwareKeys() || home.Company != nil))
		}
		if i < 0 {
			continue
		}
		k := f.Book.Cards[i]
		if !practising && !goes && (holdsKey(s.bundles, k) || filesWaitFor(s.bundles, k)) {
			continue
		}
		free = append(free, k)
	}
	if practising {
		words = ending{stays: []string{ownKeysKept}, later: "To practise again, start “Practise with test cards” again."}
		words.stays = append(words.stays, emptyWords(free, true)...)
		return words, free, nil
	}
	// the goal of a lost root card has no step "Publish" of its own: the line in "Left to do" leads to the page
	_, lostRoot := job.(*lostRootJob)
	if lostRoot && f.Publishes || slices.ContainsFunc(out.Steps, func(w Work) bool { return w.View.base().Kind == "publish" }) {
		s.publishWords(&words, job, f)
	}
	if r, root := job.(*rootJob); root && (f.Root == nil || !f.Root.Made) {
		// on the cards of the GPG key: they are in use, and are never to be emptied
		var shared []string
		for _, k := range f.Book.Cards {
			if slices.Contains(r.names(f), k.Name) && holdsKey(s.bundles, k) {
				shared = append(shared, k.Name)
			}
		}
		if len(shared) == 2 {
			words.stays = append(words.stays, shared[0]+" and "+shared[1]+" keep your GPG main keys. Do not empty them.")
		}
	}
	words.stays = append(words.stays, emptyWords(free, false)...)
	return words, free, gone
}

// filesWaitFor reports whether the files of a bundle with main keys ask for keys on the card, which holds none: the command
// ritueel apply makes them, so the card is not to be emptied. A new card of a certificate root waits for the next new root key.
func filesWaitFor(bundles []*Facts, k KnownCard) bool {
	return slices.ContainsFunc(bundles, func(f *Facts) bool {
		c, ok := f.Cards[k.Name]
		return ok && c.Serial == k.Serial && ((f.MainKeys() || f.hasSoftwareKeys()) && f.waits() || f.begunRoot(k.Name))
	})
}

// emptyWords say how the cards become empty again, with the words and the caution of the page of a new card.
func emptyWords(cards []KnownCard, practising bool) []string {
	var out []string
	for _, part := range []struct{ role, command string }{{RoleRoot, "ykman piv reset"}, {RoleDay, "ykman openpgp reset"}} {
		var names []string
		for _, c := range cards {
			if c.Role == part.role {
				names = append(names, c.Name)
			}
		}
		if len(names) == 0 {
			continue
		}
		it := "it"
		if len(names) > 1 {
			it = "them"
		}
		first := fmt.Sprintf("Ending the plan takes %s off the list of cards of ritueel. To use %s again, empty %s first.", strings.Join(names, " and "), it, it)
		if practising {
			first = fmt.Sprintf("To use %s for anything else, empty %s first.", strings.Join(names, " and "), it)
		}
		out = append(out, fmt.Sprintf("%s A YubiKey is emptied with its program ykman, by “%s”: it erases every key in that part for ever.", first, part.command))
		if part.role == RoleDay {
			out[len(out)-1] += " ritueel does this too: the page of the card, or “ritueel cards reset NAME gpg”."
		}
	}
	if len(out) > 0 {
		out = append(out, emptyCaution)
	}
	return out
}

// publishWords put what is true about the public key in place of the words for a program that publishes nothing.
func (s *Sitting) publishWords(words *ending, job Job, f *Facts) {
	changed := false
	for i, said := range words.stays {
		if rest, ok := strings.CutSuffix(said, " "+publishLater); ok {
			words.stays[i], changed = rest, true
		}
	}
	dir := f.Dir
	switch j := job.(type) {
	case *gpgJob:
		_, changed = groupOf(f)
	case *lostRootJob:
		if j.gpg != nil {
			dir = j.gpg.Dir
		}
	}
	if !changed {
		return
	}
	said := notSeenOnSrv
	for _, p := range s.pages {
		if p.dir != dir {
			continue
		}
		switch {
		case p.never == neverTest:
			said = testNotSent
		case p.published():
			said = seenOnSrv
		}
	}
	words.stays = append(words.stays, said)
}

func (j *gpgJob) ending(f *Facts) ending {
	if _, made := groupOf(f); !made {
		return ending{stays: []string{"No main key is made."}, later: "To make your keys, start “Make my GPG key” again."}
	}
	roots, _ := j.names(f)
	e := ending{
		stays: []string{"Your main keys are made, and they stay."},
		later: fmt.Sprintf("This window does not offer this goal again. Put %s in two different places, and look that the files that can end a key are in both of your places.", strings.Join(roots, " and ")),
	}
	if f.waits() {
		said := filesWait
		if _, days := j.names(f); len(days) > 0 {
			for _, name := range days {
				if c, there := f.Cards[name]; there && !c.Keys {
					said += f.takeOut(name)
				}
			}
		}
		e.stays = append(e.stays, said)
	} else if len(f.dayCards()) == 0 {
		e.later += " “Add a day-to-day card” makes your day-to-day card."
	}
	if _, days := j.names(f); f.Window && len(days) > 0 && f.Cards[days[0]].Keys && j.use != actCardUsed {
		e.notUsedYet(days[0])
	}
	return e
}

// notUsedYet adds what "Left to do" says of a new day-to-day card that this computer does not use.
func (e *ending) notUsedYet(card string) {
	e.stays = append(e.stays, "Your computer does not use "+card+" yet. “Left to do” says how.")
	e.left = append(e.left, Left{Kind: leftUseCard, Card: card})
}

func (j *rootJob) ending(f *Facts) ending {
	if f.Root == nil || !f.Root.Made {
		return ending{stays: []string{"No root key is made."}, later: "To make the root, start “Make my own certificate root” again."}
	}
	cards := j.names(f)
	return ending{
		stays: []string{fmt.Sprintf("Your certificate root is made: %s and %s hold its two keys, and it can sign intermediates.", cards[0], cards[1]), needsRootCert},
		later: fmt.Sprintf("This window does not offer this goal again. Your root certificate is in the folder of your keys. Put %s and %s in two different places, and look that the files that can end a key are in both of your places.", cards[0], cards[1]),
		left:  []Left{installLeft(f.Name)},
	}
}

func (j *signJob) ending(f *Facts) ending {
	stem := j.requestName()
	if j.answeredFor(stem) {
		e := ending{
			stays: []string{fmt.Sprintf("Your root has signed the certificate of %s, and it stays valid. It is in the folder of your keys, in requests/%s.", stem, stem)},
			later: "Nothing has to be signed again.",
		}
		if !inCloud(f) {
			e.left = []Left{{Kind: leftCardPlace}}
		}
		return e
	}
	e := ending{later: "To sign it, start “Sign an intermediate” again."}
	switch {
	case stem == "" || j.dir == "" || !exists(filepath.Join(j.dir, requestFile(stem, handoff.FileCSR))):
	case len(j.wrote) > 0:
		e.stays = []string{"Nothing is signed. The copy of the request in the folder of your keys is taken out, so that nothing signs it later. Your own file stays."}
	default:
		// it was there before this goal, or ritueel was started again since it was written
		e.stays = []string{fmt.Sprintf("Nothing is signed. The request of %s stays in the folder of your keys, in requests/%s, and the command ritueel apply would sign it. Take that folder out if the service must get no certificate.", stem, stem)}
	}
	return e
}

// requestName is the name of the request that the goal is about, also in a stopped goal that did not read it again.
func (j *signJob) requestName() string {
	if j.req != nil {
		return j.req.stem
	}
	return j.stem
}

func (j *signJob) abandon(*Facts) error {
	if j.answeredFor(j.requestName()) {
		return nil
	}
	return j.unwrite()
}

// newCardEnding says what a new day-to-day card is left as.
func newCardEnding(f *Facts, name string) []string {
	c := f.Cards[name]
	switch {
	case c.Keys && !c.Loaded && f.Encrypted:
		return []string{
			name + " has its keys, and your main key signed for them: they are part of your key now. " + publishLater,
			fmt.Sprintf("The key for your mail is not on %s, so it cannot open your mail. %sputs it there. Until then this window does not add a card or renew.", name, applyMakes),
		}
	case c.Keys:
		return []string{name + " has its keys, and your main key signed for them: they are part of your key now. " + publishLater}
	}
	if _, there := f.Cards[name]; there && f.waits() {
		return []string{fmt.Sprintf("%s has no key yet. The files of your keys ask for keys on it. %smakes them.", name, waitsFor) + f.takeOut(name)}
	}
	return nil
}

// newRootCardEnding says what the card of a new root key is left as, when that key is not made.
func newRootCardEnding(f *Facts, name string) []string {
	if said := entryStays(f, name); said != "" {
		return []string{said}
	}
	switch {
	case !f.begunRoot(name):
		return nil
	case f.Cards[name].Ready:
		return []string{name + " is set up, and it has no root key. The next new root key of this window goes on it. Do not empty it."}
	}
	return []string{fmt.Sprintf("%s is not set up to its end, and until then this window does not renew your root. The next new root key of this window goes on it, and sets it up first. "+
		"If %s is not to get a key, take %s out of the folder of your keys.", name, name, cardPath(name))}
}

func (j *addCardJob) ending(f *Facts) ending {
	e := ending{stays: newCardEnding(f, j.name)}
	if len(e.stays) > 0 {
		e.later = noMore
	}
	if f.Cards[j.name].Keys {
		e.left = []Left{{Kind: leftCardPlace, Card: f.Published, ApartFrom: f.Standby}}
		if f.Window && j.use != actCardUsed {
			e.notUsedYet(j.name)
		}
	}
	return e
}

// abandon takes the entry of a new root key that is not made out of ritueel.yaml, so that no later apply makes it.
func (j *lostRootJob) abandon(*Facts) error {
	if j.root == nil {
		return nil
	}
	return dropNewKey(j.root, j.newKey)
}

// ending reads the two bundles of the job, not the facts of the one that it works in now: see takes them.
func (j *lostRootJob) ending(*Facts) ending {
	var e ending
	if g := j.gpg; g != nil {
		switch {
		case g.halfEndedCard() == j.card:
			e.stays = []string{"No record says yet that the main key on " + j.card + " is ended. " + halfDone}
			e.later = "To finish it, start this again from the page of " + j.card + "."
		case g.Ended[j.card] == "":
			e.stays = []string{"No key is ended. " + j.card + " still holds valid keys."}
			e.later = "If the card is lost, start this again from the page of " + j.card + "."
		default:
			e.stays = []string{"The main key on " + j.card + " is ended. That cannot be taken back. " + publishLater}
			if g.Standby == "" || g.Standby == j.card {
				e.stays = append(e.stays, "There is no new standby key yet. Keep "+g.Published+" safe.")
			}
			for _, name := range append(slices.Clone(j.days), j.newRoot) {
				if _, there := g.Cards[name]; there && name != g.Standby {
					e.stays = append(e.stays, newCardEnding(g, name)...)
				}
			}
			if g.waits() && !slices.ContainsFunc(e.stays, func(said string) bool { return strings.Contains(said, waitsFor) }) {
				e.stays = append(e.stays, filesWait)
			}
			e.later = noMore
			e.left = append(e.left, publishEndedLeft(g.Book, g.Dir, g.Publishes))
		}
	}
	if r := j.root; r != nil {
		switch {
		case r.halfEndedCard() == j.card:
			e.stays = append(e.stays, "No record says yet that the root key on "+j.card+" is ended. "+halfDone)
			e.later = "To finish it later, take the line under “Left to do”."
		case !j.rootEnded():
			e.stays = append(e.stays, "The root key on "+j.card+" is still on the list of your root.")
			if e.later == "" {
				e.later = "If the card is lost, start this again from the page of " + j.card + "."
			}
		default:
			e.stays = append(e.stays, "The root key on "+j.card+" is off the list of your root. That cannot be taken back. "+
				"Give the new files of your root to every machine that trusts it.")
			if !j.rootWhole() {
				e.stays = append(e.stays, oneRootKey)
			}
			e.stays = append(e.stays, newRootCardEnding(r, j.newKey)...)
			e.left = append(e.left, Left{Kind: leftPublishEnded, Key: wayRoot})
			if e.later == "" {
				e.later = noMore
			}
		}
	}
	return e
}

func (j *lostCardJob) ending(f *Facts) ending {
	if !f.Cards[j.card].Lost {
		return ending{
			stays: []string{"No key is ended. " + j.card + " still holds valid keys."},
			later: "If the card is lost, start “A card is lost or stolen” again.",
		}
	}
	e := ending{
		stays: []string{"The keys of " + j.card + " are ended. That cannot be taken back. " + publishLater},
		left:  []Left{{Kind: leftCardPlace, Card: f.Published, ApartFrom: f.Standby}},
	}
	if j.name != "" {
		e.stays = append(e.stays, newCardEnding(f, j.name)...)
	}
	e.later = noMore
	if len(e.stays) == 1 {
		e.later = "A new day-to-day card you make with “Add a day-to-day card”."
	}
	if i := slices.IndexFunc(f.Book.Owners, func(o BookOwner) bool { return slices.Contains(o.Bundles, f.Dir) }); i >= 0 && len(f.dayCards()) == 0 {
		e.left = append(e.left, Left{Kind: leftNoDayCard, Key: gpgKeyID(f.Book.Owners[i].ID)})
	}
	return e
}

func (j *renewJob) ending(f *Facts) ending {
	if !j.done(f) {
		return ending{stays: []string{"Nothing is renewed: every last day is as it was."}, later: "To renew, start “Renew for a year” again."}
	}
	said := "Your keys have their new last days, and that cannot be taken back. " + publishLater
	if f.hasSoftwareKeys() && !j.root {
		said = "Your keys have their new last days, and that cannot be taken back. With a real key you would now publish its new keyring file yourself."
	}
	if j.root {
		said = "Your certificate root has its new last day, and that cannot be taken back. With a real root you would now publish its new files yourself."
	}
	e := ending{stays: []string{said}, later: "Nothing else is left to renew."}
	if j.root && inCloud(f) { // no card was used
		return e
	}
	cards := j.rootCards(f)
	back := Left{Kind: leftCardPlace, Card: cards[0]}
	if len(cards) == 2 {
		back.ApartFrom = cards[1]
	}
	e.left = []Left{back}
	return e
}
