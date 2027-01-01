package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal behind "Keys we found" on the Publish page (record 0021, rules 11 to 13): the public key takes the keys
// that the person says they made, and ends those that they do not use any more or lost. The page holds what was found and
// what was said, so the goal begins there. From the first step on, the plan file keeps the named keys and the public packets
// of those to add, so that a stopped goal goes on: the folder of keys says what is done, and the ceremony judges the rest
// again. One ceremony changes the keys of one main key, so keys of two main keys are two steps with a yes each.

type foundKeysGoal struct{}

const foundKeysID = "found-keys"

// ID implements [Goal].
func (foundKeysGoal) ID() string { return foundKeysID }

// Listed says which goal of the list this is: a key that is lost is ended here, as a lost card's keys are.
func (foundKeysGoal) Listed() guide.GoalID { return guide.GoalLostCard }

// Read implements [Goal].
func (foundKeysGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantFoundKeys {
		return nil, nil
	}
	if w.Key == "" {
		return nil, fmt.Errorf("%w: the wish names no key", window.ErrMessage)
	}
	return &foundKeysJob{id: w.Key}, nil
}

// Resume implements [Goal]. The plan file was held to its form when it was read, and nothing in it is trusted: the ceremony
// judges the keys and verifies the packets again. A key is named by its fingerprint here, because the page that had its
// words is gone.
func (foundKeysGoal) Resume(p Plan) (Job, error) {
	if len(p.FoundKeys) == 0 {
		return nil, fmt.Errorf("app: the plan file does not name the keys of its goal")
	}
	j := &foundKeysJob{}
	for _, k := range p.FoundKeys {
		c := &keyChange{label: k.Label, encrypts: k.OldMail, signer: k.RootCard}
		c.named.Add = k.Add
		if k.Packets != "" {
			c.named.Found = []byte(k.Packets)
		}
		for _, fp := range k.Add {
			c.added = append(c.added, "the key "+fp)
		}
		for _, e := range k.End {
			reason := openpgp.Superseded
			if e.Reason == openpgp.Compromised.Text {
				reason = openpgp.Compromised
			}
			c.named.End = append(c.named.End, ceremony.EndKey{Fingerprint: e.Fingerprint, Reason: reason})
			c.ended = append(c.ended, "the key "+e.Fingerprint+": "+whyEnded(reason))
		}
		if c.signer != "" {
			c.touches = len(c.named.End)
		}
		j.changes = append(j.changes, c)
	}
	return j, nil
}

// whyEnded says a reason as the person chose it.
func whyEnded(reason openpgp.Reason) string {
	if reason == openpgp.Compromised {
		return "it is lost or stolen"
	}
	return "you do not use it any more"
}

// foundKeysJob is the answers of the person, as they stood when the goal was asked for.
type foundKeysJob struct {
	// id is that of the page, "" in a goal that was resumed.
	id      string
	changes []*keyChange
}

// keyChange is what changes under one main key.
type keyChange struct {
	label string
	named ceremony.NamedKeys
	// added and ended are the keys in words.
	added, ended []string
	// encrypts is true when a key that ends is one that mail is encrypted to.
	encrypts bool
	// signer is the root card that signs, "" for none, and touches how often it is touched: both from the plan.
	signer  string
	touches int
}

// doneIn reports whether the folder of keys holds the change already, however it came there: each key to add is in the
// public key, and each key to end has ended. A folder that cannot be read, as with a ceremony that is open, holds nothing.
func (c *keyChange) doneIn(f *Facts) bool {
	fsys, err := fsx.OpenFS(f.Dir)
	if err != nil {
		return false
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		return false
	}
	subkey := func(fingerprint string) (personalstate.Subkey, bool) {
		for _, k := range st.MainKeys {
			if i := slices.IndexFunc(k.Subkeys, func(s personalstate.Subkey) bool { return s.Fingerprint == fingerprint }); i >= 0 {
				return k.Subkeys[i], true
			}
		}
		return personalstate.Subkey{}, false
	}
	for _, fp := range c.named.Add {
		if _, there := subkey(fp); !there {
			return false
		}
	}
	for _, e := range c.named.End {
		s, there := subkey(e.Fingerprint)
		if !there || !s.Revoked && (!s.HasEnd || s.End.After(f.now())) {
			return false
		}
	}
	return true
}

// keep writes the plan of the goal.
func (j *foundKeysJob) keep(l *Leader) error {
	var found []owners.FoundKeys
	for _, c := range j.changes {
		k := owners.FoundKeys{Label: c.label, Add: c.named.Add, RootCard: c.signer, OldMail: c.encrypts, Packets: string(c.named.Found)}
		for _, e := range c.named.End {
			k.End = append(k.End, owners.FoundEnd{Fingerprint: e.Fingerprint, Reason: e.Reason.Text})
		}
		found = append(found, k)
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: foundKeysID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), FoundKeys: found})
}

// ending implements [ender].
func (j *foundKeysJob) ending(f *Facts) ending {
	var e ending
	var cards []string
	changed, ended, left := -1, false, false // changed is the last sentence about a change that is made
	for _, c := range j.changes {
		if !c.doneIn(f) {
			left = true
			e.stays = append(e.stays, "Nothing is changed under the main key "+c.label+".")
			continue
		}
		changed, ended = len(e.stays), ended || len(c.named.End) > 0
		e.stays = append(e.stays, "Your public key has the change of the main key "+c.label+". That cannot be taken back.")
		if c.signer != "" && !slices.Contains(cards, c.signer) {
			cards = append(cards, c.signer)
		}
	}
	if changed >= 0 {
		e.stays[changed] += " " + publishLater
		e.later = noMore
	}
	if left {
		e.later = "To change the rest, look for older copies again on the page of your key."
	}
	if ended {
		e.left = append(e.left, publishEndedLeft(f.Book, f.Dir, f.Publishes))
	}
	for _, card := range cards {
		apart := f.Standby
		if card == f.Standby {
			apart = f.Published
		}
		e.left = append(e.left, Left{Kind: leftCardPlace, Card: card, ApartFrom: apart})
	}
	return e
}

// encryption are the two key flags of a key that mail is encrypted to (RFC 9580, section 5.2.3.29).
const encryption = 0x04 | 0x08

// find implements [keyJob]. The caller holds the lock.
func (j *foundKeysJob) find(s sight) (*Facts, error) {
	p := s.s.pages[j.id]
	if p == nil || p.found == nil {
		return nil, window.ErrNotNow
	}
	plan, err := publish.Decide(p.found.keys, p.choices())
	// a main key that somebody else can use ends with all its keys: that is another step
	if err != nil || len(plan.Stolen) > 0 || len(plan.Add)+len(plan.End) == 0 {
		return nil, window.ErrNotNow
	}
	j.changes = nil
	of := func(label string) *keyChange {
		if i := slices.IndexFunc(j.changes, func(c *keyChange) bool { return c.label == label }); i >= 0 {
			return j.changes[i]
		}
		j.changes = append(j.changes, &keyChange{label: label})
		return j.changes[len(j.changes)-1]
	}
	name := func(fingerprint string) (string, bool) {
		i := slices.IndexFunc(p.found.keys, func(f publish.Found) bool { return f.Fingerprint == fingerprint })
		can := p.found.keys[i].Can
		words := p.names.DayKey(fingerprint, can)
		if !strings.Contains(words, fingerprint) {
			words += ", " + fingerprint
		}
		return words, can&encryption != 0 || fingerprint == p.names.Encryption
	}
	added := map[string][]publish.Found{}
	for _, f := range plan.Add {
		c := of(f.Main.Label)
		c.named.Add = append(c.named.Add, f.Fingerprint)
		words, _ := name(f.Fingerprint)
		c.added = append(c.added, words)
		added[c.label] = append(added[c.label], f)
	}
	for _, e := range plan.End {
		c := of(e.Main.Label)
		c.named.End = append(c.named.End, ceremony.EndKey{Fingerprint: e.Fingerprint, Reason: e.Reason})
		words, encrypts := name(e.Fingerprint)
		c.ended, c.encrypts = append(c.ended, words+": "+whyEnded(e.Reason)), c.encrypts || encrypts
	}
	for _, c := range j.changes {
		if found := added[c.label]; len(found) > 0 {
			if c.named.Found, err = publish.FoundBytes(found); err != nil {
				s.s.cfg.Fault(err)
				return nil, window.ErrNotNow
			}
		}
	}
	for _, f := range s.bundles {
		if f.Dir == p.dir {
			return f, nil
		}
	}
	return nil, window.ErrNotNow
}

// plan is the plan of one change, judged now. It writes nothing.
func (c *keyChange) plan(f *Facts) (*ceremony.PlanOut, error) {
	b, err := next.Open(f.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = b.Close() }()
	cer, err := b.NamedKeys(context.Background(), c.named)
	if err != nil {
		return nil, err
	}
	if err := cer.MakePlan(context.Background(), next.PlanInputs{Env: f.env}); err != nil {
		return nil, err
	}
	return cer.Plan(), nil
}

const (
	oldMail       = "An ended encryption key still opens old mail: keep the key, its backup and its card."
	oldKeyNoEnd   = "Ending a key that your old key signed for is not built in this window yet."
	noKeyOnCard   = "ritueel changes a public key only when one of your main keys is on a card. Make your new keys first."
	foundKeysLead = "Your public key changes as you decided. A key that ends stays in it, marked as ended."
)

// does says in words what one change does.
func (c *keyChange) does() string {
	var out []string
	if n := len(c.added); n > 0 {
		out = append(out, "Add "+count(n, "key", "keys")+" that you made.")
	}
	if n := len(c.ended); n > 0 {
		out = append(out, "End "+count(n, "key", "keys")+".")
	}
	if c.signer == "" {
		return strings.Join(append(out, "No card and no touch."), " ")
	}
	return strings.Join(append(out, "You need "+c.signer+" and its PIN.", touchesText(c.touches)+"."), " ")
}

func count(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

// title is the name of the step of one change.
func (j *foundKeysJob) title(c *keyChange) string {
	title := "Add and end keys"
	switch {
	case len(c.ended) == 0:
		title = "Add keys to your public key"
	case len(c.added) == 0:
		title = "End keys"
	}
	if len(j.changes) > 1 {
		title += ", main key " + c.label
	}
	return title
}

// Preview implements [Job].
func (j *foundKeysJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{Lead: foundKeysLead, Warn: "After you publish it, this cannot be taken back.",
		Guide: &Link{Page: "guide", Slug: gpgGuide, Place: placeCards}}
	if f.Open != "" {
		return p.cannot(unfinished), nil
	}
	if f.HalfEnded != nil {
		return p.cannot(f.endFirst()), nil
	}
	var cards []string
	for _, c := range j.changes {
		plan, err := c.plan(f)
		if slices.Contains(reasonsOf(err), ceremony.ReasonNoBornKey) {
			return p.cannot(noKeyOnCard), nil
		}
		if err != nil {
			return p.cannot(sentence(err)), nil
		}
		c.signer, c.touches = "", int(plan.Plan.Touches)
		switch root := plan.SubkeyChanges.RootCard; {
		case root == nil && len(c.ended) > 0:
			return p.cannot(oldKeyNoEnd), nil
		case root != nil && f.Cards[root.Card].Kind != testCard && !f.realRootCards:
			return p.cannot(realRefused), nil
		case root != nil:
			c.signer = root.Card
			if !slices.Contains(cards, c.signer) {
				cards = append(cards, c.signer)
			}
		}
		if c.encrypts {
			p.Warn = oldMail + " After you publish the change, it cannot be taken back."
		}
		p.Rows = append(p.Rows, ChangeRow{Title: j.title(c), Does: c.does()})
	}
	p.Ready = "your yes."
	if len(cards) > 0 {
		p.Ready = strings.Join(cards, " and ") + " and the PIN."
	}
	if f.Publishes {
		p.Rows = append(p.Rows, ChangeRow{Title: "Publish", Does: publishRow})
	} else {
		p.NotBuilt = notPublished
	}
	for _, card := range cards {
		p.Rows = append(p.Rows, ChangeRow{Title: "Put " + card + " back", Does: "In its place."})
	}
	p.CanStart = true
	return p, nil
}

// sure are the sentences before the typed name.
func (c *keyChange) sure(publishes bool) []string {
	var out []string
	for _, words := range c.added {
		out = append(out, "Added: "+words+". You say that you made it.")
	}
	for _, words := range c.ended {
		out = append(out, "Ended: "+words+".")
	}
	if c.encrypts {
		out = append(out, oldMail)
	}
	if publishes {
		return append(out, "Others see it when you publish your public key, later in this plan.")
	}
	return append(out, "ritueel does not publish this. Publish your public key again yourself.")
}

// Outline implements [Job].
func (j *foundKeysJob) Outline(f *Facts) Outline {
	out := Outline{Title: "Your older keys", Way: wayGPG, Place: placeCards, Parts: []string{"Change", "Put away"}, Later: true}
	var cards []string
	for i, c := range j.changes {
		needs, signs := "your yes", []string{}
		if c.signer != "" {
			needs, signs = c.signer+" and its PIN, "+touchesText(c.touches), []string{c.signer}
			if !slices.Contains(cards, c.signer) {
				cards = append(cards, c.signer)
			}
		}
		step := &TouchStep{Base: Base{Kind: "touch", Part: 0, Title: j.title(c), Needs: needs}, Run: RunChangeKeys, Cards: signs, Touches: c.touches,
			Sure: c.sure(f.Publishes), Local: !f.Publishes, PublishNext: f.Publishes}
		// a step is done when it and those before it are, so that none of them is passed over
		done := func(f *Facts) bool {
			return !slices.ContainsFunc(j.changes[:i+1], func(c *keyChange) bool { return !c.doneIn(f) })
		}
		out.Steps = append(out.Steps, Work{View: step, Done: done, Do: func(ctx context.Context, l *Leader) error {
			if err := j.keep(l); err != nil {
				return err
			}
			// a ceremony that is open hides what is done, so it is closed first
			if err := l.settle(ctx, ""); err != nil {
				return err
			}
			if c.doneIn(l.Facts()) {
				return nil
			}
			what := c.named
			if err := l.Ceremony(ctx, Ceremony{Kind: next.CardRevocation, Phase: PhaseRun, Name: l.Facts().Name, Step: step, Keys: &what}); err != nil {
				return err
			}
			// what was found and said is about the public key as it was
			page := l.owner().ID + "/" + mainTile
			l.s.update(func() {
				if p := l.s.pages[page]; p != nil {
					p.fresh()
				}
			})
			return nil
		}})
	}
	part := 1
	if f.Publishes {
		var main string
		if len(cards) > 0 {
			main = cards[0]
		}
		out.Parts, part = []string{"Change", "Publish", "Put away"}, 2
		out.Steps = append(out.Steps, publishWork(PublishStep{Base: publishBase(1, "Publish what changed"), Which: "found-keys", Main: main}))
	}
	for _, card := range cards {
		apart := f.Standby
		if card == f.Standby {
			apart = f.Published
		}
		out.Steps = append(out.Steps, cardBack(card, apart, part))
	}
	if len(cards) == 0 {
		out.Parts = out.Parts[:len(out.Parts)-1]
	}
	return out
}
