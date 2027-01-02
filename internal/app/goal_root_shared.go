package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the certificate root on the two root cards that hold the main keys of the person already. The root has a bundle of its own, and
// its keys take the next row of each card. The bundle of the key keeps the secrets of the two cards, so it hands them over: for each card the
// bundle of the root writes a request, the bundle of the key answers it, and the answer goes back. The command line does the same
// (docs/guides/company-root-on-two-cards.md). No step here sets a PIN: the two cards have theirs.

// sharedRow is the row of a card that a new root takes, beside the row that the key of the person has.
const sharedRow = wanted.FirstBundleRow + 1

// theKey is the bundle of the key of a person whose main keys are on two root cards.
type theKey struct {
	facts *Facts
	// cards are the names of the two cards, sorted, and owner is the name of the person.
	cards []string
	owner string
}

// keyBundle finds the bundle of a key with main keys on the two cards of the names, or on any two cards for nil. A bundle that cannot be read
// is none. A known limit: for nil it takes the first key that fits, so a person with two GPG keys gets the root on the cards of the first one.
func keyBundle(ctx context.Context, book Book, names []string) *theKey {
	want := slices.Sorted(slices.Values(names))
	for _, o := range book.Owners {
		for _, dir := range o.Bundles {
			f, err := readFacts(ctx, book, dir)
			if err != nil || f.Root != nil || f.Published == "" || f.Standby == "" {
				continue
			}
			cards := slices.Sorted(slices.Values([]string{f.Published, f.Standby}))
			if names != nil && !slices.Equal(cards, want) || names == nil && f.HalfEnded != nil { // that key hands out no secrets now
				continue
			}
			// a card of this bundle, and not another card that got the same name
			if slices.ContainsFunc(cards, func(name string) bool {
				k, ok := book.card(f.Cards[name].Serial)
				return !ok || k.Name != name
			}) {
				continue
			}
			return &theKey{facts: f, cards: cards, owner: o.Name}
		}
	}
	return nil
}

// sharedPreview changes the plan of two new cards into that of the cards of the key.
func sharedPreview(p *Preview) {
	for i := range p.Have {
		p.Have[i].Text = "A root card of yours. It keeps your main key, and takes one root key beside it."
	}
	p.Plan.Ready = "your two root cards with their PINs, your passphrase for ritueel, and two places for files"
	p.Plan.Rows = List[PlanRow]{
		{Title: "Prepare", Does: "Name your root.", Needs: "No card yet."},
		{Title: "Root cards", Does: "Make the two root keys on the cards of your GPG key.", Needs: fmt.Sprintf("Both root cards. About %d touches, 10 minutes.", rootTouches)},
		{Title: "Root certificate", Does: "Take the file that a machine needs to trust your root.", Needs: "You give it out yourself. 2 minutes."},
		{Title: "Put away", Does: "The two root cards go to two different places.", Needs: "You can also do this later."},
	}
}

// sharedOutline is the outline on the cards of the key: the cards are ready, so one step with touches follows the name and the places.
func (j *rootJob) sharedOutline(key *theKey) Outline {
	j.owner = key.owner
	out := Outline{Title: "Make my own certificate root", Way: wayRoot, Place: placeCards, Parts: []string{"Prepare", "Root cards", "Root certificate", "Put away"}}
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	add(rootNameWork(func(f *Facts) bool { return f.Root != nil && f.Name != "" }, j.name, "A", "B"))
	places := Work{View: plain(StepEndPlaces, 0, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }}
	add(places)
	both := fmt.Sprintf("%s and %s", j.cards[0], j.cards[1])
	keys := &TouchStep{Base: Base{Kind: "touch", Part: 1, Title: "Make the two root keys",
		Needs: fmt.Sprintf("%s, your passphrase, about %d touches, 5 minutes", both, rootTouches)},
		Run: RunRootKeys, Cards: j.cards, Only: true, Touches: rootTouches,
		Sure: []string{"Two new root keys are made, one on each card, beside your main keys. Your main keys and your PINs stay as they are.",
			"The files of your GPG key hand the secrets of the two cards to the files of the root.", noRecovery}}
	add(Work{View: keys, Done: func(f *Facts) bool { return f.Root != nil && f.Root.Made }, Do: func(ctx context.Context, l *Leader) error {
		if err := j.handOver(ctx, l, key.facts); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.CompanyBirth, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: keys, EndNotices: l.noticeFolder})
	}})
	j.rootEnd(&out)
	return out
}

// secretsFiles are the request for the secrets of a card and its answer, as paths in a bundle.
func secretsFiles(card string) (request, answer string) {
	name := "card-secrets-" + card
	base := "requests/" + name + "/" + name + ".card-secrets."
	return base + "json", base + "age"
}

// The words for a card or a file that stands in the way.
const (
	cardTaken       = "%s holds a key already in the place that the new root takes. ritueel does not write over it, and nothing was changed."
	otherSecretsAsk = "The files of your GPG key hold another request for the card %s, and ritueel does not change it."
)

// handOver brings the secrets of both cards into the bundle of the root. What is there already is not made again, so it goes on after a stop.
func (j *rootJob) handOver(ctx context.Context, l *Leader, key *Facts) error {
	if err := l.stopFor(ctx, key.endFirst(), endPlanFirst); err != nil {
		return err
	}
	// the files of the key were locked with this passphrase
	if err := l.open(ctx, key); err != nil {
		return err
	}
	if err := j.wantShared(ctx, l, key); err != nil {
		return err
	}
	missing := func() (out []string) {
		for _, name := range j.cards {
			if _, answer := secretsFiles(name); !inBundle(l.s.dir, answer) {
				out = append(out, name)
			}
		}
		return out
	}
	if len(missing()) == len(j.cards) {
		// before anything is written for this root
		if err := j.roomOnCards(ctx, l); err != nil {
			return err
		}
	}
	todo := missing()
	if len(todo) == 0 {
		return nil
	}
	if slices.ContainsFunc(todo, func(name string) bool { request, _ := secretsFiles(name); return !inBundle(l.s.dir, request) }) {
		if err := writeRequests(ctx, l, l.s.dir); err != nil {
			return err
		}
	}
	// every card is looked at before one is answered
	for _, name := range todo {
		if err := l.sameRequest(ctx, key, name); err != nil {
			return err
		}
	}
	for _, name := range todo {
		if err := l.takeSecrets(ctx, key, name); err != nil {
			return err
		}
	}
	return nil
}

// sameRequest ends the goal when the bundle of the key holds another request for the card than the one of this root: somebody else put it there.
func (l *Leader) sameRequest(ctx context.Context, key *Facts, name string) error {
	request, _ := secretsFiles(name)
	asked, err := fromBundle(l.s.dir, request)
	if err != nil {
		return err
	}
	have, err := fromBundle(key.Dir, request)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case bytes.Equal(have, asked):
		return nil
	}
	if err := l.Say(ctx, haltTitle, fmt.Sprintf(otherSecretsAsk, name)); err != nil {
		return err
	}
	return fmt.Errorf("%w: another request for card secrets stands", errHalt)
}

// wantShared writes the card files of the root: the two cards of the key, whose row of the key the root leaves alone.
func (j *rootJob) wantShared(ctx context.Context, l *Leader, key *Facts) error {
	for _, name := range j.cards {
		card := key.Cards[name]
		if !l.s.cfg.RealRootCards && card.Kind != testCard {
			if err := l.Say(ctx, haltTitle, realRefused); err != nil {
				return err
			}
			return fmt.Errorf("%w: %w", errHalt, errRealCard)
		}
		if err := writeOwn(l.s.dir, cardDir+"/"+name+".yaml", sharedCardFile(card)); err != nil {
			return err
		}
	}
	return l.s.look(ctx)
}

// sharedCardFile is the card file of a root for a card that holds a main key of the person: the row of that key is left alone.
func sharedCardFile(card CardFacts) []byte {
	return fmt.Appendf(nil, "version: 1\nserial: %q\nkind: %s\napplications: [piv]\nother_rows: [%d]\n", card.Serial.String(), card.Kind, wanted.FirstBundleRow)
}

// roomOnCards waits for both cards and looks at the place that the root takes on each. It sends nothing secret to a card.
func (j *rootJob) roomOnCards(ctx context.Context, l *Leader) error {
	for {
		f := l.Facts()
		need := make([]next.Card, len(j.cards))
		for i, name := range j.cards {
			need[i] = next.Card{Name: name, Serial: f.Cards[name].Serial.String(), Root: true}
		}
		if _, err := l.Until(ctx, func() (Now, []string, bool) {
			now := l.cardsFor(need, true)
			now.Phase = PhaseCards
			return now, nil, len(now.Missing)+len(now.Extra) == 0
		}); err != nil {
			return err
		}
		refused, err := l.lookAtCards(ctx, need)
		if err != nil || refused == "" {
			return err
		}
		if err := l.Say(ctx, haltTitle, refused); err != nil {
			return err
		}
		if _, err := l.Form(ctx, Now{Phase: PhaseMissed, Stop: &StopView{Why: StopStopped}}, actAgain); err != nil {
			return err
		}
	}
}

// lookAtCards says in one sentence why the cards cannot take a root, or "".
func (l *Leader) lookAtCards(ctx context.Context, need []next.Card) (refusal string, err error) {
	release, err := l.s.cfg.Window.Hold(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	l.s.cards.use.Lock()
	defer l.s.cards.use.Unlock()
	for _, card := range need {
		err := ceremony.CheckRootSlots(ctx, card.Name, card.Serial, sharedRow, l.s.cfg.Readers.RootCheck)
		var refused *ceremony.RefusedError
		switch {
		case errors.As(err, &refused) && slices.Contains(refused.Reasons, ceremony.ReasonSlotOccupied):
			return fmt.Sprintf(cardTaken, card.Name), nil
		case err != nil:
			return sentence(err), nil
		}
	}
	return "", nil
}

// takeSecrets has the bundle of the key answer the request for the secrets of one card, and takes the answer. The request is in that bundle only
// while the answer is made and after it was made: after a "no" or a stop it is taken out again.
func (l *Leader) takeSecrets(ctx context.Context, key *Facts, name string) error {
	request, answer := secretsFiles(name)
	asked, err := fromBundle(l.s.dir, request)
	if err != nil {
		return err
	}
	if !inBundle(key.Dir, answer) {
		lay := func() (func() error, error) {
			// one that is there already, with the same bytes, is not ours to take out
			there := inBundle(key.Dir, request)
			return func() error {
				if there || inBundle(key.Dir, answer) {
					return nil
				}
				return removeOwn(key.Dir, request)
			}, writeOwn(key.Dir, request, asked)
		}
		if err := l.Ceremony(ctx, Ceremony{Kind: next.CardAnswer, Phase: PhaseWork, Now: true, Dir: key.Dir, Request: request, Lay: lay}); err != nil {
			return err
		}
	}
	data, err := fromBundle(key.Dir, answer)
	if err != nil {
		return err
	}
	return writeOwn(l.s.dir, answer, data)
}

// writeRequests writes the requests that the birth of the root in dir waits for.
func writeRequests(ctx context.Context, l *Leader, dir string) error {
	b, err := next.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = b.Close() }()
	c, err := b.Next(ctx, l.s.cfg.Now, next.Options{})
	if err != nil {
		return err
	}
	if c.Kind() != next.CardRequests {
		return fmt.Errorf("%w: kind %v, and the step is %v", errOtherCeremony, c.Kind(), next.CardRequests)
	}
	return c.WriteCardRequests()
}

// inBundle reports whether the bundle dir has the file rel.
func inBundle(dir, rel string) bool {
	_, err := fromBundle(dir, rel)
	return err == nil
}

// fromBundle reads the file rel of the bundle dir.
func fromBundle(dir, rel string) ([]byte, error) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }()
	return fsx.ReadFile(fsys, rel)
}

// writeOwn writes the file rel of the bundle dir with its folders. A file that is there with the same bytes stays, and one with other bytes is an
// error: nothing is written over.
func writeOwn(dir, rel string, data []byte) error {
	have, err := fromBundle(dir, rel)
	switch {
	case err == nil && bytes.Equal(have, data):
		return nil
	case err == nil:
		return fmt.Errorf("app: %s holds other bytes, and it is not written over", path.Base(rel))
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return change(dir, func(w *fsxWriter) error {
		var folders []string
		for d := path.Dir(rel); d != "."; d = path.Dir(d) {
			folders = append(folders, d)
		}
		for _, d := range slices.Backward(folders) {
			if _, err := fsx.ReadDir(w.FS, d); errors.Is(err, fs.ErrNotExist) {
				if err := w.Mkdir(d, 0o700); err != nil {
					return err
				}
			}
		}
		return w.WriteFile(rel, data, 0o644)
	})
}

// removeOwn takes out the file rel that this goal wrote, and its folder when that is empty.
func removeOwn(dir, rel string) error {
	return change(dir, func(*fsx.Writer) error {
		file := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.Remove(file); err != nil {
			return errNotWritten
		}
		// it fails for a folder that holds something else, which stays
		_ = os.Remove(filepath.Dir(file))
		return nil
	})
}
