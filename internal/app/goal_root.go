package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "a certificate root": two root keys, one on each of two root cards, and the root certificate to give out. The bundle is
// that of a root with no GPG key (record 0019, rule 1). It adopts two new cards itself, or takes the secrets of the two root cards of the
// person's GPG key from the bundle of that key (goal_root_shared.go). It makes no backup recovery keys.

type rootGoal struct{}

const wayRoot = "root"

// ID implements [Goal].
func (rootGoal) ID() string { return "first-root" }

// Listed says which goal of the list this is.
func (rootGoal) Listed() guide.GoalID { return guide.GoalMakeRoot }

// Read implements [Goal].
func (rootGoal) Read(wish window.Message) (Job, error) {
	w, ok := readWant(wish)
	if !ok || w.Way != wayRoot || w.Place != placeCards || w.CloudSign {
		return nil, nil
	}
	return &rootJob{newCards: w.NewCards}, nil
}

// Resume implements [Goal].
func (rootGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 2 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	return &rootJob{cards: p.Roots}, nil
}

// rootJob is the goal with its answers.
type rootJob struct {
	// newCards is true when the person said that the root takes two new cards.
	newCards bool
	// cards are the names of the two root cards, chosen when the goal starts.
	cards []string
	// owner is who the root is of, when the cards say it, "" else.
	owner string
}

func (j *rootJob) names(f *Facts) []string {
	if j.cards != nil {
		return j.cards
	}
	return f.Book.free("root", 2)
}

// testWords is what this version takes for this goal, in place of [testOnly].
func (*rootJob) testWords() string { return "This version makes test keys on test cards only." }

// The touches of the goal, as the plan of the birth counts them: on each card one to check its management key, one to mark the place of the key,
// one to make it, and its signatures. A test holds them to the plan.
const rootTouches = 11

const (
	rootGuide = "company-root-on-two-cards"
	// noRecovery says, before the birth, what this goal does not make. Record 0015: the pair of backup recovery keys is made in the
	// ceremony that makes the root, and there is no way to add one later.
	noRecovery = "It makes no backup recovery keys. Those are for closing backups. The pair on the two root cards is made only together " +
		"with the root, and today only the command line does that: see the guide."
)

// pairOf are the root cards that the person has already, for the keys of another kind.
func pairOf(f *Facts) []string {
	var names []string
	for _, c := range f.Book.Cards {
		if c.Role == RoleRoot {
			names = append(names, c.Name)
		}
	}
	slices.Sort(names)
	if len(names) < 2 {
		return nil
	}
	return names[:2]
}

// Preview implements [Job].
func (j *rootJob) Preview(f *Facts) (any, error) {
	key := keyBundle(context.Background(), f.Book, nil)
	pair := pairOf(f)
	if key != nil {
		pair = key.cards
	}
	same := pair != nil && !j.newCards
	names := j.names(f)
	if same {
		names = pair
	}
	plan, err := guide.PlanOf(guide.Answers{Goal: guide.GoalMakeRoot, Key: guide.KeyRoot, Place: guide.PlaceCards, Names: guide.Names{Root: names}})
	if err != nil {
		return nil, err
	}
	p := Preview{
		Also: "Your root certificate is a file that you give to the machines that must trust it. Every year you renew the root, in about 10 minutes.",
		Pair: pair,
		Plan: PlanView{Minutes: 25, Ready: readyText(plan.Ready), Who: plan.Who, CanStart: true,
			Guide: &Link{Page: "guide", Slug: rootGuide, Place: placeCards}},
	}
	for i, name := range names {
		p.Have = append(p.Have, Have{Thing: Thing{Name: name, Kind: KindCard, Role: RoleRoot, Colour: colourOf(RoleRoot, i)},
			Text: "A root card. It holds one of the two root keys, which never leaves it."})
	}
	p.Plan.Rows = List[PlanRow]{
		{Title: "Prepare", Does: "Name your root. Choose one passphrase for ritueel.", Needs: "No card yet."},
		{Title: "Root cards", Does: "Make two root cards and the two root keys.", Needs: fmt.Sprintf("You need two new cards. About %d touches, 10 minutes.", 2+rootTouches)},
		{Title: "Root certificate", Does: "Take the file that a machine needs to trust your root.", Needs: "You give it out yourself. 2 minutes."},
		{Title: "Put away", Does: "The two root cards go to two different places.", Needs: "You can also do this later."},
	}
	switch {
	case same && key == nil:
		p.Plan.CanStart = false
		p.Plan.Why = "ritueel finds no main key of yours on those two cards. Take two new cards."
	case same:
		sharedPreview(&p)
	}
	return p, nil
}

// Outline implements [Job].
func (j *rootJob) Outline(f *Facts) Outline {
	key := keyBundle(context.Background(), f.Book, nil)
	if j.cards == nil && !j.newCards && key != nil {
		j.cards = key.cards
	}
	j.cards = j.names(f)
	// the cards of a new root are new names, so only a root on the cards of a key finds a bundle
	if key = keyBundle(context.Background(), f.Book, j.cards); key != nil {
		return j.sharedOutline(key)
	}
	out := Outline{Title: "Make my own certificate root", Way: wayRoot, Place: placeCards, Parts: []string{"Prepare", "Root cards", "Root certificate", "Put away"}}
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	passphrase := Work{View: plain(StepPassphrase, 0, "Choose one passphrase", "paper and a pen"), Do: func(ctx context.Context, l *Leader) error { return l.ChoosePassphrase(ctx) }}
	places := Work{View: plain(StepEndPlaces, 0, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }}

	add(rootNameWork(func(f *Facts) bool { return f.Root != nil && f.Name != "" }, j.name, "A", "B"))
	add(passphrase)
	add(places)
	for i, name := range j.cards {
		add(j.readyCard(i, name))
	}
	made := f.Root != nil && f.Root.Made
	// what lives only in one try is asked again when the goal goes on
	if len(f.Sealed) == 0 && j.hasCard(f, j.cards[1]) {
		add(passphrase)
	}
	for i, name := range j.cards {
		add(j.adoptCard(i, name))
	}
	// a goal that goes on after the first card has its file begins past the step of the places above, also when the card is
	// not set up yet
	if !made && j.hasCard(f, j.cards[0]) {
		add(places)
	}
	both := fmt.Sprintf("%s and %s", j.cards[0], j.cards[1])
	keys := &TouchStep{Base: Base{Kind: "touch", Part: 1, Title: "Make the two root keys", Needs: fmt.Sprintf("%s, about %d touches, 5 minutes", both, rootTouches)},
		Run: RunRootKeys, Cards: j.cards, Only: true, Touches: rootTouches,
		Sure: []string{"Two new root keys are made, one on each card.", noRecovery}}
	add(Work{View: keys, Done: func(f *Facts) bool { return f.Root != nil && f.Root.Made }, Do: func(ctx context.Context, l *Leader) error {
		return l.Ceremony(ctx, Ceremony{Kind: next.CompanyBirth, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: keys, EndNotices: l.noticeFolder})
	}})
	j.rootEnd(&out)
	return out
}

// rootEnd are the steps after the two root keys were made.
func (j *rootJob) rootEnd(out *Outline) {
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: 1, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		Do: func(ctx context.Context, l *Leader) error { return l.SaveNotices(ctx) }})
	certificate := &CertificateStep{Base: Base{Kind: "root-certificate", Part: 2, Title: "Take your root certificate", Needs: "a place for a file"},
		Colour: colourOf(RoleRoot, 0), Both: true}
	add(Work{View: certificate, Do: j.saveCertificate})
	add(Work{View: &AwayStep{Base: Base{Kind: "root-away", Part: 3, Title: "Put the root cards away", Needs: "two different places"}, Cards: j.cards}, Do: j.putAway})
}

// hasCard reports whether the card of the name has its card file and its name in the book: its PIN is then set.
func (j *rootJob) hasCard(f *Facts, name string) bool {
	c, ok := f.Cards[name]
	if !ok {
		return false
	}
	k, known := f.Book.card(c.Serial)
	return known && k.Name == name
}

func (j *rootJob) readyCard(i int, name string) Work {
	colour := colourOf(RoleRoot, i)
	return Work{
		View: newCardStep(1, i+1, name, RoleRoot, colour, "a new card"),
		Done: func(f *Facts) bool { return j.hasCard(f, name) },
		Do: func(ctx context.Context, l *Leader) error {
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleRoot, Colour: colour, Later: true, Want: func(serial openpgpapp.Serial) error {
				return wantOwnRootCard(l.s.dir, name, serial, !l.s.cfg.RealRootCards)
			}})
		},
	}
}

// adoptCard is the adoption of a card whose PIN is set.
func (j *rootJob) adoptCard(i int, name string) Work {
	step := &NewCardStep{Base: Base{Kind: "new-card", Part: 1, Title: "Set up " + name, Needs: name + ", 1 touch"}, Card: name, Role: RoleRoot,
		Colour: colourOf(RoleRoot, i), Nth: i + 1}
	return Work{View: step, Done: func(f *Facts) bool { return f.Cards[name].Ready }, Do: func(ctx context.Context, l *Leader) error {
		if err := l.back(ctx, name); err != nil {
			return err
		}
		// it can have been put to use since it got its PIN, and the adoption sees one part of it only
		const after = " Or end this plan, and start the goal again with other cards."
		if err := l.keyless(ctx, l.Facts().Cards[name].Serial, after); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.RootCardAdoption, Card: name, Phase: PhaseTouch, Now: true, After: after})
	}}
}

// The names that a root can have: they are written into its certificates.
var rootName = regexp.MustCompile(`^[A-Za-z0-9]+(?:[ -][A-Za-z0-9]+)*$`)

const longestRootName = 45

// ValidRootName reports whether a root can have the name.
func ValidRootName(name string) bool {
	return rootName.MatchString(name) && len(name) <= longestRootName && name != starterName
}

// rootNameWork is the step "name your root". labels are those of the keys that the goal makes: the page shows with them
// what the certificates will be called.
func rootNameWork(done func(*Facts) bool, ask func(context.Context, *Leader) error, labels ...string) Work {
	step := &RootNameStep{Base: Base{Kind: StepRootName, Part: 0, Title: "Name your root", Needs: "a name for it"}, Labels: labels}
	return Work{View: step, Done: done, Do: func(ctx context.Context, l *Leader) error {
		l.s.update(func() { step.Test = !l.s.cfg.RealRootCards })
		return ask(ctx, l)
	}}
}

// name asks the name of the root and makes its bundle.
func (j *rootJob) name(ctx context.Context, l *Leader) error {
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actRootName)
		if err != nil {
			return err
		}
		if !rootName.MatchString(a.name) || len(a.name) > longestRootName || a.name == starterName {
			if err := l.Say(ctx, "Choose another name", fmt.Sprintf("Use letters, digits, single spaces and hyphens, at most %d. The name %q is that of an empty bundle.", longestRootName, starterName)); err != nil {
				return err
			}
			continue
		}
		if l.s.dir == "" {
			// with one owner the root is theirs, and else it gets an owner of its own name
			owner := a.name
			if j.owner != "" {
				owner = j.owner
			} else if owners := l.Facts().Book.Owners; len(owners) == 1 {
				owner = owners[0].Name
			}
			dir, err := l.s.cfg.Keeper.NewBundle(owner)
			if err != nil {
				return err
			}
			if err := l.s.cfg.Keeper.KeepPlan(Plan{Goal: rootGoal{}.ID(), Owner: owner, Dir: dir, AgreedAt: l.s.cfg.Now(), Roots: j.cards}); err != nil {
				return err
			}
			l.s.setDir(dir)
		}
		return startRootBundle(l.s.dir, a.name, j.cards, !l.s.cfg.RealRootCards, l.s.cfg.Now())
	}
}

// saveCertificate writes the root certificate into a folder that the person can change.
func (j *rootJob) saveCertificate(ctx context.Context, l *Leader) error {
	var at Spot
	if len(l.places) > 0 {
		at = l.places[0]
	} else {
		folders, err := l.s.cfg.Places.Folders()
		if err != nil || len(folders) == 0 {
			return errPlace
		}
		at = folders[0]
	}
	f := l.Facts()
	file := strings.ToLower(strings.ReplaceAll(f.Name, " ", "-")) + ".pem"
	prints, err := certificatePrints(l.s.dir, f.Root.Certificates, f.Company)
	if err != nil {
		return err
	}
	for {
		now := Now{Phase: PhaseForm, Root: &RootNow{Certificate: &RootCertificate{Root: f.Name, Until: f.Root.Until, SavedIn: at.Name, Prints: prints}}}
		a, err := l.Form(ctx, now, actCertPlace, actCertSave)
		if err != nil {
			return err
		}
		if a.word == actCertPlace {
			c, err := l.choose(ctx, chooseCertificatePlace, 0, now, "")
			if err != nil {
				return err
			}
			if c != nil && l.still(c, true) {
				at = c.spot
			}
			continue
		}
		if err := copyCertificate(l.s.dir, f.Root.Certificates, filepath.Join(at.Path, file)); err != nil {
			if err := l.Say(ctx, "The file is not saved", "ritueel could not write "+file+" there. A file with that name and other words may be there already. Choose another folder."); err != nil {
				return err
			}
			continue
		}
		l.left = append(l.left, installLeft(f.Name))
		now.Phase = PhaseDone
		_, err = l.Form(ctx, now, actNext)
		return err
	}
}

// copyCertificate writes the file rel of the bundle to path.
func copyCertificate(dir, rel, path string) error {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return err
	}
	defer func() { _ = fsys.Close() }()
	data, err := fsx.ReadFile(fsys, rel)
	if err != nil {
		return err
	}
	if have, err := os.ReadFile(path); err == nil && string(have) == string(data) {
		return nil
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return copyFile(path, data)
}

// putAway ends the goal, as for the GPG key.
func (j *rootJob) putAway(ctx context.Context, l *Leader) error {
	return (&gpgJob{roots: j.cards}).putAway(ctx, l)
}
