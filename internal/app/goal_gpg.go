package app

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "your own GPG key on cards": two main keys on two root cards, and day-to-day cards below the first. It begins with an
// old GPG key, which signs for the new ones. A person who has none (j.old false) says their name and address instead, and nothing is
// taken over: the step "open your old key" offers that, and the rest of the goal is the same.

type gpgGoal struct{}

const (
	wayGPG     = "gpg"
	placeCards = "cards"
	mostDays   = 3
)

// ID implements [Goal].
func (gpgGoal) ID() string { return "first-gpg" }

// Listed says which goal of the list this is.
func (gpgGoal) Listed() guide.GoalID { return guide.GoalMakeGPG }

// Read implements [Goal].
func (gpgGoal) Read(wish window.Message) (Job, error) {
	w, ok := readWant(wish)
	if !ok || w.Way != wayGPG || w.Place != placeCards || w.CloudSign {
		return nil, nil
	}
	if w.Days < 1 || w.Days > mostDays {
		return nil, fmt.Errorf("%w: a key has one to %d day-to-day cards", window.ErrMessage, mostDays)
	}
	return &gpgJob{old: w.Old, count: w.Days}, nil
}

// Resume implements [Goal].
func (gpgGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 2 || len(p.Days) < 1 || len(p.Days) > mostDays {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	// a plan of an earlier version says an old key for everybody; the bundle then says what is true
	return &gpgJob{old: !p.NoOldKey, count: len(p.Days), roots: p.Roots, days: p.Days}, nil
}

// gpgJob is the goal with its answers. The names of the cards are chosen when the goal starts.
type gpgJob struct {
	old         bool
	count       int
	roots, days []string
	// use is the answer of the step "Use it on this computer", "" while there is none.
	use string
}

func (j *gpgJob) names(f *Facts) (roots, days []string) {
	if j.roots != nil {
		return j.roots, j.days
	}
	return f.Book.free("root", 2), f.Book.free("day", j.count)
}

// Preview implements [Job].
func (j *gpgJob) Preview(f *Facts) (any, error) {
	roots, days := j.names(f)
	plan, err := guide.PlanOf(guide.Answers{Goal: guide.GoalMakeGPG, Key: guide.KeyGPG, Place: guide.PlaceCards, OldKey: j.old, DailyCards: j.count,
		Names: guide.Names{Root: roots, Daily: days}})
	if err != nil {
		return nil, err
	}
	p := Preview{
		Also: "Your old GPG key signs for the new keys, and stays valid until you end it. Every year you renew the new keys, in about 10 minutes.",
		Plan: PlanView{Minutes: 25 + 5*j.count, Ready: readyText(plan.Ready), Who: plan.Who, CanStart: true,
			Guide: &Link{Page: "guide", Slug: gpgGuide, Place: placeCards}},
		// two root cards and the day-to-day cards, and two spares for a rehearsal and for a lost card
		Cards: &CardCount{Now: 2 + j.count, Advised: 4 + j.count},
	}
	if !f.Publishes {
		p.NotBuilt = []string{"ritueel does not publish your keys in this window yet. You do that yourself at the end."}
	}
	for _, r := range plan.Result {
		role, colours := RoleRoot, roots
		if r.Kind == guide.ResultDailyCard {
			role, colours = RoleDay, days
		} else if r.Kind != guide.ResultPublishedCard && r.Kind != guide.ResultStandbyCard {
			continue
		}
		p.Have = append(p.Have, Have{Thing: Thing{Name: r.Card, Kind: KindCard, Role: role, Colour: colourOf(role, max(0, slices.Index(colours, r.Card)))},
			Text: r.Title + ". " + r.Text})
	}
	first := PlanRow{Title: "Prepare", Does: "Open your old key. Choose one passphrase for ritueel.", Needs: "You need the passphrase of your old key. No card yet."}
	if !j.old {
		p.Also = "Your main key is valid for three years, your day-to-day keys for 13 months. Every year you renew them, in about 10 minutes."
		first.Does, first.Needs = "Type your name and address. Choose one passphrase for ritueel.", "No card yet."
	}
	p.Plan.Rows = List[PlanRow]{first,
		{Title: "Root cards", Does: "Make two root cards and the two main keys.", Needs: fmt.Sprintf("You need two new cards. About %d touches, 10 minutes.", 2+mainKeyTouches)},
		j.dayRow(roots),
		{Title: "Put away", Does: "The two root cards go to two different places.", Needs: "You can also do this later."}}
	if f.Publishes {
		p.Plan.Minutes += 5
		p.Plan.Rows = slices.Insert(p.Plan.Rows, len(p.Plan.Rows)-1, PlanRow{Title: "Publish",
			Does: "Publish your keys: only this cannot be taken back. Then take your public key.", Needs: "You need your yes. 5 minutes."})
	}
	return p, nil
}

const gpgGuide = "main-keys-on-cards"

func (j *gpgJob) dayRow(roots []string) PlanRow {
	touches, minutes := dayTouches*j.count+encryptionTouches, 5*j.count
	if j.count == 1 {
		return PlanRow{Title: "Day-to-day card", Does: "Make the card that you use every day.",
			Needs: fmt.Sprintf("You need one new card, and %s. About %d touches, %d minutes.", roots[0], touches, minutes)}
	}
	return PlanRow{Title: "Day-to-day cards", Does: "Make the cards that you use every day.",
		Needs: fmt.Sprintf("You need %s new cards, and %s. About %d touches, %d minutes.", []string{"two", "three"}[j.count-2], roots[0], touches, minutes)}
}

// The touches of the ceremonies, as their plans count them for a key with one address. A test holds them to the plans. The page shows them for a
// step that is still to come, and the number of the plan itself at the step.
const (
	mainKeyTouches    = 13
	dayTouches        = 4
	encryptionTouches = 1
)

// Outline implements [Job].
func (j *gpgJob) Outline(f *Facts) Outline {
	j.roots, j.days = j.names(f)
	out := Outline{Title: "Make my GPG key", Way: wayGPG, Place: placeCards, Parts: []string{"Prepare", "Root cards", "Day-to-day card", "Put away"}}
	if j.count > 1 {
		out.Parts[2] = "Day-to-day cards"
	}
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	passphrase := Work{View: plain(StepPassphrase, 0, "Choose one passphrase", "paper and a pen"), Do: func(ctx context.Context, l *Leader) error { return l.ChoosePassphrase(ctx) }}
	places := Work{View: plain(StepEndPlaces, 0, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }}

	// a goal that goes on reads from its bundle which of the two it is
	if f.NoEarlier {
		j.old = false
	}
	if j.old {
		add(Work{View: plain(StepOldKey, 0, "Open your old key", "the passphrase of your old key"), Do: func(ctx context.Context, l *Leader) error {
			err := l.OpenOldKey(ctx)
			if errors.Is(err, errNoEarlierKey) {
				j.old = false
			}
			return err
		}})
	} else {
		add(Work{View: plain(StepWho, 0, "Say whose keys these are", "your name and address"),
			Done: func(f *Facts) bool { return f.NoEarlier }, Do: j.who})
	}
	add(passphrase)
	add(places)
	if j.old {
		add(Work{View: &YesStep{Base: Base{Kind: "yes", Title: "Take your old key into ritueel", Needs: "the name, typed"}, Covers: []string{"Take your old key into ritueel"}},
			Done: func(f *Facts) bool { return f.Adopted }, Do: j.adopt})
	}

	// what lives only in one try is asked again when the goal goes on
	if f.Adopted && len(f.Sealed) == 0 {
		add(passphrase)
	}
	for i, name := range j.roots {
		add(j.rootCard(i, name))
	}
	if !f.MainKeys() && (f.Adopted || f.Cards[j.roots[0]].Ready) {
		add(places)
	}
	sure := []string{"Two new main keys are made, one on each card."}
	if j.old {
		sure = append(sure, "Your old key signs for both, so that others can trust them.")
	}
	main := &TouchStep{Base: Base{Kind: "touch", Part: 1, Title: "Make the two main keys",
		Needs: fmt.Sprintf("%s and %s, about %d touches, 5 minutes", j.roots[0], j.roots[1], mainKeyTouches)},
		Run: RunMainKeys, Cards: j.roots, Only: true, Touches: mainKeyTouches, Sure: sure}
	add(Work{View: main, Done: func(f *Facts) bool { return f.MainKeys() }, Do: func(ctx context.Context, l *Leader) error {
		c := Ceremony{Kind: next.MainKeys, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: main, EndNotices: l.noticeFolder}
		if j.old {
			c.KeyDir = l.oldKeyFolder
		}
		return l.Ceremony(ctx, c)
	}})
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: 1, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		// the bundle does not say that the files were copied, but the step after this one begins with a card file
		Done: func(f *Facts) bool { _, next := f.Cards[j.days[0]]; return next },
		Do:   func(ctx context.Context, l *Leader) error { return l.SaveNotices(ctx) }})
	for i, name := range j.days {
		add(j.dayCard(i, name))
		add(dayKeysWork(2, name, j.roots[0]))
	}
	add(mailKeyWork(2, j.roots[0], j.days[0]))
	for _, name := range j.days {
		add(mailLoadWork(2, name))
	}
	away, use := 3, 2
	if f.Publishes {
		away, use = 4, 3
		out.Parts = slices.Insert(out.Parts, len(out.Parts)-1, "Publish")
		publish := PublishStep{Base: Base{Kind: "publish", Part: 3, Title: "Publish your new keys", Needs: "your yes. This cannot be taken back"},
			Which: "first", Main: j.roots[0], Names: append([]string{j.roots[0]}, j.days...), OldSigns: j.old} // the standby key is not published
		add(Work{View: &publish, Do: func(ctx context.Context, l *Leader) error { return l.Publish(ctx, publish) }})
	}
	if f.Window {
		add(useCard(j.days[0], use, &j.use))
	}
	last := &AwayStep{Base: Base{Kind: "root-away", Part: away, Title: "Put the root cards away", Needs: "two different places"}, Cards: j.roots}
	add(Work{View: last, Do: func(ctx context.Context, l *Leader) error {
		if f.Window {
			l.noteUseNotSaved(&last.UseNotSaved, j.days[0], j.use)
		}
		return j.putAway(ctx, l)
	}})
	return out
}

func plain(kind string, part int, title, needs string) Step {
	return &PlainStep{Base{Kind: kind, Part: part, Title: title, Needs: needs}}
}

func newCardStep(part, nth int, name, role, colour, needs string) Step {
	return &NewCardStep{Base: Base{Kind: "new-card", Part: part, Title: "Make " + name + " ready", Needs: needs}, Card: name, Role: role, Colour: colour, Nth: nth}
}

func (j *gpgJob) rootCard(i int, name string) Work {
	colour := colourOf(RoleRoot, i)
	return Work{
		View: newCardStep(1, i+1, name, RoleRoot, colour, "a new card and 1 touch"),
		Done: func(f *Facts) bool { return f.Cards[name].Ready },
		Do: func(ctx context.Context, l *Leader) error {
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleRoot, Colour: colour, Want: func(serial openpgpapp.Serial) error {
				return wantRootCard(l.s.dir, name, serial, i, l.person(), l.s.cfg.Now())
			}})
		},
	}
}

func (j *gpgJob) dayCard(i int, name string) Work {
	colour := colourOf(RoleDay, i)
	return Work{
		View: newCardStep(2, len(j.roots)+i+1, name, RoleDay, colour, "a new card"),
		Done: func(f *Facts) bool { return f.Cards[name].Ready },
		Do: func(ctx context.Context, l *Leader) error {
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleDay, Colour: colour, Want: func(serial openpgpapp.Serial) error {
				return wantDayCard(l.s.dir, name, serial, l.person())
			}})
		},
	}
}

// dayKeysWork is the step that makes the keys of the day-to-day card name, which the main key on signer signs for.
func dayKeysWork(part int, name, signer string) Work {
	keys := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the keys of " + name, Needs: fmt.Sprintf("%s and %s, about %d touches, 3 minutes", name, signer, dayTouches)},
		Run: RunDayKeys, Card: name, Cards: []string{name, signer}, Touches: dayTouches,
		Sure: []string{name + " makes two keys, to sign and to log in.", "Your main key on " + signer + " signs for them."}}
	return Work{View: keys, Done: func(f *Facts) bool { return f.Cards[name].Keys }, Do: func(ctx context.Context, l *Leader) error {
		return l.Ceremony(ctx, Ceremony{Kind: next.Subkeys, Card: name, Phase: PhaseRun, Name: l.Facts().Name, Step: keys})
	}}
}

// mailKeyWork is the step that makes the encryption key under the main key on signer. first is the first day-to-day card.
func mailKeyWork(part int, signer, first string) Work {
	mail := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the key for your mail", Needs: fmt.Sprintf("%s, %d touch", signer, encryptionTouches)},
		Run: RunDayKeys, Card: first, Cards: []string{signer}, Touches: encryptionTouches,
		Sure: []string{"ritueel makes one key that opens mail, and locks a copy of it with your passphrase.", "Your main key on " + signer + " signs for it."}}
	return Work{View: mail, Done: func(f *Facts) bool { return f.Encrypted }, Do: func(ctx context.Context, l *Leader) error {
		if err := wantEncryption(l.s.dir); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.EncryptionKey, Card: signer, Phase: PhaseRun, Name: l.Facts().Name, Step: mail})
	}}
}

// mailLoadWork is the step that puts the encryption key on the day-to-day card name.
func mailLoadWork(part int, name string) Work {
	load := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Put the key for your mail on " + name, Needs: name + ", no touches"},
		Run: RunDayKeys, Card: name, Cards: []string{name}}
	return Work{View: load, Done: func(f *Facts) bool { return f.Cards[name].Loaded }, Do: func(ctx context.Context, l *Leader) error {
		return l.Ceremony(ctx, Ceremony{Kind: next.EncryptionLoad, Card: name, Phase: PhaseWork, Step: load})
	}}
}

// who asks whose keys these are, and makes the bundle of a person who has no key yet.
func (j *gpgJob) who(ctx context.Context, l *Leader) error {
	return l.sayWho(ctx, j.roots[0], func(owner, dir string) error {
		return l.s.cfg.Keeper.KeepPlan(Plan{Goal: gpgGoal{}.ID(), Owner: owner, Dir: dir, AgreedAt: l.s.cfg.Now(), Roots: j.roots, Days: j.days, NoOldKey: true})
	})
}

// The words for a new folder after a stop that the bundle cannot be closed from.
const (
	newFolderTitle = "ritueel starts again in a new folder"
	newFolderWhy   = "ritueel ended while it took your old key into ritueel, before it recorded that. It cannot finish or close that step in the same folder."
	newFolderStays = "The old folder stays as it is. ritueel deletes and changes nothing in it. Do not use the key files that the stopped step saved."
)

// beyondClose says that the bundle of the goal cannot take another ceremony: the program ended, or a write failed, after
// the root file of the old key and before its record, and close does not settle that.
func (l *Leader) beyondClose(ctx context.Context) (_ bool, err error) {
	open := l.Facts().Open
	if open == "" {
		return false, nil
	}
	fsys, err := fsx.OpenFS(l.s.dir)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, fsys.Close()) }()
	return ceremony.AdoptionBeyondClose(ctx, fsys, open)
}

// adopt makes the bundle and takes the old key into it. Nothing was done in a bundle before its adoption, so a bundle that
// is beyond close is left as it is, and the goal goes on in a new one.
func (j *gpgJob) adopt(ctx context.Context, l *Leader) error {
	left, err := l.beyondClose(ctx)
	if err != nil {
		return err
	}
	if left {
		if err := l.Say(ctx, newFolderTitle, newFolderWhy, newFolderStays); err != nil {
			return err
		}
	}
	if l.s.dir == "" || left {
		dir, err := l.s.cfg.Keeper.NewBundle(l.old.person.name)
		if err != nil {
			return err
		}
		if err := l.s.cfg.Keeper.KeepPlan(Plan{Goal: gpgGoal{}.ID(), Owner: l.old.person.name, Dir: dir, AgreedAt: l.s.cfg.Now(), Roots: j.roots, Days: j.days}); err != nil {
			return err
		}
		l.s.setDir(dir)
		if err := l.s.look(ctx); err != nil { // settle judges what was read, and that was the other folder
			return err
		}
	}
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	if err := startBundle(l.s.dir, l.old.person, l.old.fingerprint, l.s.cfg.Now()); err != nil {
		return err
	}
	if err := l.s.look(ctx); err != nil {
		return err
	}
	export, err := l.old.read(l.s.dir)
	if err != nil {
		return err
	}
	defer clear(export)
	defer l.forgetOldKey()
	return l.Ceremony(ctx, Ceremony{Kind: next.KeyAdoption, Phase: PhaseWork, Name: l.old.person.name, Export: export, KeyDir: l.newKeyFolder})
}

// putAway ends the goal. A root card that is not in its place yet is one line of "Left to do".
func (j *gpgJob) putAway(ctx context.Context, l *Leader) error {
	a, err := l.Form(ctx, Now{Phase: PhaseForm}, actRootAway)
	if err != nil {
		return err
	}
	l.putAway(j.roots, a.there)
	if j.use == actCardUseLater {
		l.left = append(l.left, Left{Kind: leftUseCard, Card: j.days[0]})
	}
	return nil
}
