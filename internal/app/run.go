package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window/question"
)

// Ceremony is one ceremony of a step.
type Ceremony struct {
	// Kind is the ceremony that the wanted files must make, and Card the name of the card that it must be about, "" for one that is
	// about no single card. Another ceremony is not run.
	Kind next.Kind
	Card string
	// Phase is what the step is in while it runs: PhaseRun for a step with touches, PhaseTouch for a new card, and PhaseWork for a run that
	// tells no lines.
	Phase Phase
	// Name is what the person types for a plan that signs, "" for one that signs nothing.
	Name string
	// Ends is true for a ceremony whose yes ends a key, and no [Ceremony.Revoke] or [Ceremony.Keys] says so.
	Ends bool
	// Only is true when no other card may be plugged in.
	Only bool
	// Step is the step for the page, when its number of touches comes from the plan.
	Step *TouchStep
	// Words changes the words of Step before the yes, when they depend on the plan.
	Words func(*ceremony.PlanOut, *TouchStep)
	// Retires is the label of the root key that a step says it ends. A plan that ends another one is not run.
	Retires string
	// Now is true when the person pressed the button already, and the questions follow at once.
	Now bool
	// Revoke is set for the end of the keys of a lost card, which no wanted file asks for. Its yes ends a key.
	Revoke *ceremony.RevokeCardIn
	// Keys is set for day-to-day keys that the person named on the Publish page. Its yes changes the public key.
	Keys *ceremony.NamedKeys
	// Export is that of [next.Inputs]. KeyDir and EndNotices give its folders, for each try anew; nil is a run without one.
	Export             []byte
	KeyDir, EndNotices func() (string, error)

	// Dir is the bundle that the ceremony runs in, "" for that of the goal. Request is, for an answer to a request for card secrets, the path of
	// the request in that bundle: an answer to another request is not run.
	Dir, Request string
	// Lay, when it is set, writes before each try what the ceremony needs, and gives what takes it out again after a try that recorded nothing.
	Lay func() (lift func() error, err error)
	// SignedOut is set for a ceremony in AWS KMS. It is told that the session of a role ended, and the goal then signs in
	// again before the next try.
	SignedOut func()
	// Cloud is set for the ceremony that binds a signing key in AWS KMS: another one of its kind is not run.
	Cloud bool
	// NoKey is told that AWS made no signing key because of the settings, after the stopped run was closed: the goal then
	// asks for them again.
	NoKey func()
	// Refused gives the words for a finished signing key that the engine does not bind, with the way out. None leaves the
	// usual words.
	Refused func(*ceremony.RefusedError) []string
	// After is for a ceremony that readies a new card: what the person can do when the card holds a key by now. See readies.
	After string

	// held gives back the window that the caller held for the questions of the first try.
	held func()
}

// in is the bundle of a ceremony.
func (l *Leader) bundleOf(c Ceremony) string {
	if c.Dir != "" {
		return c.Dir
	}
	return l.s.dir
}

// folders are the two folders of a try.
func (c Ceremony) folders() (keys, notices string, err error) {
	if c.KeyDir != nil {
		if keys, err = c.KeyDir(); err != nil {
			return "", "", err
		}
	}
	if c.EndNotices != nil {
		notices, err = c.EndNotices()
	}
	return keys, notices, err
}

// errHalt ends a goal that cannot go on. The person has read why.
var errHalt = errors.New("app: the goal cannot go on")

// The words for a goal that ends here.
const (
	haltTitle   = "ritueel cannot do this step"
	realRefused = "This version works with test cards only, and the root card of this step is not marked as one. Nothing was changed on it."
)

// planned is a ceremony with its plan, in an open bundle.
type planned struct {
	dir    string
	bundle *next.Bundle
	c      *next.Ceremony
	needs  next.Needs
	track  *track
	// opens are the cards that the run may open.
	opens allowed
}

// env is the program of the ceremonies, with the sessions in AWS KMS for a job that needs them.
func (l *Leader) env() ceremony.Env {
	e := l.s.env()
	if j, ok := l.s.job.(cloudJob); ok {
		e.Cloud = l.s.cfg.Cloud.sessions(*j.access())
	}
	return e
}

// Ceremony runs the next ceremony of the bundle when it is the one that c says. It waits for the cards, asks everything, runs, and starts again
// when the person wants that after a stop. It returns nil when the ceremony is recorded.
func (l *Leader) Ceremony(ctx context.Context, c Ceremony) error {
	for {
		if err := l.settle(ctx, c.Dir); err != nil {
			return err
		}
		lift := func() error { return nil }
		if c.Lay != nil {
			var err error
			if lift, err = c.Lay(); err != nil {
				return err
			}
		}
		done, stop, err := l.try(ctx, c)
		c.held = nil
		if !done {
			err = errors.Join(err, lift())
		}
		switch {
		case err != nil:
			return err
		case done:
			return nil
		case stop == nil && !c.Now: // the person said no: the step is where it was
			continue
		case stop == nil:
			l.rest = Now{Phase: PhaseMissed, Stop: &StopView{Why: StopStopped}}
		}
		if err := l.closeNoKey(ctx); err != nil {
			return err
		}
		signedOut := l.rest.Stop != nil && l.rest.Stop.Why == StopSignedOut
		if err := l.afterStop(ctx); err != nil {
			return err
		}
		l.rest = Now{}
		settings := l.settings
		l.settings = false
		if signedOut {
			c.SignedOut()
			return errOtherSteps
		}
		// the settings can be why no key was made: they come back, so that a mistyped one can be corrected
		if settings && c.NoKey != nil {
			if err := l.settle(ctx, c.Dir); err != nil {
				return err
			}
			c.NoKey()
			return errOtherSteps
		}
		if c.Now && c.Card != "" { // no button follows, so the card must be there first
			if err := l.back(ctx, c.Card); err != nil {
				return err
			}
			if c.readies() { // it can have been put to use while it was out
				if err := l.keyless(ctx, l.Facts().Cards[c.Card].Serial, c.After); err != nil {
					return err
				}
			}
		}
	}
}

// readies reports whether the ceremony gives a new card its secrets. Such a card holds no key, in neither of its parts: a
// card that got one since it was called new is in use, and the change of its secrets would lock somebody out.
func (c Ceremony) readies() bool { return c.Kind == next.CardSetup || c.Kind == next.RootCardAdoption }

// afterStop waits on the page of a stop until the step is tried again. A stop for a locked card offers its unlock, and the
// step is tried again when the card has its new PIN.
func (l *Leader) afterStop(ctx context.Context) error {
	takes := []string{actAgain}
	stop := l.rest.Stop
	if stop != nil && stop.Why == StopLocked {
		takes = append(takes, actUnlock)
	}
	for {
		a, err := l.Form(ctx, l.rest, takes...)
		if err != nil || a == nil || a.word != actUnlock {
			return err
		}
		l.s.update(func() { l.s.just = nil })
		if done, err := l.unlockCard(ctx, stop.Card); err != nil || done {
			return err
		}
	}
}

// back waits until a card is plugged in again.
func (l *Leader) back(ctx context.Context, name string) error {
	_, err := l.Until(ctx, func() (Now, []string, bool) {
		return Now{Phase: PhasePlug, Missing: []string{name}}, nil, l.s.cards.here(l.Facts().Cards[name].Serial)
	})
	return err
}

// settle closes a ceremony that stopped, in the bundle of the goal or in the bundle dir when that is not "". The person says yes to it, because
// the bundle keeps that it stopped.
func (l *Leader) settle(ctx context.Context, dir string) error {
	for {
		open, at := l.Facts().Open, l.s.dir
		if dir != "" {
			f, err := readFacts(ctx, l.Facts().Book, dir)
			if err != nil {
				return err
			}
			open, at = f.Open, dir
		}
		if open == "" {
			return nil
		}
		err := l.close(ctx, at, open)
		if look := l.s.look(ctx); look != nil {
			return look
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			continue
		}
		if !errors.Is(err, ceremony.ErrNotConfirmed) && !errors.Is(err, question.ErrNo) {
			if err := l.halt(ctx, err); err != nil {
				return err
			}
		}
		l.rest = Now{Phase: PhaseMissed, Stop: &StopView{Why: StopStopped}}
		if _, err := l.Form(ctx, l.rest, actAgain); err != nil {
			return err
		}
	}
}

// close ends the open ceremony of the bundle dir without its work: the bundle keeps that it stopped.
func (l *Leader) close(ctx context.Context, dir, open string) error {
	return change(dir, func(w *fsxWriter) error {
		env, confirm := l.confirm(yesIn(l.s.cfg.Window))
		reason, noKey := l.s.closeReason(open)
		_, err := ceremony.Close(ctx, ceremony.CloseIn{Writer: w, Env: env, Ceremony: open, Reason: reason, NoCloudKey: noKey,
			Confirm: confirm})
		return err
	})
}

// plan opens the bundle and plans the ceremony. The caller closes the bundle.
func (l *Leader) plan(ctx context.Context, want Ceremony) (_ *planned, err error) {
	b, err := next.Open(l.bundleOf(want))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = b.Close()
		}
	}()
	var c *next.Ceremony
	switch {
	case want.Revoke != nil:
		c, err = b.Revocation(ctx, *want.Revoke)
	case want.Keys != nil:
		c, err = b.NamedKeys(ctx, *want.Keys)
	default:
		c, err = b.Next(ctx, l.s.cfg.Now, next.Options{})
	}
	if err != nil {
		return nil, err
	}
	if c.Kind() != want.Kind {
		return nil, fmt.Errorf("%w: kind %v, and the step is %v", errOtherCeremony, c.Kind(), want.Kind)
	}
	if err := c.MakePlan(ctx, next.PlanInputs{Env: l.env(), Export: want.Export, Change: l.s.cfg.Change}); err != nil {
		return nil, err
	}
	if answer := c.Plan().CardSecretsAnswer; want.Request != "" && (answer == nil || answer.Request.Path != want.Request) {
		return nil, fmt.Errorf("%w: it answers another request", errOtherCeremony)
	}
	// the engine takes the key that is due first, which may have become another one since the step was shown
	if end := c.Plan().Plan.CompanyRetire; want.Retires != "" && (end == nil || end.Label != want.Retires) {
		return nil, errOtherKey
	}
	p := &planned{dir: l.bundleOf(want), bundle: b, c: c, opens: allowed{}}
	if p.needs, err = c.Needs(); err != nil {
		return nil, err
	}
	if want.Card != "" && !p.about(want.Card) {
		return nil, fmt.Errorf("%w: it is not about %s", errOtherCeremony, want.Card)
	}
	f := l.Facts()
	if want.Cloud && c.Plan().CloudKey() == nil {
		return nil, fmt.Errorf("%w: it binds no signing key in AWS KMS", errOtherCeremony)
	}
	if p.inCloud() && !l.s.cfg.RealRootCards && !f.Test {
		return nil, errRealCloud
	}
	for _, k := range p.needs.Cards {
		file, ok := f.Cards[k.Name]
		if !ok || file.Serial.String() != k.Serial {
			return nil, errOtherCeremony
		}
		if k.Root && !l.s.cfg.RealRootCards && file.Kind != testCard {
			return nil, errRealCard
		}
		p.opens[uint32(file.Serial)] = true
	}
	names := f.Labels
	if born := c.Plan().MainKeyBirth; born != nil {
		names = map[string]string{}
		for _, k := range born.Keys {
			names[k.Label] = k.Card
		}
	}
	if born := c.Plan().CompanyBirth; born != nil {
		names = map[string]string{}
		for _, k := range born.Keys {
			names[k.Label] = k.Card
		}
	}
	if add, end := c.Plan().Plan.CompanyAdd, c.Plan().Plan.CompanyRetire; f.Company != nil && (add != nil || end != nil) {
		names = f.recorded()
		if add != nil {
			names[add.Key.Label] = add.Key.Card
		}
	}
	p.track = newTrack(c.Plan().Lines(), names)
	return p, nil
}

// inCloud reports whether the run of the plan works in AWS KMS: with the key of a root there, or with a signing key.
func (p *planned) inCloud() bool { return p.c.InCloud() || p.c.Plan().CloudKey() != nil }

// about reports whether the plan uses the card, or binds a key of it. A card that made its keys before a stop is not used again.
func (p *planned) about(card string) bool {
	return slices.ContainsFunc(p.needs.Cards, func(k next.Card) bool { return k.Name == card }) ||
		slices.ContainsFunc(p.c.Plan().Lines(), func(l ceremony.Line) bool {
			return l.Subject == delegationOf(signing, card) || l.Subject == delegationOf(login, card)
		})
}

// errOtherCeremony is a bundle whose wanted files ask for something else than the step, and errRealCard a root card that is no test card.
var (
	errOtherCeremony = errors.New("app: the wanted files ask for another ceremony")
	errRealCard      = errors.New("app: a root card is not marked as a test card")
	// errOtherKey is a run that would end another root key than the step says.
	errOtherKey = fmt.Errorf("%w: another root key is due first", errOtherCeremony)
	// errRealCloud is the same for a root in AWS KMS that is not marked as a test root.
	errRealCloud = fmt.Errorf("%w: a root in AWS KMS", errRealCard)
)

// testRootOnly refuses a run with a root in AWS KMS that is not marked as a test root, before anything is asked of AWS.
func (l *Leader) testRootOnly(ctx context.Context) error {
	if l.s.cfg.RealRootCards || l.Facts().Test {
		return nil
	}
	_, err := l.refused(ctx, errRealCloud)
	return err
}

// try is one try of a ceremony. stop is set when it did not end well, and l.rest is then what the page shows. No stop and not done is a
// person who said no.
func (l *Leader) try(ctx context.Context, want Ceremony) (done bool, stop *StopView, err error) {
	if want.held == nil {
		want.held = func() {}
	}
	defer want.held()
	p, err := l.plan(ctx, want)
	// A birth that stopped and was closed left files under the labels of its keys. The next birth takes other labels, which
	// the person would otherwise have to write into the wanted files by hand.
	if err != nil && slices.Contains(reasonsOf(err), ceremony.ReasonBirthStopped) {
		file := openpgpRootPath
		if want.Kind == next.CompanyBirth || want.Kind == next.CloudRoot || want.Kind == next.CompanyAdd {
			file = wanted.SettingsPath
		}
		changed, failed := freshLabels(l.s.dir, file, l.Facts().recorded())
		if failed != nil {
			return false, nil, failed
		}
		if changed {
			p, err = l.plan(ctx, want)
		}
	}
	if err != nil {
		return l.notPlanned(ctx, want, err)
	}
	if !want.Now { // nobody holds the bundle while a person looks for a card
		_ = p.bundle.Close()
		if want.Step != nil {
			step := *want.Step
			step.Touches, step.Cards = p.track.touches(), nil
			for _, k := range p.needs.Cards {
				step.Cards = append(step.Cards, k.Name)
			}
			if want.Words != nil {
				want.Words(p.c.Plan(), &step)
			}
			l.Change(&step)
		}
		shown := cloudKeyOfPlan(p)
		if err := l.ready(ctx, p, want); err != nil {
			return false, nil, err
		}
		if p, err = l.plan(ctx, want); err != nil {
			return l.notPlanned(ctx, want, err)
		}
		// the page before the yes named this key: when ritueel.yaml changed since, the page is built again
		if cloudKeyOfPlan(p) != shown {
			_ = p.bundle.Close()
			return false, nil, errOtherSteps
		}
	}
	defer func() { _ = p.bundle.Close() }()
	release, err := l.s.cfg.Window.Hold(ctx)
	if err != nil {
		return false, nil, err
	}
	defer release()
	// from here until the end no card is asked which one it is
	l.s.cards.use.Lock()
	defer l.s.cards.use.Unlock()
	a := &asker{l: l, plan: p, release: func() {
		release()
		want.held()
	}}
	defer a.wipe()
	keyDir, endNotices, err := want.folders()
	if err != nil {
		stop, err := l.refused(ctx, err)
		return false, stop, err
	}
	if err := a.look(ctx); err != nil {
		stop, err := l.refused(ctx, err)
		return false, stop, err
	}
	if goOn, stop, err := l.checkRootPINs(ctx, a); !goOn {
		return false, stop, err
	}
	show := func() {
		now := Now{Phase: want.Phase, Lines: p.track.shown(), Touched: p.track.touched}
		if name := p.track.waits; name != "" {
			now.Waits = &Waits{ID: l.s.cards.idOf(l.Facts().Cards[name].Serial), Name: name, Until: p.track.until.UnixMilli()}
		}
		l.Show(now)
	}
	show()
	env, confirm := l.confirm(a)
	cards := p.opens.only(l.s.cfg.Readers.Cards)
	if want.readies() {
		cards = l.keylessOnly(cards)
	}
	_, err = p.c.Run(ctx, next.Inputs{Env: env, Confirm: confirm, KeyDir: keyDir, EndNotices: endNotices,
		Export: want.Export, Change: l.s.cfg.Change, Cards: cards, Ask: a, Events: func(e ceremony.Event) {
			p.track.told(e, l.s.cfg.Now())
			show()
		}})
	if err == nil {
		if l.s.cfg.Ran != nil {
			ran := Ran{Kind: want.Kind, Bundle: l.bundleOf(want), KeyDir: keyDir, EndNotices: endNotices}
			if want.Revoke != nil {
				ran.Revoked, ran.Reason = want.Revoke.Card, want.Revoke.Reason.Text
			}
			if want.Export != nil && l.old != nil {
				ran.ExportFile = l.old.path
			}
			l.s.cfg.Ran(l.profiles(ran))
		}
		l.Show(Now{Phase: PhaseDone, Lines: p.track.shown(), Touched: p.track.touched})
		return true, nil, nil
	}
	cause := err
	done, stop, err = l.missed(ctx, p, err)
	return done, l.cloudStop(want, stop, cause), err
}

// cloudKeyOfPlan is what a plan says of the signing key in AWS KMS that it binds, "" for another plan.
func cloudKeyOfPlan(p *planned) string {
	out := p.c.Plan()
	k := out.CloudKey()
	if k == nil {
		return ""
	}
	name := ""
	for _, s := range out.Bindings.Subkeys {
		name += s.Delegation
	}
	return fmt.Sprintf("%s %+v", name, *k)
}

// notPlanned says why there is no plan. A finished key in AWS KMS that ritueel cannot bind is said in the words of the
// goal, which name the way out, and the step can be tried again.
func (l *Leader) notPlanned(ctx context.Context, want Ceremony, err error) (bool, *StopView, error) {
	var refused *ceremony.RefusedError
	if want.Refused != nil && ctx.Err() == nil && errors.As(err, &refused) && sentence(err) == unnamedRefusal(refused.Reasons) {
		if words := want.Refused(refused); len(words) > 0 {
			if err := l.Say(ctx, haltTitle, words...); err != nil {
				return false, nil, err
			}
			l.rest = Now{Phase: PhaseMissed, Stop: &StopView{Why: StopStopped}}
			return false, l.rest.Stop, nil
		}
	}
	cause := err
	stop, err := l.refused(ctx, err)
	return false, l.cloudStop(want, stop, cause), err
}

// unnamedRefusal is the sentence for a refusal that has no words of its own.
func unnamedRefusal(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	return "ritueel refused this step. The reason has the name " + reasons[0] + "."
}

// ready waits until the cards of the plan are plugged in and the person presses the button.
func (l *Leader) ready(ctx context.Context, p *planned, want Ceremony) error {
	ask := Ask{Kind: AskYes, Name: want.Name}
	if want.Name == "" {
		ask = Ask{Kind: AskBegin}
	}
	if want.Revoke != nil || want.Ends || want.Keys != nil && len(want.Keys.End) > 0 {
		ask.Kind = AskEnd
	}
	for {
		a, err := l.Until(ctx, func() (Now, []string, bool) {
			now := l.cardsFor(p.needs.Cards, want.Only)
			if len(now.Missing)+len(now.Extra) > 0 {
				now.Phase = PhaseCards
				return now, nil, false
			}
			now.Phase, now.Ask = PhaseReady, &ask
			if len(p.needs.Cards) == 0 && want.Keys == nil { // the step is only the yes
				now.Phase = PhaseForm
			}
			now.Lines = p.track.shown()
			return now, []string{asks(ask.Kind)}, false
		})
		if err != nil {
			return err
		}
		if a != nil {
			return nil
		}
	}
}

// cardsFor says which cards of a plan are missing and which others are there.
func (l *Leader) cardsFor(need []next.Card, only bool) (now Now) {
	f := l.Facts()
	wanted := allowed{}
	for _, k := range need {
		serial := f.Cards[k.Name].Serial
		wanted[uint32(serial)] = true
		if !l.s.cards.here(serial) {
			now.Missing = append(now.Missing, k.Name)
		}
	}
	for _, p := range l.s.cards.plugged() {
		if wanted[uint32(p.serial)] {
			continue
		}
		k, _ := f.Book.card(p.serial) // a card that nobody knows has no name
		if only {
			now.Extra = append(now.Extra, k.Name)
		} else if k.Name != "" {
			now.Wrong = append(now.Wrong, k.Name)
		}
	}
	return now
}

// leaveTime is how long the ports may take to tell that a card was pulled out, after a run failed.
const leaveTime = 1200 * time.Millisecond

// missed says why a run ended without a record.
func (l *Leader) missed(ctx context.Context, p *planned, err error) (bool, *StopView, error) {
	var stopped *ceremony.StoppedError
	began := errors.As(err, &stopped) && stopped.Attempt
	switch {
	case ctx.Err() != nil:
		if began {
			l.rest = Now{Touched: p.track.touched, Stop: &StopView{Why: StopStopped}}
		}
		return false, nil, ctx.Err()
	case !began && (errors.Is(err, question.ErrNo) || errors.Is(err, ceremony.ErrNotConfirmed)):
		return false, nil, nil
	}
	stop := &StopView{Why: StopStopped}
	// a signing key that AWS refused to make is no key: nothing may say that one is left
	noKey := began && stopped.NoCloudKey
	if noKey {
		l.noKey = true
		l.s.noteRefused(stopped.Ceremony)
		if !signedOut(err) {
			if err := l.sayNoKey(ctx, err); err != nil {
				return false, nil, err
			}
		}
	}
	// a run in AWS KMS that stopped in the middle may have left keys: they are named before anything else
	if began && p.inCloud() && !noKey {
		_ = p.bundle.Close() // the close reads the bundle
		if left := keysLeft(ctx, l.env(), p.dir, stopped.Ceremony); len(left) > 0 {
			if _, making := l.s.job.(*cloudRootJob); making {
				left = append(left, cloudFixedWords)
			}
			way, err := l.signingWayOn(ctx, p, stopped.Ceremony)
			if err != nil {
				return false, nil, err
			}
			left = append(left, way...)
			if err := l.Say(ctx, keysLeftTitle, left...); err != nil {
				return false, nil, err
			}
		}
	}
	if name := l.pulled(ctx, p); name != "" {
		stop = &StopView{Why: StopUnplugged, Card: name}
	} else if p.track.broken {
		stop = &StopView{Why: StopLate}
	} else if !noKey || signedOut(err) { // the other ways to no key were said above
		if err := l.haltRun(ctx, p, err); err != nil {
			return false, nil, err
		}
	}
	l.rest = Now{Phase: PhaseMissed, Stop: stop, Touched: p.track.touched, Lines: p.track.again()}
	return false, stop, l.s.look(ctx)
}

// cloudFailed is what a person reads about a run in AWS KMS that stopped for a reason without words of its own.
const cloudFailed = "A step in AWS did not work. Nothing was retried. Look at the roles and the network, and try again."

// haltRun says why a run did not end well.
func (l *Leader) haltRun(ctx context.Context, p *planned, err error) error {
	if p.c != nil && p.inCloud() && sentence(err) == noWords {
		l.s.cfg.Fault(&Unworded{err}) // the cause stands only there
		return l.Say(ctx, haltTitle, cloudFailed)
	}
	return l.halt(ctx, err)
}

// cloudStop is the stop of a ceremony in AWS KMS: one whose session ended asks for the sign-in again before the next try.
func (l *Leader) cloudStop(want Ceremony, stop *StopView, cause error) *StopView {
	if stop == nil || want.SignedOut == nil || !signedOut(cause) {
		return stop
	}
	stop.Why = StopSignedOut
	l.rest.Stop = stop
	return stop
}

// pulled is the name of a card of the plan that is not there any more.
func (l *Leader) pulled(ctx context.Context, p *planned) string {
	late := time.After(leaveTime)
	for {
		l.s.mu.Lock()
		moved := l.s.moved
		l.s.mu.Unlock()
		if now := l.cardsFor(p.needs.Cards, false); len(now.Missing) > 0 {
			return now.Missing[0]
		}
		select {
		case <-moved:
		case <-late:
			return ""
		case <-ctx.Done():
			return ""
		}
	}
}

// refused tells the person why a ceremony did not begin. A step that can be tried again is a stop, and any other ends the goal.
func (l *Leader) refused(ctx context.Context, err error) (*StopView, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := l.halt(ctx, err); err != nil {
		return nil, err
	}
	if errors.Is(err, errRealCard) || errors.Is(err, errOtherCeremony) {
		return nil, fmt.Errorf("%w: %w", errHalt, err)
	}
	stop := &StopView{Why: StopStopped}
	var locked *lockedError
	if errors.As(err, &locked) {
		stop = &StopView{Why: StopLocked, Card: locked.card}
	}
	l.rest = Now{Phase: PhaseMissed, Stop: stop}
	return stop, nil
}

// sentences are the words for a refusal, by its reason code. The text of the engine is for a terminal: it names commands, paths and serial
// numbers.
var sentences = map[string]string{
	next.ReasonBundleInUse:         "Another ritueel works with these keys now. Close it, and then try again.",
	ceremony.ReasonPassphraseWrong: "The passphrase does not open the file. Nothing was made.",
	ceremony.ReasonWrongPassphrase: "The passphrase does not open the file. Nothing was made.",
	ceremony.ReasonPINTriesLow:     "A card has fewer than three tries left for its PIN, and ritueel sends no PIN then. Use the right PIN once with the tool of the maker of the card, which gives the tries back. Then try again.",
	ceremony.ReasonPINLocked:       "A root card is locked: its PIN was wrong too often, and it takes no PIN now. Your keys are still on it, and this step signed nothing with it. Do not reset the card: a reset erases its keys.",
	ceremony.ReasonPUKLocked:       "A root card is locked and cannot be unlocked any more. Then it counts as lost. Use your other root card.",
	ceremony.ReasonFirmwareOld:     "The firmware of this card is too old. ritueel needs a card with firmware 5.7.4 or newer. Another card? See ritueel.id/tested#another-card",
	ceremony.ReasonSlotOccupied:    "This card holds a key already, so it is not new. ritueel does not write over it.",
	ceremony.ReasonKeyDir:          "The folder for the locked file of your old key cannot be used. Look whether the stick is there and has free space.",
	ceremony.ReasonKeyFile:         "The locked file of your old key is not in its place. Look whether the stick is there.",
	ceremony.ReasonRevocationDir:   "The folder for the files that can end a key cannot be used. Look whether the stick is there and has free space.",
	ceremony.ReasonKeyRevoked:      "This key was ended already, so it cannot sign for new keys.",
	ceremony.ReasonImportRefused:   "ritueel cannot take this key over.",
	"wrong-pin":                    "The card refused the PIN. One try is used up. ritueel did not send it again.",
	"card-held":                    "Another program uses the card. Close it, or take the card out and put it in again.",

	// the keys that a person named on the Publish page
	ceremony.ReasonNoSuchKey:       "Your public key has no such key to end. Look for older copies again.",
	ceremony.ReasonAlreadyEnded:    "This key has ended already. Look for older copies again.",
	ceremony.ReasonTwoMainKeys:     "These keys belong to two main keys. ritueel changes one main key at a time.",
	ceremony.ReasonKeyInYourCopy:   "Your public key has this key already. Look for older copies again.",
	ceremony.ReasonWeakBinding:     "Your main key signed for this key in an old, weak way, so ritueel does not add it.",
	ceremony.ReasonCertificateFull: "Your public key holds too many keys already, so ritueel adds none.",
	ceremony.ReasonFoundFile:       "ritueel cannot use the copy that was found. Look for older copies again.",

	string(history.TrustSetUnlisted): "The folder of your keys holds new public files that no record lists. When the end of a key stopped half way, finish that end first. " +
		"Or this is an older copy of the folder: then use the newest one.",
}

// reasonsOf are the reason codes of a refusal of the engine.
func reasonsOf(err error) []string {
	var refused *ceremony.RefusedError
	var backend *ceremony.BackendError
	switch {
	case errors.As(err, &refused):
		return refused.Reasons
	case errors.As(err, &backend):
		return backend.Reasons
	}
	return nil
}

// sentence is what a person reads about an error.
func sentence(err error) string {
	if errors.Is(err, errRealCloud) {
		return cloudRealRefused
	}
	if errors.Is(err, errOtherKey) {
		return "Another root key is due first now, and this run would end that one. No key is ended. End that key, then this one. " + endThisPlan
	}
	if errors.Is(err, errRealCard) {
		return realRefused
	}
	if errors.Is(err, errNoLabelFirst) {
		return noLabelFirst
	}
	if errors.Is(err, errNoLabelStandby) {
		return noLabelStandby
	}
	if errors.Is(err, errOvertaken) {
		return overtakenWords
	}
	if errors.Is(err, errPlace) {
		return "The first place for your files is not there, or it does not have the files that ritueel put there. Put the stick in, and then try again."
	}
	if errors.Is(err, errTries) {
		return "One of the cards has no try left for its PIN, so ritueel does not use it. Its keys are still on it. Do not reset the card: a reset erases its keys."
	}
	if signedOut(err) {
		return signedOutWords
	}
	var address *cloudkms.AddressError
	if errors.As(err, &address) {
		return "The settings of AWS on this computer send the calls to another address than AWS: " + address.Where + ". Take that setting away."
	}
	var call *cloudkms.CallError
	if errors.As(err, &call) {
		return "AWS refused the call " + call.Call + ", or gave no answer. Nothing was retried. Look at the roles and the network, and try again."
	}
	// the adoption of a root card says more than its reason code
	if errors.Is(err, ceremony.ErrCardHoldsKeys) {
		return cardHoldsKeys
	}
	if errors.Is(err, ceremony.ErrCardUnseen) {
		return cardUnseen
	}
	if isAny(err, errHoldsGPG, errUnread, errPIVOff, errGPGOff) {
		return newCardSentence(err)
	}
	reasons := reasonsOf(err)
	for _, r := range reasons {
		if s := sentences[r]; s != "" {
			return s
		}
	}
	if len(reasons) > 0 {
		return unnamedRefusal(reasons)
	}
	if errors.Is(err, errOtherCeremony) {
		return "The files of your keys ask for something else than this step. Somebody changed them outside this window."
	}
	return noWords
}

// noWords is what a person reads about an error for which ritueel has no words of its own.
const noWords = "Something went wrong, and ritueel did not finish this step."

// Unworded is an error for which the page has no words of its own, as [Config.Fault] hears it: its text is the only thing that
// says the cause. It may hold a path or a serial number, and holds no PIN, passphrase or other secret.
type Unworded struct{ Err error }

func (u *Unworded) Error() string { return u.Err.Error() }

func (u *Unworded) Unwrap() error { return u.Err }

// halt says why a step did not happen. The cause of an error with no words of its own goes to [Config.Fault], or nobody would
// know it.
func (l *Leader) halt(ctx context.Context, err error) error {
	words := sentence(err)
	if words == noWords {
		l.s.cfg.Fault(&Unworded{err})
	}
	return l.Say(ctx, haltTitle, words)
}
