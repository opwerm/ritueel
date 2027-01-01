package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the goal "end the key that you brought along": the main key that the person had before, in good order once
// another key took its place, or as stolen (record 0007, rules 5 and 8). Nothing is signed: the revocation that was made
// when the key was taken in is opened with the passphrase of its key directory, and goes on record. The plan is kept
// before the write, with whether the key is stolen: after a stop the goal finishes the same end, and still says what is
// left to publish.

type endBroughtGoal struct{}

const (
	endBroughtID = "end-brought"
	wantStolen   = "stolen"
	broughtTile  = "brought"
	broughtKeyID = "/" + broughtTile
)

// broughtThing is the old key as the pages draw it.
func broughtThing() Thing {
	return Thing{Name: "old key", Kind: KindOld, Role: RoleOld, Colour: "slate"}
}

// ID implements [Goal].
func (endBroughtGoal) ID() string { return endBroughtID }

// Listed says which goal of the list this is.
func (endBroughtGoal) Listed() guide.GoalID { return guide.GoalEnd }

// Read implements [Goal].
func (endBroughtGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantEnd && w.Goal != wantStolen {
		return nil, nil
	}
	owner, ok := strings.CutSuffix(w.Key, broughtKeyID)
	if !ok || owner == "" {
		return nil, nil
	}
	return &endBroughtJob{owner: owner, stolen: w.Goal == wantStolen}, nil
}

// Resume implements [Goal]. Days holds "stolen" for a key that ends as stolen.
func (endBroughtGoal) Resume(p Plan) (Job, error) {
	return &endBroughtJob{stolen: slices.Contains(p.Days, wantStolen)}, nil
}

type endBroughtJob struct {
	owner  string
	stolen bool
}

func (j *endBroughtJob) find(s sight) (*Facts, error) {
	for _, f := range s.bundles {
		if f.Brought != nil && s.owner(f.Dir) == j.owner {
			return f, nil
		}
	}
	return nil, window.ErrNotNow
}

func (j *endBroughtJob) reason() openpgp.Reason {
	if j.stolen {
		return openpgp.Compromised
	}
	return openpgp.Superseded
}

const (
	noOldMail = "The key directory opens no old mail. Keep your old key where you keep it now: old mail still needs it."
	// broughtKeep is what the person keeps after the end.
	broughtKeep = "Keep the key directory too, with the passphrase of it."
)

// refusal is why the key cannot end now, as rows of the plan and one sentence; "" when it can.
func (j *endBroughtJob) refusal(f *Facts) (rows []ChangeRow, why string) {
	switch {
	case f.Brought == nil:
		return nil, "This folder holds no key that you brought along and that another key replaced."
	case f.Brought.Ended:
		return nil, "Your old key is ended already."
	case f.Open != "":
		return nil, unfinished
	case f.otherEndFirst(f.Brought.Label, j.reason()) != "":
		return nil, f.endFirst()
	case f.Cards[f.Published].Kind != testCard && !f.realRootCards:
		return nil, realRefused
	}
	fsys, err := fsx.OpenFS(f.Dir)
	if err != nil {
		return nil, sentence(err)
	}
	defer func() { _ = fsys.Close() }()
	err = ceremony.JudgeAdoptedEnd(context.Background(), fsys, j.reason(), f.now())
	var refused *ceremony.RefusedError
	switch {
	case err == nil:
		return nil, ""
	case !errors.As(err, &refused):
		return nil, sentence(err)
	}
	for _, code := range refused.Reasons {
		text := ""
		switch code {
		case keyend.OverlapOpen:
			text = "Both keys stay valid until " + dayText(f.Brought.Day.UTC()) + ". It can end in good order after that day."
		case keyend.StillNeeded:
			text = "Your new main key cannot yet do all that the old one does. Make the keys of a day-to-day card first."
		case keyend.TargetRequired:
			text = "No key of yours takes its place."
		default:
			return nil, sentence(err)
		}
		rows = append(rows, ChangeRow{Title: "Holds it: " + code, Does: text})
	}
	if len(rows) == 0 {
		return nil, sentence(err)
	}
	return rows, "Your old key cannot end yet. " + rows[0].Does + " A lost or stolen key can end on any day."
}

// Preview implements [Job].
func (j *endBroughtJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{Guide: &Link{Page: "guide", Slug: endGuide, Place: placeCards}, Lead: "Your old GPG key ends. After this only your new main key counts.",
		Warn: "This cannot be taken back. " + noOldMail,
		Who:  List[Who]{{Text: "Everybody who has your public key needs the new files."}}}
	if j.stolen {
		p.Lead = "Your old GPG key ends as stolen. It ends on any day, also when nothing took its place."
	}
	rows, why := j.refusal(f)
	if why != "" {
		p.Rows = rows
		return p.cannot(why), nil
	}
	p.Rows = List[ChangeRow]{
		{Title: "Open its end", Does: "You choose the key directory of your old key and type its passphrase. ritueel saved that folder when it took your old key in."},
		{Title: "End the old key", Does: "You type your name and say yes. No card and no touches. This cannot be taken back."},
		{Title: "Publish", Does: "You publish your public key, so that others see that the old key is ended."},
	}
	if j.stolen {
		p.Rows = append(j.nothingInItsPlace(f), p.Rows...)
	}
	p.Ready, p.CanStart = "the key directory of your old key, and its passphrase.", true
	return p, nil
}

// nothingInItsPlace is what the person loses when a stolen key ends before a key of theirs can do all that it did.
func (j *endBroughtJob) nothingInItsPlace(f *Facts) (rows []ChangeRow) {
	fsys, err := fsx.OpenFS(f.Dir)
	if err != nil {
		return nil
	}
	defer func() { _ = fsys.Close() }()
	var refused *ceremony.RefusedError
	if !errors.As(ceremony.JudgeAdoptedEnd(context.Background(), fsys, openpgp.Superseded, f.now()), &refused) {
		return nil
	}
	for _, code := range refused.Reasons {
		switch code {
		case keyend.StillNeeded:
			rows = append(rows, ChangeRow{Title: "Not all is replaced", Does: "Your new main key cannot yet do all that the old one does. After this end, nothing does that part until you make it."})
		case keyend.TargetRequired:
			rows = append(rows, ChangeRow{Title: "Nothing takes its place", Does: "No key of yours can sign in its place. After this end you have no key that does its work."})
		}
	}
	return rows
}

// Outline implements [Job].
func (j *endBroughtJob) Outline(f *Facts) Outline {
	title := "End your old GPG key"
	if j.stolen {
		title = "End your old GPG key as stolen"
	}
	out := Outline{Title: title, Way: wayGPG, Place: placeCards, Parts: []string{"End", "Publish"}}
	end := &EndKeyStep{Base: Base{Kind: "end-key", Part: 0, Title: title, Needs: "the key directory of your old key, and its passphrase"},
		Sure: []string{"Your old GPG key ends. This cannot be taken back.", noOldMail}}
	// the step has no proof in the bundle on purpose: after a stop it runs again, and says what is left to publish
	out.Steps = append(out.Steps, Work{View: end, Do: j.end})
	if f.Publishes {
		out.Steps = append(out.Steps, publishWork(PublishStep{Base: publishBase(1, "Publish what changed"), Which: "changed", Main: f.Published}))
	}
	return out
}

// keyDirIn is the key directory in the folder that the person chose, or in one that ritueel makes there, "" when none is.
func (j *endBroughtJob) keyDirIn(l *Leader, p Spot, label string) string {
	dirs := []string{p.Path, filepath.Join(p.Path, oldKeyFolderName)}
	for n := mostFolders; n > 0; n-- {
		dirs = append(dirs, l.keyFolder(p, n))
	}
	i := slices.IndexFunc(dirs, func(dir string) bool {
		return exists(dir) && ceremony.CheckRevocationKeyDir(dir, l.s.dir, label, j.reason().Text) == nil
	})
	if i < 0 {
		return ""
	}
	return dirs[i]
}

// broughtPassphrase asks for the passphrase of the key directory. The engine asks once in a run, and again only after an
// entry that it did not take, so a second question is said to be one.
type broughtPassphrase struct {
	l     *Leader
	asked int
}

const wrongPassphrase = "That passphrase did not open the file"

// Passphrase implements [software.PassphraseSource].
func (a *broughtPassphrase) Passphrase(ctx context.Context, _ software.Purpose) ([]byte, error) {
	if a.asked++; a.asked > 1 {
		if err := a.l.Say(ctx, wrongPassphrase, "Nothing is changed. Type the passphrase of the key directory again."); err != nil {
			return nil, err
		}
	}
	return a.l.s.cfg.Window.Secret(ctx, question.Secret{Title: "Open the locked file of your old key", Label: "Passphrase of the key directory",
		Lines: []string{"The key directory of your old key is locked with a passphrase. Type it."}})
}

// keep writes the plan of the goal.
func (j *endBroughtJob) keep(l *Leader) error {
	var how []string
	if j.stolen {
		how = []string{wantStolen}
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: endBroughtID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), Days: how})
}

// published is what is said after the end, and what stays left to do.
func (j *endBroughtJob) published(l *Leader) []string {
	f := l.Facts()
	l.left = append(l.left, publishEndedLeft(f.Book, l.s.dir, f.Publishes))
	return []string{fmt.Sprintf("Everybody who has your public key needs these. %s %s", noOldMail, broughtKeep)}
}

// end asks for the key directory and puts the end of the key on record. What the plan refused is refused here too.
func (j *endBroughtJob) end(ctx context.Context, l *Leader) error {
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	f := l.Facts()
	// the program ended after the record: what is left is to publish
	if f.Brought != nil && f.Brought.Ended {
		return l.sayPublish(ctx, "Your old key is ended. The new files are in your bundle, in "+f.trustSet+".", j.published(l)...)
	}
	if _, why := j.refusal(f); why != "" {
		if err := l.Say(ctx, haltTitle, why); err != nil {
			return err
		}
		return errHalt
	}
	label, back := f.Brought.Label, Now{Phase: PhaseForm}
	for {
		if _, err := l.Form(ctx, back, actEndChoose); err != nil {
			return err
		}
		c, err := l.choose(ctx, chooseEndPlace, 0, back, "")
		if err != nil {
			return err
		}
		if c == nil {
			continue
		}
		dir := j.keyDirIn(l, c.spot, label)
		if dir == "" {
			if err := l.Say(ctx, "The key directory is not there", "ritueel looked for the locked end of your old key in the folder that you chose.",
				"Choose the folder that ritueel saved when it took your old key in, or the place that holds it."); err != nil {
				return err
			}
			continue
		}
		l.Show(Now{Phase: PhaseWork})
		if err := j.keep(l); err != nil {
			return err
		}
		ask := &broughtPassphrase{l: l}
		done, err := l.revoke(ctx, func(w *fsx.Writer, env ceremony.Env, window ceremony.Window) (*ceremony.RevokeDone, error) {
			return ceremony.Revoke(ctx, ceremony.RevokeIn{Writer: w, Env: env, Window: window, Label: label, Reason: j.reason(),
				KeyDir: dir, BundleDir: l.s.dir, Passphrases: ask, PassphrasesAgain: true})
		})
		if errors.Is(err, ceremony.ErrNotConfirmed) {
			continue
		}
		if err != nil {
			return err
		}
		return l.publishEnded(ctx, c.spot, done, j.published(l)...)
	}
}

func (j *endBroughtJob) ending(f *Facts) ending {
	if h := f.HalfEnded; h != nil && f.Brought != nil && h.Label == f.Brought.Label {
		return ending{stays: []string{"No record says yet that your old key is ended. " + halfDone}, later: "To finish it, open the page of your old key and end it again."}
	}
	if f.Brought != nil && !f.Brought.Ended {
		return ending{stays: []string{"No key is ended. Your old key is still valid."}, later: "To end it later, start this again from the page of your old key."}
	}
	return ending{stays: []string{"Your old key is ended. That cannot be taken back. Publish your public key. " + noOldMail}, later: noMore,
		left: []Left{{Kind: leftPublishEnded, Key: wayGPG}}}
}
