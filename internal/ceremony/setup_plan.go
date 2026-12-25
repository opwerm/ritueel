package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the set-up of a card: its typed value, the making and the reading of it, and what apply does with it while the run is not
// built.

// setupPlanDoc is the plan of a set-up as a typed value: exactly the members that [MakeSetupPlan] writes and [ReadPlanOut] accepts, no others.
type setupPlanDoc struct {
	Version          int64              `json:"version"`
	Ceremony         string             `json:"ceremony"`
	Command          string             `json:"command"`
	MadeAt           string             `json:"made_at"`
	Ritueel          *buildinfo.Program `json:"ritueel"`
	CeremonyTime     string             `json:"ceremony_time"`
	Wanted           []files.FileRef    `json:"wanted"`
	Applies          []Change           `json:"applies"`
	LeavesOut        []LeftOut          `json:"leaves_out,omitempty"`
	LastRecordSHA256 string             `json:"last_record_sha256"`
	CardSetup        *files.CardSetup   `json:"card_setup"`
}

// MakeSetupPlan builds the plan of the set-up of a card from a Found that [Find] made with that change. It reads the clock once, needs no key, opens no
// card and writes nothing. The plan has no root, no signature, no touch and no trust set.
func MakeSetupPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.SetsUp() || f.State == nil {
		return nil, errors.New("there is no card to set up, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	doc := &setupPlanDoc{
		Version:          files.FormatVersion,
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		CardSetup:        f.setup,
	}
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// wantedRefs are the paths and digests of wanted files.
func wantedRefs(list []wanted.File) []files.FileRef {
	out := make([]files.FileRef, len(list))
	for i, w := range list {
		out[i] = files.FileRef{Path: w.Path, SHA256: files.Digest(w.Data)}
	}
	return out
}

// SetsUp reports whether the plan sets up a card: it holds the member card_setup.
func (p *PlanOut) SetsUp() bool { return p != nil && p.CardSetup != nil }

// readSetupDoc is the reading of the plan of a set-up by [ReadPlanOut]. files.ReadPlan judged card_setup and applies already.
func readSetupDoc(own []byte) (*PlanOut, []byte, error) {
	var doc setupPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a set-up of a card: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest.
func (d *setupPlanDoc) check() (*PlanOut, error) {
	s := d.CardSetup
	switch {
	case d.Version != files.FormatVersion || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || s == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, and a set-up follows a record")
	}
	t, err := planTime(d.CeremonyTime)
	if err != nil {
		return nil, err
	}
	if d.Ceremony != ceremonyName(t) {
		return nil, errors.New("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return nil, fmt.Errorf("ritueel: %w", err)
	}
	if !slices.Equal(d.Applies, []Change{{Change: changeSetup, Object: files.CardObjectPrefix + s.Card}}) {
		return nil, errors.New("applies is not the set-up of the card")
	}
	paths := []string{wanted.SettingsPath, wanted.CardsDir + "/" + s.Card + ".yaml"}
	if !slices.EqualFunc(d.Wanted, paths, func(f files.FileRef, path string) bool { return f.Path == path }) {
		return nil, errors.New("wanted is not ritueel.yaml and the card file")
	}
	if err := d.checkLeavesOut(); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:      d.Ceremony,
		Time:      t,
		Program:   *d.Ritueel,
		Wanted:    slices.Clone(d.Wanted),
		Applies:   slices.Clone(d.Applies),
		LeavesOut: slices.Clone(d.LeavesOut),
		CardSetup: s,
	}, nil
}

// checkLeavesOut judges leaves_out: the cards, the delegations, the encryption of the root, the key and the requests, in that order and each by name,
// with a reason of its kind.
func (d *setupPlanDoc) checkLeavesOut() error {
	if len(d.LeavesOut) > wanted.MaxCards+wanted.MaxPersonalDelegations+2+maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		stage, name, ok := d.leftOutPlace(l)
		if !ok {
			return fmt.Errorf("leaves_out[%d] is not something that this plan leaves out, with the reason of its kind", i+1)
		}
		if stage < prevStage || (stage == prevStage && name <= prevName) {
			return errors.New("leaves_out is not in its order")
		}
		prevStage, prevName = stage, name
	}
	return nil
}

// leftOutPlace tells which kind of thing an entry of leaves_out names and its name, and whether the entry has a reason of its kind.
func (d *setupPlanDoc) leftOutPlace(l LeftOut) (stage int, name string, ok bool) {
	s := d.CardSetup
	if n, found := strings.CutPrefix(l.Object, files.CardObjectPrefix); found {
		return 0, n, n != s.Card && wanted.ValidName(n) == nil && l.Reason == setupLeftCard
	}
	if n, found := strings.CutPrefix(l.Object, leftOutDelegationPrefix); found {
		return 1, n, wanted.ValidName(n) == nil && (l.Reason == bindLeftNoRequest || l.Reason == bindLeftBound || l.Reason == setupFirst(s.Card))
	}
	if n, found := strings.CutPrefix(l.Object, "requests/"); found {
		return 4, n, fsx.CheckName(n) == nil && (l.Reason == bindLeftNoDelegation || l.Reason == bindLeftAnswered)
	}
	root, word, _ := strings.Cut(l.Object, "/")
	switch {
	case wanted.ValidName(root) != nil:
	case word == leftOutEncryptionWord:
		return 2, "", l.Reason == bindLeftEncryption
	case word == leftOutKeyWord:
		return 3, "", l.Reason == bindLeftKey || l.Reason == bindLeftEnd
	}
	return 0, "", false
}

// runSetup is apply of the plan of a set-up. The run on the card is not built, so it writes nothing and refuses before the confirmation. A saved plan
// is first held to the bundle as it is (plan-stale).
func (r *run) runSetup() error {
	if r.ctx == nil {
		return errors.New("ceremony: there is no context")
	}
	if r.in.Writer == nil || r.in.Writer.FS == nil {
		return errors.New("ceremony: there is no bundle folder to run in")
	}
	if r.in.Saved && planCardSetups {
		if err := checkSetupStale(r.ctx, r.in.Writer.FS, r.in.Env, r.in.Plan); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: the set-up of a card is planned and cannot run yet; nothing was written", ErrNotBuilt)
}

// checkSetupStale refuses a saved plan of a set-up that is not what the bundle asks for now: the history ends elsewhere, the card file or
// ritueel.yaml changed, or the card, its generation or the stopped set-up to finish is another.
func checkSetupStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	found, err := Find(ctx, FindInput{FS: fsys, Now: env.Now})
	if err != nil {
		return err
	}
	switch {
	case found.State == nil || found.State.End != p.Plan.LastRecordSHA256:
		return refused(ReasonPlanStale, "the plan was made against a history that ended at a ceremony record that is not the end of the history now: a record was written after the plan was made")
	case !found.SetsUp() || !sameSetup(found.setup, p.CardSetup) || !slices.Equal(wantedRefs(found.Wanted), p.Wanted):
		return refused(ReasonPlanStale, "the plan sets up a card as the bundle asked when it was made, and the card file, ritueel.yaml or what is to be done has changed since")
	}
	return nil
}

// sameSetup reports whether two set-ups are of the same card, generation and stopped set-up.
func sameSetup(a, b *files.CardSetup) bool {
	if a.Card != b.Card || a.Serial != b.Serial || a.Generation != b.Generation || (a.Finishes == nil) != (b.Finishes == nil) {
		return false
	}
	return a.Finishes == nil || *a.Finishes == *b.Finishes
}
