package ceremony

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the adoption of a root card: its typed value, the making and the reading of it, and the look at a saved one.
// [run.runRootCard] runs it.

// rootCardPlanDoc is the plan as a typed value: exactly the members that [MakeRootCardPlan] writes and [ReadPlanOut] accepts, no others.
type rootCardPlanDoc struct {
	Version      int64              `json:"version"`
	Ceremony     string             `json:"ceremony"`
	Command      string             `json:"command"`
	MadeAt       string             `json:"made_at"`
	Ritueel      *buildinfo.Program `json:"ritueel"`
	CeremonyTime string             `json:"ceremony_time"`
	Wanted       []files.FileRef    `json:"wanted"`
	Applies      []Change           `json:"applies"`
	LeavesOut    []LeftOut          `json:"leaves_out,omitempty"`
	// LastRecordSHA256 is absent in one case: the bundle of a person who had no key before starts with this ceremony (record 0027).
	LastRecordSHA256 string                  `json:"last_record_sha256,omitempty"`
	CardAdoption     *files.CardAdoptionPlan `json:"card_adoption"`
}

// AdoptsCard reports whether the plan adopts a root card: it holds the member card_adoption.
func (p *PlanOut) AdoptsCard() bool { return p != nil && p.CardAdoption != nil }

// MakeRootCardPlan builds the plan of the adoption of a root card from a Found that [Find] made with that change. It reads the clock once, needs no
// key, opens no card and writes nothing.
func MakeRootCardPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.AdoptsCard() || f.State == nil {
		return nil, errors.New("there is no root card to adopt, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	doc := &rootCardPlanDoc{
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
		CardAdoption:     f.rootCard,
	}
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// readRootCardDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged card_adoption and applies already.
func readRootCardDoc(own []byte) (*PlanOut, []byte, error) {
	var doc rootCardPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of the adoption of a root card: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest.
func (d *rootCardPlanDoc) check() (*PlanOut, error) {
	a := d.CardAdoption
	switch {
	case d.Version != files.FormatVersion || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || a == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case d.LastRecordSHA256 != "" && !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest")
	case d.LastRecordSHA256 == "" && (a.Finishes != nil || len(a.GivesUp) > 0):
		return nil, errors.New("last_record_sha256 is missing, and the adoption names the file of a stopped one, whose closing record it follows")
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
	if !slices.Equal(d.Applies, []Change{{Change: changeAdoptCard, Object: files.CardObjectPrefix + a.Card}}) {
		return nil, errors.New("applies is not the adoption of the card")
	}
	if !d.wantedInPlace() {
		return nil, errors.New("wanted is not ritueel.yaml, the card file and the root file")
	}
	if err := d.checkLeavesOut(); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:         d.Ceremony,
		Time:         t,
		Program:      *d.Ritueel,
		Wanted:       slices.Clone(d.Wanted),
		Applies:      slices.Clone(d.Applies),
		LeavesOut:    slices.Clone(d.LeavesOut),
		CardAdoption: a,
	}, nil
}

// wantedInPlace reports whether wanted is ritueel.yaml, the card file and one root file, in path order.
func (d *rootCardPlanDoc) wantedInPlace() bool {
	if len(d.Wanted) != 3 || d.Wanted[0].Path != wanted.SettingsPath || d.Wanted[1].Path != wanted.CardsDir+"/"+d.CardAdoption.Card+".yaml" {
		return false
	}
	name, ok := strings.CutPrefix(d.Wanted[2].Path, wanted.RootsDir+"/")
	name, yaml := strings.CutSuffix(name, ".yaml")
	return ok && yaml && wanted.ValidName(name) == nil
}

// checkLeavesOut judges leaves_out: the other root cards first, then what the plan of a set-up leaves out after its cards, each by its name.
func (d *rootCardPlanDoc) checkLeavesOut() error {
	if len(d.LeavesOut) > wanted.MaxCards+wanted.MaxPersonalDelegations+2+maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	card := d.CardAdoption.Card
	others := setupPlanDoc{CardSetup: &files.CardSetup{Card: card}}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		var stage int
		var name string
		var ok bool
		if n, found := strings.CutPrefix(l.Object, files.CardObjectPrefix); found {
			why := l.Reason == rootCardLeft || strings.HasPrefix(l.Reason, rootCardRefused) && len(l.Reason) <= maxReasonBytes
			stage, name, ok = 0, n, n != card && wanted.ValidName(n) == nil && why
		} else {
			stage, name, ok = others.leftOutPlace(l)
			ok = ok && l.Reason != setupFirst(card) && l.Reason != bindLeftCard
		}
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

// checkRootCardStale refuses a saved plan of the adoption of a root card that is not what the bundle asks for now: the history ends elsewhere, a
// wanted file changed, or the card, its generation, its row or the stopped adoption to finish is another.
func checkRootCardStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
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
	case !found.AdoptsCard() || !reflect.DeepEqual(found.rootCard, p.CardAdoption) || !slices.Equal(wantedRefs(found.Wanted), p.Wanted):
		return refused(ReasonPlanStale, "the plan adopts a root card as the bundle asked when it was made, and a wanted file or what is to be done has changed since")
	}
	return nil
}
