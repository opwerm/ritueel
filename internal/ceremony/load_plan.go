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

// This file is the plan of the load of an encryption key on a card: its typed value, the making and the reading of it, and the look at a saved one.
// [run.runLoad] runs it.

// loadPlanDoc is the plan of a load as a typed value: exactly the members that [MakeLoadPlan] writes and [ReadPlanOut] accepts, no others.
type loadPlanDoc struct {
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
	CardLoad         *files.CardLoad    `json:"card_load"`
}

// MakeLoadPlan builds the plan of a load from a Found that [Find] made with that change. It reads the clock once, needs no key, opens no card and no
// sealed file, and writes nothing. It refuses a key that the certificate of the newest trust set does not hold ([ReasonKeyNotInCertificate]).
func MakeLoadPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.LoadsCard() || f.State == nil || f.Key == nil {
		return nil, errors.New("there is no card to load, so there is no plan")
	}
	due := f.load
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	if _, _, err := heldPublic(f.Key, due.key, false, t); err != nil {
		return nil, err
	}
	for _, old := range due.replaces {
		if _, _, err := heldPublic(f.Key, old, true, t); err != nil {
			return nil, err
		}
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	doc := &loadPlanDoc{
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
		CardLoad: &files.CardLoad{
			Card: due.card.Name, Serial: due.card.SerialKey(), Generation: due.generation, Touch: due.touch, Key: due.key, Replaces: due.replaces,
		},
	}
	if p := publishedOf(f.Key); p != nil {
		doc.CardLoad.Published, doc.CardLoad.PublishedCard = p.Label, f.publishedCard
	}
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// Loads reports whether the plan loads a card: it holds the member card_load.
func (p *PlanOut) Loads() bool { return p != nil && p.CardLoad != nil }

// readLoadDoc is the reading of the plan of a load by [ReadPlanOut]. files.ReadPlan judged card_load and applies already.
func readLoadDoc(own []byte) (*PlanOut, []byte, error) {
	var doc loadPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a load of an encryption key: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest.
func (d *loadPlanDoc) check() (*PlanOut, error) {
	l := d.CardLoad
	switch {
	case d.Version != files.FormatVersion || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || l == nil:
		return nil, errors.New("a member is missing")
	case !publishedNamed(l.Published, l.PublishedCard):
		return nil, errors.New("published and published_card are not a key and its root card")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, and a load follows a record")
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
	if !slices.Equal(d.Applies, []Change{{Change: changeLoadEncryption, Object: files.CardObjectPrefix + l.Card}}) {
		return nil, errors.New("applies is not the load of the card")
	}
	rootName, err := d.checkWanted()
	if err != nil {
		return nil, err
	}
	if err := d.checkLeavesOut(rootName); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:      d.Ceremony,
		Time:      t,
		Program:   *d.Ritueel,
		RootName:  rootName,
		Wanted:    slices.Clone(d.Wanted),
		Applies:   slices.Clone(d.Applies),
		LeavesOut: slices.Clone(d.LeavesOut),
		CardLoad:  l,
	}, nil
}

// checkWanted judges the list of wanted files and returns the name of the root file: ritueel.yaml, the card file and the root file, in path order.
func (d *loadPlanDoc) checkWanted() (string, error) {
	bad := errors.New("wanted is not ritueel.yaml, the card file and the root file")
	if len(d.Wanted) != 3 || d.Wanted[0].Path != wanted.SettingsPath || d.Wanted[1].Path != wanted.CardsDir+"/"+d.CardLoad.Card+".yaml" {
		return "", bad
	}
	name, isRoot := strings.CutPrefix(d.Wanted[2].Path, wanted.RootsDir+"/")
	name, isYAML := strings.CutSuffix(name, ".yaml")
	if !isRoot || !isYAML || wanted.ValidName(name) != nil {
		return "", bad
	}
	return name, nil
}

// checkLeavesOut judges leaves_out: the cards, the delegations, the encryption of the root, the key and the requests, in that order and each by name,
// with a reason of its kind. The encryption is there only when the next key waits for a main key that is not born.
func (d *loadPlanDoc) checkLeavesOut(rootName string) error {
	if len(d.LeavesOut) > wanted.MaxCards+wanted.MaxPersonalDelegations+2+maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		stage, name, ok := d.leftOutPlace(rootName, l)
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
func (d *loadPlanDoc) leftOutPlace(rootName string, l LeftOut) (stage int, name string, ok bool) {
	if n, found := strings.CutPrefix(l.Object, files.CardObjectPrefix); found {
		return 0, n, n > d.CardLoad.Card && wanted.ValidName(n) == nil && l.Reason == loadLeftCard
	}
	if n, found := strings.CutPrefix(l.Object, leftOutDelegationPrefix); found {
		return 1, n, wanted.ValidName(n) == nil && (l.Reason == bindLeftNoRequest || leftBound(l.Reason) || l.Reason == bindLeftLost || leftComing(l.Reason))
	}
	if n, found := strings.CutPrefix(l.Object, "requests/"); found {
		return 4, n, fsx.CheckName(n) == nil && (l.Reason == bindLeftNoDelegation || l.Reason == bindLeftAnswered)
	}
	if l.Object == rootName+files.EncryptionObjectSuffix {
		return 2, "", leftComing(l.Reason)
	}
	return 3, "", l.Object == rootName+"/"+leftOutKeyWord && (l.Reason == bindLeftKey || l.Reason == bindLeftEnd)
}

// checkLoadStale refuses a saved plan of a load that is not what the bundle asks for now: the history ends elsewhere, a wanted file changed, or
// another load is due.
func checkLoadStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	found, err := Find(ctx, FindInput{FS: fsys, Now: env.Now})
	if err != nil {
		return err
	}
	return loadStale(found, p)
}

// loadStale holds the plan of a load to what Find found now.
func loadStale(found *Found, p *PlanOut) error {
	switch {
	case found.State == nil || found.State.End != p.Plan.LastRecordSHA256:
		return refused(ReasonPlanStale, "the plan was made against a history that ended at a ceremony record that is not the end of the history now: a record was written after the plan was made")
	case !found.LoadsCard() || !samePublished(found, p.CardLoad.Published, p.CardLoad.PublishedCard) || !slices.Equal(wantedRefs(found.Wanted), p.Wanted):
		return refused(ReasonPlanStale, "the plan loads a card as the bundle asked when it was made, and a wanted file or what is to be done has changed since")
	}
	return nil
}
