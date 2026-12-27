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
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of an answer to a request for card secrets: its typed value, its words and the look at a saved one.

// cardAnswerDoc is the plan as a typed value: exactly the members that [MakeCardAnswerPlan] writes and [ReadPlanOut] accepts, no others.
type cardAnswerDoc struct {
	Version           int64                        `json:"version"`
	Ceremony          string                       `json:"ceremony"`
	Command           string                       `json:"command"`
	MadeAt            string                       `json:"made_at"`
	Ritueel           *buildinfo.Program           `json:"ritueel"`
	CeremonyTime      string                       `json:"ceremony_time"`
	Wanted            []files.FileRef              `json:"wanted"`
	Applies           []Change                     `json:"applies"`
	LastRecordSHA256  string                       `json:"last_record_sha256"`
	CardSecretsAnswer *files.CardSecretsAnswerPlan `json:"card_secrets_answer"`
}

// AnswersCardSecrets reports whether the plan answers a request for card secrets: it holds the member card_secrets_answer.
func (p *PlanOut) AnswersCardSecrets() bool { return p != nil && p.CardSecretsAnswer != nil }

// MakeCardAnswerPlan builds the plan of an answer from a Found that [Find] made with that change. It needs no key, opens no card and writes nothing.
func MakeCardAnswerPlan(f *Found, env Env) (*PlanOut, error) {
	if !f.AnswersCardSecrets() || f.State == nil {
		return nil, errors.New("there is no request for card secrets to answer, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	b, err := canonjson.Marshal(&cardAnswerDoc{
		Version:           files.FormatVersion,
		Ceremony:          ceremonyName(t),
		Command:           files.CommandApply,
		MadeAt:            timeText(t),
		Ritueel:           &program,
		CeremonyTime:      timeText(t),
		Wanted:            wantedRefs(f.Wanted),
		Applies:           slices.Clone(f.Applies),
		LastRecordSHA256:  f.State.End,
		CardSecretsAnswer: f.cardAnswer,
	})
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// readCardAnswerDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged card_secrets_answer and applies already.
func readCardAnswerDoc(own []byte) (*PlanOut, []byte, error) {
	var d cardAnswerDoc
	if err := strictjson.Unmarshal(own, &d, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	a := d.CardSecretsAnswer
	bad := func(what string) (*PlanOut, []byte, error) {
		return nil, nil, fmt.Errorf("the plan is not the plan of an answer to a request for card secrets: %s", what)
	}
	switch {
	case d.Version != files.FormatVersion || d.Command != files.CommandApply:
		return bad("version or command")
	case d.Ritueel == nil || a == nil:
		return bad("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return bad("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return bad("last_record_sha256 is not a SHA-256 digest, and an answer follows a record")
	case !slices.Equal(d.Applies, []Change{{Change: files.ChangeAnswerCardSecrets, Object: files.CardObjectPrefix + a.Card}}):
		return bad("applies is not the answer of the card")
	case len(d.Wanted) != 2 || d.Wanted[0].Path != wanted.SettingsPath || d.Wanted[1].Path != wanted.CardsDir+"/"+a.Card+".yaml":
		return bad("wanted is not ritueel.yaml and the card file")
	}
	t, err := planTime(d.CeremonyTime)
	if err != nil {
		return nil, nil, err
	}
	if d.Ceremony != ceremonyName(t) {
		return bad("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return nil, nil, fmt.Errorf("ritueel: %w", err)
	}
	again, err := canonjson.Marshal(&d)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return &PlanOut{Name: d.Ceremony, Time: t, Program: *d.Ritueel, Wanted: slices.Clone(d.Wanted), Applies: slices.Clone(d.Applies),
		CardSecretsAnswer: a}, again, nil
}

// checkCardAnswerStale refuses a saved plan of an answer that is not what the bundle asks for now.
func checkCardAnswerStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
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
	case !found.AnswersCardSecrets() || !reflect.DeepEqual(found.cardAnswer, p.CardSecretsAnswer) || !slices.Equal(wantedRefs(found.Wanted), p.Wanted):
		return refused(ReasonPlanStale, "the plan answers a request as the bundle asked when it was made, and a file or what is to be done has changed since")
	}
	return nil
}

// cardAnswerWords returns the plan of an answer in words, one string a line, printable ASCII.
func (p *PlanOut) cardAnswerWords() []string {
	a, esc := p.CardSecretsAnswer, jsonset.EscapeExact
	request := strings.TrimPrefix(a.Request.Path, "requests/")
	name, _, _ := strings.Cut(request, "/")
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("answers the request for card secrets %s: the root card %s, serial %s", esc(name), esc(a.Card), esc(a.Serial)),
		fmt.Sprintf("opens the sealed file %s, digest %s, with its own passphrase", esc(a.Source.Path), esc(prefixOf(a.Source.SHA256))),
		fmt.Sprintf("seals the secrets again for the card file name %s, generation %d, as the request asks", esc(a.ForCard), a.Generation),
		"writes " + esc(a.Writes),
		"no card is used: no PIN and no touch, and nothing is signed",
		"the answer holds the PUK and the management key of the card",
		"you type a new hand-over passphrase twice, which is not the passphrase of the sealed file",
		"the request does not prove who made it: answer only a request that you expect",
		"give the hand-over passphrase only to the person who asked you",
		"the request has the SHA-256 digest " + esc(a.Request.SHA256) + ": compare it with the person who asks",
		"do not commit the answer; delete it, in both bundles, after the second bundle has taken it in",
		"a stop after the answer was written leaves it in place: close, delete it by hand, then run apply again",
	}
	return append(lines, p.leftAndWanted()...)
}
