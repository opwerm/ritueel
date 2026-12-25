package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
)

// What close does with the sealed file of a stopped set-up of a card. The closing record lists the file that the stopped run wrote, or the file
// that it was finishing: the next run then finishes the set-up with it. A file that no record lists and that the closing record does not list
// would fail the check of the history for good.

// closedSealed is the sealed file that the closing record of a set-up lists. damaged is true when the file does not have the form of a sealed file.
type closedSealed struct {
	ref     files.FileRef
	damaged bool
}

// sealedState is what close found in sealed/cards/ for the card of a set-up: the file to list, nil when none stands, and the files of the card that
// no record lists and whose names do not fit their bytes.
type sealedState struct {
	file  *closedSealed
	unfit []string
}

// refs are the files that the closing record lists: none, and never nil, when the set-up left no file.
func (s *sealedState) refs() []files.FileRef {
	if s == nil || s.file == nil {
		return []files.FileRef{}
	}
	return []files.FileRef{s.file.ref}
}

func (s *sealedState) same(o *sealedState) bool {
	if s == nil || o == nil {
		return s == o
	}
	return slices.Equal(s.refs(), o.refs()) && slices.Equal(s.unfit, o.unfit) && (s.file == nil || s.file.damaged == o.file.damaged)
}

// standingSealed looks for the sealed file of the stopped set-up of plan, which has card_setup. A plan that finishes a file names it. Any other run
// wrote the one file of the card that no record lists and whose name fits its bytes; rep is the report of the history, which holds every entry of
// sealed/cards/ that no record lists. More than one such file is a refusal that names them, since which one the run wrote cannot be told.
func standingSealed(fsys fsx.FS, rep *history.Report, plan *files.Plan) (*sealedState, error) {
	setup := plan.CardSetup
	out := &sealedState{}
	read := func(path string) ([]byte, error) {
		b, err := fsx.ReadFile(fsys, path)
		switch {
		case err == nil:
			return b, nil
		case errors.Is(err, fsx.ErrLink), errors.Is(err, fsx.ErrNotRegular), errors.Is(err, fsx.ErrTooLarge), errors.Is(err, fsx.ErrTooMany), errors.Is(err, fs.ErrNotExist):
			return nil, nil // the check of the history says what is wrong with it
		}
		return nil, fmt.Errorf("the sealed file %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(path), err)
	}
	listing := func(ref files.FileRef, b []byte) *closedSealed {
		return &closedSealed{ref: ref, damaged: software.CheckCardSecretsFile(b) != nil}
	}
	if f := setup.Finishes; f != nil {
		b, err := read(f.Path)
		if err != nil {
			return nil, err
		}
		if b == nil || files.Digest(b) != f.SHA256 {
			return nil, refused(ReasonHistory, "the sealed file that the stopped run was finishing, %s, is not there as it was; run ritueel check history", jsonset.EscapeExact(f.Path))
		}
		out.file = listing(*f, b)
		return out, nil
	}
	if rep == nil {
		return nil, errors.New("the history gave no report, and nothing was written")
	}
	var fit []*closedSealed
	for _, finding := range rep.Findings {
		if finding.Code != history.UnfinishedCeremony && finding.Code != history.SealedUnlisted {
			continue
		}
		card, _, ok := files.ParseSealedCardPath(finding.Path)
		if !ok || card != setup.Card {
			continue
		}
		b, err := read(finding.Path)
		if err != nil {
			return nil, err
		}
		if b == nil {
			continue
		}
		ref := files.FileRef{Path: finding.Path, SHA256: files.Digest(b)}
		if !files.SealedCardFits(ref, card) {
			out.unfit = append(out.unfit, ref.Path)
			continue
		}
		fit = append(fit, listing(ref, b))
	}
	if len(fit) > 1 {
		var names []string
		for _, f := range fit {
			names = append(names, jsonset.EscapeExact(f.ref.Path))
		}
		return nil, refused(ReasonHistory, "no record lists %d sealed files of the card %s: %s. Which one the stopped run wrote cannot be told, so close lists none. "+
			"Copy all of them to a place outside the bundle, leave only the one that the stopped run named, and close again",
			len(fit), jsonset.EscapeExact(setup.Card), strings.Join(names, ", "))
	}
	if len(fit) == 1 {
		out.file = fit[0]
	}
	return out, nil
}

// setupOfAttempt reads the plan of the open attempt name, and is nil unless it is the plan of a set-up whose files can be read.
func setupOfAttempt(fsys fsx.FS, name string) *files.Plan {
	f, err := readCloseFacts(fsys, name)
	if err != nil || f.plan.CardSetup == nil {
		return nil
	}
	return f.plan
}

// sealedRefusal is the refusal of close that says more than the generic one, for a history that does not hold while the attempt of a set-up is open:
// more than one sealed file of the card that no record lists, or a file whose name does not fit its bytes. It is nil when there is nothing more to say.
func sealedRefusal(fsys fsx.FS, insp *history.Inspection, name string) error {
	if !slices.Contains(insp.Unfinished, name) {
		return nil
	}
	plan := setupOfAttempt(fsys, name)
	if plan == nil {
		return nil
	}
	found, err := standingSealed(fsys, insp.Report, plan)
	if err != nil {
		return err
	}
	if len(found.unfit) == 0 {
		return nil
	}
	return refused(ReasonHistory, "the file %s does not fit its name: it is damaged or was changed, and no record can list it, so close does not settle the attempt. "+
		"If the run said that it stopped at %s, the card was not changed: delete that file and close again. "+
		"If not, the card may have the PIN of that file: take the file from a copy of the bundle. "+
		"Without a good copy, move it out of the bundle, keep it and close; if the card then refuses its old Admin PIN and that file does not open, only a reset of the card helps: %s",
		jsonset.EscapeExact(found.unfit[0]), StepReadBack, resetWarning)
}

// setupLines are the lines of close for the stopped run of a set-up: what the closing record lists, and what the card holds.
func (f *closeFacts) setupLines() []string {
	s := f.plan.CardSetup
	lines := []string{fmt.Sprintf("the attempt is of the set-up of the card %s, serial %s, generation %d: a new Admin PIN", jsonset.EscapeExact(s.Card), jsonset.EscapeExact(s.Serial), s.Generation)}
	file := f.sealed.file
	if file == nil {
		return append(lines, "no sealed file of this set-up stands in sealed/cards/, so the closing record lists none",
			"the card has its old Admin PIN, unless a sealed file of this set-up was written and is lost: the card is changed only after that file stands")
	}
	if s.Finishes != nil {
		lines = append(lines, "the stopped run was finishing an earlier set-up")
	}
	lines = append(lines, "the closing record lists the sealed file of this set-up:",
		fmt.Sprintf("  %s, digest %s", jsonset.EscapeExact(file.ref.Path), file.ref.SHA256),
		"the card may have its old Admin PIN, or the one in that file; if the stopped run said that the card refused both, it has another one")
	if file.damaged {
		lines = append(lines, "that file does not have the form of a sealed file: it is damaged, and ritueel cannot open it",
			"it is listed all the same, so that the history holds it")
	}
	return lines
}

// setupWayOn says how to go on after the close of a set-up.
func (f *closeFacts) setupWayOn(way *closeWay) []string {
	const hands = "nothing is to be deleted or changed in the history by hand"
	s := f.plan.CardSetup
	lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
	raise := "raise admin_pin_generation in want/cards/" + jsonset.EscapeExact(s.Card) + ".yaml to set the card up again"
	switch {
	case way == nil || !way.known:
		return append(lines, "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says; "+hands)
	case len(way.words) > 0:
		return append(lines, "ritueel apply cannot be run again in this bundle yet: "+strings.Join(way.words, "; ")+"; "+hands)
	case f.sealed.file == nil:
		return append(lines, "to set up the card, run ritueel apply again in this bundle: it makes a new set-up; "+hands)
	case way.otherCandidate:
		return append(lines, "an earlier stopped set-up of this generation left another sealed file, so the card may have either PIN", raise+"; "+hands)
	case f.sealed.file.damaged:
		return append(lines, "ritueel apply cannot finish the set-up with a damaged file: "+raise+"; "+hands)
	}
	return append(lines, "to finish the set-up, run ritueel apply again in this bundle",
		fmt.Sprintf("it needs %d tries left of the Admin PIN of the card; %s", daycard.FinishTries, wayToTries),
		"you need the passphrase of the sealed file and the Admin PIN that the card had before the stopped set-up, or, if the card refused both, the one that it has now",
		hands)
}

// otherCandidate says whether an earlier closing record lists another sealed file of the same card and generation than the one of this close. A
// fault of the read is false: the next apply reads the history itself.
func (f *closeFacts) otherCandidate(fsys fsx.FS, st *history.State) bool {
	s := f.plan.CardSetup
	if f.sealed.file == nil {
		return false
	}
	facts, err := personalstate.ReadFacts(fsys, st)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(facts.SealedOf(s.Card, s.Serial).Candidates, func(c *personalstate.SealedCard) bool {
		return c.Generation == s.Generation && c.Path != f.sealed.file.ref.Path
	})
}

// settledSetUp is what a refusal of close adds for a settled attempt of a set-up, "" for any other attempt.
func settledSetUp(fsys fsx.FS, name string) string {
	plan := setupOfAttempt(fsys, name)
	if plan == nil {
		return ""
	}
	card := jsonset.EscapeExact(plan.CardSetup.Card)
	b, err := fsx.ReadFile(fsys, historyDir+"/"+name+"/"+files.RecordFile)
	if err != nil {
		return "; it is a set-up of the card " + card + ", which a closing record settled: run ritueel apply and read what it says"
	}
	if rec, err := files.ReadRecord(b); err != nil || rec.Outcome != files.OutcomeCompleted {
		return ""
	}
	return "; it is the set-up of the card " + card + ", and its own record stands: that ceremony set the Admin PIN in the sealed file that the record lists, and a later set-up or a reset may have replaced it"
}
