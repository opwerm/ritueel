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

// sealingOf is the card and the file to finish of a plan that seals a file of a card: a set-up or the adoption of a root card.
func sealingOf(plan *files.Plan) (card string, finishes *files.FileRef, ok bool) {
	switch {
	case plan.CardSetup != nil:
		return plan.CardSetup.Card, plan.CardSetup.Finishes, true
	case plan.CardAdoption != nil:
		return plan.CardAdoption.Card, plan.CardAdoption.Finishes, true
	}
	return "", nil, false
}

// standingSealed looks for the sealed file of the stopped set-up or adoption of a root card of plan. A plan that finishes a file names it. Any other run
// wrote the one file of the card that no record lists and whose name fits its bytes; rep is the report of the history, which holds every entry of
// sealed/cards/ that no record lists. More than one such file is a refusal that names them, since which one the run wrote cannot be told.
func standingSealed(fsys fsx.FS, rep *history.Report, plan *files.Plan) (*sealedState, error) {
	cardName, finishes, _ := sealingOf(plan)
	return standingSealedCard(fsys, rep, cardName, finishes)
}

// standingSealedCard is [standingSealed] for one card of a run.
func standingSealedCard(fsys fsx.FS, rep *history.Report, cardName string, finishes *files.FileRef) (*sealedState, error) {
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
	if f := finishes; f != nil {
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
		if !ok || card != cardName {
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
			len(fit), jsonset.EscapeExact(cardName), strings.Join(names, ", "))
	}
	if len(fit) == 1 {
		out.file = fit[0]
	}
	return out, nil
}

// setupOfAttempt reads the plan of the open attempt name, and is nil unless it is the plan of a set-up whose files can be read.
func setupOfAttempt(fsys fsx.FS, name string) *files.Plan {
	if plan := sealingOfAttempt(fsys, name); plan != nil && plan.CardSetup != nil {
		return plan
	}
	return nil
}

// sealingOfAttempt is [setupOfAttempt] for a plan that seals a file of a card.
func sealingOfAttempt(fsys fsx.FS, name string) *files.Plan {
	f, err := readCloseFacts(fsys, name)
	if err != nil {
		return nil
	}
	if _, _, ok := sealingOf(f.plan); !ok {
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
	plan := sealingOfAttempt(fsys, name)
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
	if a := plan.CardAdoption; a != nil {
		return refused(ReasonHistory, "the file %s does not fit its name: it is damaged or was changed, and no record can list it, so close does not settle the attempt. "+
			"If the run said that it stopped at %s, the card was not changed: delete that file and close again. "+
			"If not, the card may have the PUK and the management key of that file: take the file from a copy of the bundle. "+
			"Without a good copy, move it out of the bundle, keep it and close; then, to give it up, write a higher admin_pin_generation than %d in want/cards/%s.yaml. "+
			"If you know neither the PUK nor the management key, only a reset of the PIV application with the maker's tool helps",
			jsonset.EscapeExact(found.unfit[0]), StepReadBack, a.Generation, jsonset.EscapeExact(a.Card))
	}
	return refused(ReasonHistory, "the file %s does not fit its name: it is damaged or was changed, and no record can list it, so close does not settle the attempt. "+
		"If the run said that it stopped at %s, the card was not changed: delete that file and close again. "+
		"If not, the card may have the PIN of that file: take the file from a copy of the bundle. "+
		"Without a good copy, move it out of the bundle, keep it and close; if the card then refuses its old Admin PIN and that file does not open, only a reset of the card helps: %s",
		jsonset.EscapeExact(found.unfit[0]), StepReadBack, resetWarning)
}

// restoreFirstWords are said before the confirmation when the sealed file is missing or damaged. A run changes a card only after it wrote, read back
// and opened the file, so such a file was removed or changed later. A run that stopped at the read back did not change the card.
const restoreFirstWords = "if the stopped run said that the sealed file stands, do not confirm: restore it from a copy of the bundle, then close; " +
	"but if it stopped at " + StepReadBack + ", or told you to delete that file, the card was not changed: confirm"

// setupLines are the lines of close for the stopped run of a set-up: what the closing record lists, and what the card holds.
func (f *closeFacts) setupLines() []string {
	s := f.plan.CardSetup
	lines := []string{fmt.Sprintf("the attempt is of the set-up of the card %s, serial %s, generation %d: a new Admin PIN", jsonset.EscapeExact(s.Card), jsonset.EscapeExact(s.Serial), s.Generation)}
	file := f.sealed.file
	if file == nil {
		return append(lines, "no sealed file of this set-up stands in sealed/cards/, so the closing record lists none",
			"the card has its old Admin PIN, unless a sealed file of this set-up was written and is lost: the card is changed only after that file stands",
			restoreFirstWords)
	}
	if s.Finishes != nil {
		lines = append(lines, "the stopped run was finishing an earlier set-up")
	}
	lines = append(lines, "the closing record lists the sealed file of this set-up:",
		fmt.Sprintf("  %s, digest %s", jsonset.EscapeExact(file.ref.Path), file.ref.SHA256),
		"the card may have its old Admin PIN, or the one in that file; if the stopped run said that the card refused both, it has another one")
	if file.damaged {
		lines = append(lines, "that file does not have the form of a sealed file: it is damaged, and ritueel cannot open it",
			"it is listed all the same, so that the history holds it", restoreFirstWords)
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

// rootCardLines are the lines of close for the stopped run of an adoption of a root card: what the closing record lists, and what the card holds.
func (f *closeFacts) rootCardLines() []string {
	a := f.plan.CardAdoption
	lines := []string{fmt.Sprintf("the attempt is of the adoption of the root card %s, serial %s, generation %d: a new PUK and a new management key",
		jsonset.EscapeExact(a.Card), jsonset.EscapeExact(a.Serial), a.Generation)}
	file := f.sealed.file
	if file == nil {
		return append(lines, "no sealed file of this adoption stands in sealed/cards/, so the closing record lists none",
			"the card has its old PUK and management key, unless a sealed file of this adoption was written and is lost",
			"the card is changed only after that file stands", restoreFirstWords)
	}
	if a.Finishes != nil {
		lines = append(lines, "the stopped run was finishing an earlier adoption")
	}
	lines = append(lines, "the closing record lists the sealed file of this adoption:",
		fmt.Sprintf("  %s, digest %s", jsonset.EscapeExact(file.ref.Path), file.ref.SHA256),
		"the card may have the old PUK and management key, or the new ones in that file, or one of each",
		"if the stopped run said that the card refused both the new value and the one given, it has another one",
		"OTP may be on or off")
	if file.damaged {
		lines = append(lines, "that file does not have the form of a sealed file: it is damaged, and ritueel cannot open it",
			"it is listed all the same, so that the history holds it", restoreFirstWords)
	}
	return lines
}

// rootCardWayOn says how to go on after the close of an adoption of a root card.
func (f *closeFacts) rootCardWayOn(way *closeWay) []string {
	const hands = "nothing is to be deleted or changed in the history by hand"
	a := f.plan.CardAdoption
	lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
	giveUp := "write a higher admin_pin_generation in want/cards/" + jsonset.EscapeExact(a.Card) + ".yaml to give the file up and seal new secrets"
	switch {
	case way == nil || !way.known:
		return append(lines, "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says; "+hands)
	case len(way.words) > 0:
		return append(lines, "ritueel apply cannot be run again in this bundle yet: "+strings.Join(way.words, "; ")+"; "+hands)
	case f.sealed.file == nil:
		return append(lines, "to adopt the card, run ritueel apply again in this bundle: it makes a new plan; "+hands)
	case f.sealed.file.damaged:
		return append(lines, "ritueel apply cannot finish the adoption with a damaged file: "+giveUp+"; "+hands)
	}
	return append(lines, "to finish the adoption, run ritueel apply again in this bundle",
		"you need the passphrase of the sealed file, and the PUK and the management key that the card had before the stopped run",
		"if the card refused both, you need the one that it has now",
		fmt.Sprintf("the card needs %d tries left of its PUK", a.Needs.PUKTries),
		"with fewer, one right use of the PUK that the card has, with the maker's tool (ykman), gives them back",
		"if you do not know which PUK the card has, send no PUK to it with another tool before the next run says how: a wrong one costs a try",
		"the next run tries the new PUK first; if it says that the card has too few tries left, do what it says",
		"if the file or its passphrase is lost, "+giveUp,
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
