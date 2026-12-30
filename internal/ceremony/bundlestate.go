package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// The reason codes of a personal bundle that apply refuses by what its history and its files say (exit code 3), beside
// [ReasonUnfinishedCeremony].
const (
	// ReasonKeyState is a bundle that holds a completed adoption whose files of the key do not agree with its record.
	ReasonKeyState = "key-state"
	// ReasonCeremonyKind is a bundle that holds a ceremony record that is neither the adoption of a key nor a change of that key (its user IDs,
	// or subkeys bound under it), a change with no adoption, or two adoptions.
	ReasonCeremonyKind = "ceremony-kind"
	// ReasonFilesStand is a bundle that holds no completed adoption and in which a file stands under roots/ or trust/ that no record lists.
	ReasonFilesStand = "files-stand"
)

// The words of the refusals of [judgeBundle].
const (
	adoptedAlreadyWords = "the bundle holds a completed adoption already, so the adoption of a key is not run against it; nothing was written"
	ceremonyKindWords   = "the bundle holds a ceremony record that is not the adoption of a key or a change of that key"
	// a person who had no key before (record 0027)
	bornBundleWords   = "the bundle started with the birth of its main keys and no earlier key, so no key is adopted into it; nothing was written"
	stoppedBirthWords = "a stopped birth of main keys left files in this bundle, and the trust set of an adoption has the first number: adopt your key in a new bundle"
	replacesOneWords  = "the published key says replaces: " + wanted.ReplacesNone + ", and this bundle holds an adopted key: list that key with role: adopted and its fingerprint, and write its label in replaces and the day of the overlap in overlap_until"
)

// noEarlierKey reports whether the root file says that the person had no key before.
func noEarlierKey(r *wanted.Root) bool {
	return slices.ContainsFunc(r.Keys(), func(k wanted.Key) bool { return k.First })
}

// refuseNoEarlierKey refuses, in a bundle that holds an adopted key, a root file that says that the person had no key before.
func refuseNoEarlierKey(rf rootFiles) error {
	for _, r := range rf.roots {
		if noEarlierKey(r) {
			return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: r.File.Path, Msg: replacesOneWords})
		}
	}
	return nil
}

// What stands in the way of a new apply in a bundle whose open attempt is closed, in fixed words.
const (
	wayOtherOpen = "another attempt is open in this bundle, and it must be closed too"
	wayOtherKind = "the bundle holds a ceremony record that is not the adoption of a key or a change of that key"
	wayFiles     = "a file stands under roots/ or trust/ that no ceremony record lists"
)

// factsError is the error of a read of the facts of the history that failed: a history that is over what this version reads is a refusal with its own
// reason, and any other fault is a failure of the read.
func factsError(err error) error {
	if errors.Is(err, personalstate.ErrTooManyApplies) {
		return refused(ReasonHistoryTooLong, "%s", personalstate.HistoryTooLongWords)
	}
	return fmt.Errorf("the history of the bundle could not be read, and nothing was written: %w", err)
}

// inTheWay says what would stand in the way of an apply in this bundle once the attempt closing is closed, from the facts of the bundle as it is: another
// open attempt, a completed adoption or a record of another kind, and, in a bundle with no completed apply, a file under roots/ or trust/ that no record lists. known is false when the facts
// could not be read, and then nothing is said to be so. An empty list with known true means that apply can be run again: the bundle is then in the first
// state or the state of one that holds closing records only.
func inTheWay(fsys fsx.FS, st *history.State, closing string) (words []string, known bool) {
	facts, err := personalstate.ReadFacts(fsys, st)
	if err != nil {
		return nil, false
	}
	for _, name := range st.Unfinished {
		if name != closing {
			words = append(words, wayOtherOpen)
			break
		}
	}
	if facts.NotJudged() {
		words = append(words, wayOtherKind)
	}
	// the unlisted-file question is asked of a bundle that holds no completed apply, as [judgeBundle] asks it: for a bundle that holds one, the record lists
	// the files of the key, and what stands there that it does not list is the reader's question (the state of the key), not a thing that stands in the way
	if facts.CompletedApplies > 0 {
		return words, true
	}
	path, err := facts.UnlistedFile(fsys, birthLeftBy(fsys, st, closing)...)
	if err != nil {
		return nil, false
	}
	if path != "" {
		words = append(words, wayFiles)
	}
	return words, true
}

// birthLeftBy are the files that the closing record of the open attempt will list, when it is a birth of main keys, and nil for every other one or
// when that cannot be told.
func birthLeftBy(fsys fsx.FS, st *history.State, name string) []files.FileRef {
	f, err := readCloseFacts(fsys, name)
	if err != nil || f.plan.MainKeyBirth == nil {
		return nil
	}
	left, err := standingBirth(fsys, st, f.plan)
	if err != nil {
		return nil
	}
	return left.files
}

// maxOpenLooked is the most open attempts whose files [openRefusal] looks at, to say whether a root file or a trust set stands from the
// stopped run: with more open attempts it says only what is true of all.
const maxOpenLooked = 8

// judgeBundle is the judgement of the state of a personal bundle for an apply, from the facts of its history (the caller made them from the
// one inspection) and, where the history is not enough, its files. The order of the refusals is the one of the phases:
//
//  1. first, and 2. closed-only: no completed apply. No file may stand under roots/ or trust/ that no record lists ([ReasonFilesStand]); an
//     empty folder roots/<label>/ may, since a close can leave one. The adoption may be planned.
//  3. open: [ReasonUnfinishedCeremony], which the caller refuses before it asks for the facts; it is refused here too.
//  4. to 6. adopted: the files of the key must agree with the record ([ReasonKeyState], and a fault of a read is a failure); then the
//     adoption of a key is refused as not built (exit code 1, [ErrNotBuilt]): a bundle that holds its adoption is applied to by a change of that key,
//     which [bundleState] judges and the run of a change takes.
//  7. born: a bundle that started with no earlier key adopts none.
//  8. a ceremony record of another kind: [ReasonCeremonyKind].
//
// It writes nothing, and it never walks the history again.
func judgeBundle(fsys fsx.FS, insp *history.Inspection, facts *personalstate.Facts) (personalstate.Phase, error) {
	phase, _, err := bundleState(fsys, insp, facts)
	switch {
	case err != nil:
		return phase, err
	case phase.Adopted():
		return phase, fmt.Errorf("%w: %s", ErrNotBuilt, adoptedAlreadyWords)
	case phase.HoldsKey():
		return phase, fmt.Errorf("%w: %s", ErrNotBuilt, bornBundleWords)
	}
	return phase, refuseStoppedBirth(fsys, facts)
}

// refuseStoppedBirth refuses the adoption of a key in a bundle in which a stopped birth of main keys left files, closed or not. Only a person who
// first said that there was no key before can come to it (record 0027).
func refuseStoppedBirth(fsys fsx.FS, facts *personalstate.Facts) error {
	if len(facts.ClosedBirths) == 0 {
		return nil
	}
	path, err := personalstate.FilesStand(fsys)
	if err != nil {
		return fmt.Errorf("%w, and nothing was written", err)
	}
	if path == "" {
		return nil
	}
	return refused(ReasonFilesStand, "%s stands: %s", jsonset.EscapeExact(path), stoppedBirthWords)
}

// bundleState is the judgement of [judgeBundle] up to the point where the phases that hold an adoption part ways: for a bundle that holds one completed
// adoption, with or without later closed attempts, whose files of the key agree with its record, it returns the verified state of the key and no error,
// and the caller says what is built for it: a run refuses it as not built, and the plan of a change of the key is made from it. A bundle that started
// with the birth of its main keys and no earlier key is read in the same way. Every other phase is refused as [judgeBundle] says.
func bundleState(fsys fsx.FS, insp *history.Inspection, facts *personalstate.Facts) (personalstate.Phase, *personalstate.State, error) {
	if insp == nil || insp.State == nil || facts == nil {
		return 0, nil, errors.New("the history gave no state, and nothing was written")
	}
	phase := facts.Phase()
	switch phase {
	case personalstate.PhaseOpen:
		return phase, nil, refuseWhileOpenPersonal(fsys, insp.State)
	case personalstate.PhaseOtherKind:
		return phase, nil, refused(ReasonCeremonyKind, "%s", ceremonyKindWords)
	case personalstate.PhaseAdopted, personalstate.PhaseChanged, personalstate.PhaseAdoptedClosed, personalstate.PhaseBorn:
		// a bundle that holds changes of the key after its adoption is judged by its newest trust set
		st, err := judgeKeyFiles(fsys, insp, facts)
		return phase, st, err
	}
	if err := refuseFilesStand(fsys, facts); err != nil {
		return phase, nil, err
	}
	return phase, nil, nil
}

// judgeKeyFiles holds the files of an adopted key, or of the main keys of a person who had none before, to the record: the root files and the
// personal trust set. A bundle whose files do not agree is refused ([ReasonKeyState]); a read that failed is a failure of the run.
func judgeKeyFiles(fsys fsx.FS, insp *history.Inspection, facts *personalstate.Facts) (*personalstate.State, error) {
	st, err := personalstate.ReadFromFacts(fsys, insp, facts)
	if err == nil {
		return st, nil
	}
	whose, holds := "the adopted key", "a completed adoption, and the files of its key"
	if facts.FirstBirths > 0 {
		whose, holds = "the main keys", "the birth of its main keys, and their files"
	}
	var pe *personalstate.Error
	if !errors.As(err, &pe) {
		return nil, fmt.Errorf("the files of %s could not be read, and nothing was written: %w", whose, err)
	}
	if pe.ReadFault {
		return nil, fmt.Errorf("the files of %s could not be read, and nothing was written: %w", whose, errors.Unwrap(pe))
	}
	return nil, refused(ReasonKeyState, "the bundle holds %s are not what the record says: %s", holds, jsonset.Escape(pe.Reason))
}

// refuseFilesStand refuses a bundle in which a file stands under roots/ or trust/ that no record lists: see [personalstate.Facts.UnlistedFile]. It is
// asked of a bundle with no completed apply.
func refuseFilesStand(fsys fsx.FS, facts *personalstate.Facts) error {
	path, err := facts.UnlistedFile(fsys)
	if err != nil {
		return fmt.Errorf("%w, and nothing was written", err)
	}
	if path == "" {
		return nil
	}
	return refused(ReasonFilesStand, "%s stands and no record lists it, so the bundle is not one that adopts a key; ritueel check history says what stands", jsonset.EscapeExact(path))
}

// refuseWhileOpenPersonal is [refuseWhileOpen] for a personal bundle, which says more: where no root file and no trust set stands from the
// stopped runs, the way on is to close the attempt and apply again in this bundle; where one stands, ritueel close cannot settle that attempt
// yet, so nothing can be applied to the bundle; and where that cannot be told, the words are the ones that hold in every case.
func refuseWhileOpenPersonal(fsys fsx.FS, st *history.State) error {
	err := refuseWhileOpen(st)
	var ref *RefusedError
	if !errors.As(err, &ref) {
		return err
	}
	text := openFoldersText(st)
	looked, unknown, standingNames := 0, false, []string{}
	for _, name := range st.Unfinished {
		if looked == maxOpenLooked {
			break
		}
		looked++
		switch standsFrom(fsys, st, name) {
		case standsYes:
			standingNames = append(standingNames, "history/"+jsonset.EscapeExact(name))
		case standsUnknown:
			unknown = true
		}
	}
	switch {
	case len(standingNames) > 0:
		return &RefusedError{
			Reasons: []string{ReasonUnfinishedCeremony},
			Msg:     "an attempt is open in " + text + ": the folder holds an attempt and no ceremony record, and a root file or a trust set stands from the stopped run of " + strings.Join(standingNames, ", ") + ", so ritueel close cannot settle it yet and nothing can be applied to this bundle; nothing was written",
		}
	case !unknown && looked == len(st.Unfinished):
		// the promise is made only when the facts make it true: this is the only open attempt, nothing is completed, and nothing stands
		way := "; after the close, apply can be run again in this bundle"
		if words, known := inTheWay(fsys, st, st.Unfinished[0]); !known {
			way = ""
		} else if len(words) > 0 {
			way = "; after the close, apply still cannot be run in this bundle: " + strings.Join(words, "; ")
		}
		holds := "the folder holds an attempt and no ceremony record"
		if cards := openSetUpCards(fsys, st.Unfinished); cards != "" {
			holds = "the set-up of the card " + cards + " was started and no ceremony record settles it"
		}
		return &RefusedError{
			Reasons: []string{ReasonUnfinishedCeremony},
			Msg:     "an attempt is open in " + text + ": " + holds + ", so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder" + way + "; nothing was written",
		}
	}
	// what could not be told is said as the generic words say it, but a change that left a trust set is closed all the same: its closing record lists the files
	const generic = "unless a root file or a trust set stands from the stopped run: closing that case is not built yet, and ritueel close refuses it"
	const personal = "unless a root file or a trust set stands from the stopped run of an adoption: closing that case is not built yet, and ritueel close refuses it (a change of the adopted key that left a trust set is closed all the same: the closing record lists its files)"
	return &RefusedError{Reasons: slices.Clone(ref.Reasons), Msg: strings.Replace(ref.Msg, generic, personal, 1)}
}

// openSetUpCards names the cards of the open attempts when every one of them is the set-up of a card, and is "" otherwise.
func openSetUpCards(fsys fsx.FS, names []string) string {
	var cards []string
	for _, name := range names {
		plan := setupOfAttempt(fsys, name)
		if plan == nil {
			return ""
		}
		if card := jsonset.EscapeExact(plan.CardSetup.Card); !slices.Contains(cards, card) {
			cards = append(cards, card)
		}
	}
	return strings.Join(cards, ", ")
}

// What is known of the files that the stopped run of an open attempt left.
type standing uint8

const (
	standsNot standing = iota
	standsYes
	standsUnknown
)

// standsFrom says whether the stopped run of an open attempt left a root file or a trust set standing, which is what ritueel close refuses
// ([ReasonSetStands]). An attempt that cannot be read, or a folder that cannot be listed, is unknown: close may refuse it for another reason, and
// the words say only what holds in every case.
func standsFrom(fsys fsx.FS, st *history.State, name string) standing {
	f, err := readCloseFacts(fsys, name)
	if err != nil {
		return standsUnknown
	}
	err = setStands(fsys, st, f)
	if err == nil {
		return standsNot
	}
	var ref *RefusedError
	if errors.As(err, &ref) && slices.Contains(ref.Reasons, ReasonSetStands) {
		return standsYes
	}
	return standsUnknown
}
