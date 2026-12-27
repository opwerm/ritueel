package ceremony

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

func planOf(last string, base int64) *PlanOut {
	return &PlanOut{Plan: &files.Plan{LastRecordSHA256: last, BaseSequence: base}}
}

// One function judges the plan of every kind: stale when its last record is not the end of the chain, or its base sequence is not the newest trust
// sequence.
func TestCheckStaleJudgesTheLastRecordAndTheBaseSequenceOfEveryPlan(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for name, c := range map[string]struct {
		plan  *PlanOut
		st    *history.State
		newer int64
		stale string // a part of the words, "" for a plan that is not stale
	}{
		"no last, no record":                 {planOf("", 0), &history.State{}, 0, ""},
		"no last, a record":                  {planOf("", 0), &history.State{Records: 1, End: a}, 0, "a bundle with no ceremony record, and the bundle holds one now"},
		"a last, and it is the end":          {planOf(a, 0), &history.State{Records: 1, End: a}, 0, ""},
		"a last, and a record came after":    {planOf(a, 0), &history.State{Records: 2, End: b}, 0, "is not the end of the history now"},
		"a last, and no record":              {planOf(a, 0), &history.State{}, 0, "is not the end of the history now"},
		"no base, and a trust set":           {planOf("", 0), &history.State{Records: 1, End: a, Newest: &history.SetInfo{Number: 1}}, 1, "a bundle with no trust set, and the bundle holds one now"},
		"a base that is the newest":          {planOf(a, 2), &history.State{Records: 3, End: a}, 2, ""},
		"a base that is not the newest":      {planOf(a, 2), &history.State{Records: 3, End: a}, 3, "the trust set of sequence 2"},
		"no base, a personal record":         {planOf("", 0), &history.State{Records: 1, End: a}, 1, "a bundle with no ceremony record, and the bundle holds one now"},
		"the last is right, the base is not": {planOf(a, 1), &history.State{Records: 1, End: a}, 0, "the trust set of sequence 1"},
	} {
		err := checkStale(c.plan, c.st, c.newer)
		var ref *RefusedError
		switch {
		case c.stale == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.stale != "" && (!errors.As(err, &ref) || !slices.Equal(ref.Reasons, []string{ReasonPlanStale}) || !strings.Contains(ref.Msg, c.stale) || !strings.HasSuffix(ref.Msg, "; nothing was written")):
			t.Errorf("%s: %v, want plan-stale with %q", name, err, c.stale)
		}
	}
}

// A bundle that is not personal keeps its words, byte for byte, and a company plan has no last record and no base: the first apply of a company bundle
// is judged as it was.
func TestTheWordsOfABundleThatIsNotPersonalAreUnchanged(t *testing.T) {
	st := &history.State{Unfinished: []string{"20261120T100000Z-apply"}}
	err := refuseWhileOpen(st)
	var ref *RefusedError
	const open = "an attempt is open in history/20261120T100000Z-apply: the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder, unless a root file or a trust set stands from the stopped run: closing that case is not built yet, and ritueel close refuses it; nothing was written"
	if !errors.As(err, &ref) || ref.Msg != open || !slices.Equal(ref.Reasons, []string{ReasonUnfinishedCeremony}) {
		t.Errorf("the open attempt: %v", err)
	}
	for name, c := range map[string]struct {
		st   *history.State
		want string
	}{
		"a record":    {&history.State{Records: 1}, "this version makes the first apply only: the bundle has a ceremony record; the later applies are not built yet, and nothing was written"},
		"a trust set": {&history.State{Newest: &history.SetInfo{Number: 1}}, "this version makes the first apply only: the bundle has a trust set; the later applies are not built yet, and nothing was written"},
	} {
		err := refuseCompanyNotFirst(nil, c.st)
		if !errors.Is(err, ErrNotFirst) || err.Error() != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := wayOn(false, nil); !slices.Equal(got, []string{
		"the plan of this ceremony is never run again, and ritueel apply refuses it",
		"to try again, make a new bundle with the same wanted files and use a fresh key directory; nothing is to be deleted or changed in the history by hand",
	}) {
		t.Errorf("the way on after the close of a plan that is not an adoption: %q", got)
	}
	// the way on after the close of an adoption says apply again, in this bundle, with a fresh key directory, and the stopped key directory
	on := strings.Join(wayOn(true, &closeWay{known: true}), "\n")
	for _, want := range []string{"run ritueel apply again in this bundle with a fresh key directory: it makes a new plan", "revocation files that no record lists", "not to be used as the copy for the restore check"} {
		if !strings.Contains(on, want) {
			t.Errorf("the way on after the close of an adoption lacks %q:\n%s", want, on)
		}
	}
	if strings.Contains(on, "new bundle") {
		t.Errorf("the way on after the close of an adoption sends the person to a new bundle:\n%s", on)
	}
}

// An attempt whose plan cannot be read has no kind, so the words promise neither that close settles it nor that it refuses it.
func TestAnOpenAttemptOfNoKnownKindIsSaidWithCare(t *testing.T) {
	dir, err := fsx.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	err = refuseWhileOpenBundle(dir.FS, &history.State{Unfinished: []string{"20261120T100000Z-apply"}})
	var ref *RefusedError
	const want = "an attempt is open in history/20261120T100000Z-apply: the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close, the name of that folder and --reason; where ritueel close cannot settle it, it says why and writes no record; nothing was written"
	if !errors.As(err, &ref) || ref.Msg != want || !slices.Equal(ref.Reasons, []string{ReasonUnfinishedCeremony}) {
		t.Errorf("%v", err)
	}
}

func TestACompanyPlanIsBoundToNoRecordAndNoTrustSet(t *testing.T) {
	// the first apply of a company bundle: nothing stands, so the plan is not stale; a set or a record makes it stale, as before
	if err := checkStale(planOf("", 0), &history.State{}, companySequence(&history.State{})); err != nil {
		t.Errorf("an empty bundle: %v", err)
	}
	withSet := &history.State{Records: 1, End: strings.Repeat("a", 64), Newest: &history.SetInfo{Number: 1}, Lists: []history.RootList{{}}}
	err := checkStale(planOf("", 0), withSet, companySequence(withSet))
	var ref *RefusedError
	if !errors.As(err, &ref) || ref.Msg != "the plan was made against a bundle with no trust set, and the bundle holds one now; nothing was written" {
		t.Errorf("a set: %v", err)
	}
}
