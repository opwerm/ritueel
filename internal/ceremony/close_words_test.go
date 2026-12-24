package ceremony

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// The stop words name the command that settles an open attempt only where it will not refuse, and say that closing is not built where a root file
// or a trust set may stand.
func TestTheStopWordsNameTheCommandThatClosesTheAttemptOnlyWhereItWillNotRefuse(t *testing.T) {
	const cmd = `ritueel close 20261120T100000Z-apply --reason "<why>"`
	for name, mode := range map[string]goMode{"open": goOpen, "record maybe": goRecordMaybe, "attempt maybe": goAttemptMaybe} {
		got := goOn(mode, true, "20261120T100000Z-apply", false)
		if !strings.Contains(got, cmd) || strings.Contains(got, "not built") || !strings.Contains(got, "the same plan is never run again") ||
			!strings.Contains(got, "once the attempt is closed, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan") || strings.Contains(got, "new bundle") {
			t.Errorf("%s: %s", name, got)
		}
		stands := goOn(mode, true, "20261120T100000Z-apply", true)
		if strings.Contains(stands, "ritueel close 2") || !strings.Contains(stands, "closing an attempt after which one stands is not built yet, so ritueel close refuses it if one stands") ||
			!strings.Contains(stands, "a root file or a trust set may stand from this ceremony") ||
			!strings.Contains(stands, "make a new bundle with the same wanted files and use a fresh key directory") || strings.Contains(stands, "apply again in this bundle") || strings.Contains(stands, "delete") && !strings.Contains(stands, "nothing is to be deleted") {
			t.Errorf("%s, with a set that may stand: %s", name, stands)
		}
	}
	for _, mode := range []goMode{goRecorded, goNoAttempt, goNoPlan} {
		if got := goOn(mode, false, "x", false); strings.Contains(got, "not built") || strings.Contains(got, "ritueel close") {
			t.Errorf("%d: %s", mode, got)
		}
	}
	if got := goOn(goOpen, false, "a\x1b[31m b", false); strings.Contains(got, "\x1b") {
		t.Errorf("the name is not escaped: %q", got)
	}
	// the steps that may leave a set standing are those that write it, before the record; the run of an adoption knows whether it tried to write them
	for name, c := range map[string]struct {
		step string
		ad   *adoptProgress
		want bool
	}{
		"folders only":    {StepArtifacts, &adoptProgress{tried: map[string]bool{"folders": true}}, false},
		"root.json tried": {StepArtifacts, &adoptProgress{tried: map[string]bool{"folders": true, "root.json": true}}, true},
		"the set tried":   {StepArtifacts, &adoptProgress{tried: map[string]bool{"set": true}}, true},
		"no progress":     {StepArtifacts, nil, true},
		"the record":      {StepRecord, &adoptProgress{}, true},
		"the transcript":  {StepTranscript, &adoptProgress{}, false},
	} {
		if adoptSetMayStand(c.step, c.ad) != c.want {
			t.Errorf("%s: adoptSetMayStand = %v", name, !c.want)
		}
	}
	for step, want := range map[string]bool{StepArtifacts: true, StepRecord: true, StepJournals: false, StepTranscript: false, StepAttempt: false, StepCheck: false} {
		if setMayStand(step) != want {
			t.Errorf("setMayStand(%s) = %v", step, !want)
		}
	}
}

// The closing folder has one name for every close of an attempt, and a ceremony folder with no time in its name has none.
func TestTheClosingFolderHasOneNameForEveryCloseOfAnAttempt(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	if got, ok := closingName("20261120T100000Z-apply", digest); !ok || got != "20261120T100000Z-close-abababab" {
		t.Errorf("%s %v", got, ok)
	}
	for _, bad := range []string{"odd", "notatime-apply", "-apply", "20261320T100000Z-apply", ""} {
		if got, ok := closingName(bad, digest); ok || got != "" {
			t.Errorf("%q has the closing name %q", bad, got)
		}
	}
}

// What a write of the closing folder that failed says, by what the error knows.
func TestTheWordsOfAFailedWriteOfTheClosingFolderSayOnlyWhatIsKnown(t *testing.T) {
	boom := errors.New("boom")
	after := writeFailureWords(&fsx.Error{Step: fsx.StepSyncDir, Path: "history", Err: boom}, "20261120T100000Z-close-abababab")
	before := writeFailureWords(&fsx.Error{Step: fsx.StepSyncDir, Path: "history/.rt-x", Err: boom}, "x")
	rename := writeFailureWords(&fsx.Error{Step: fsx.StepRename, Path: "history/x", Err: boom}, "x")
	unknown := writeFailureWords(boom, "20261120T100000Z-close-abababab")
	if !strings.HasPrefix(after, "the closing record was written and the attempt is settled") || strings.Contains(after, "no closing record was written") {
		t.Errorf("after the rename: %s", after)
	}
	if before != tempWords || rename != tempWords {
		t.Errorf("before the rename: %q %q", before, rename)
	}
	if !strings.HasPrefix(unknown, "the closing record may or may not have been written; ritueel check history says whether history/20261120T100000Z-close-abababab stands; a temporary folder may also stand in history/, which every reader skips; if no record stands, the same close can be run again") {
		t.Errorf("unknown: %s", unknown)
	}
}
