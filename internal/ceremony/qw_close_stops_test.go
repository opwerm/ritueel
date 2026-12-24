package ceremony_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// A. Close at every stop that the kits of the whole run of an adoption reach: the bundle comes from a run that really stopped there.

// qwDecode is a JSON object of the output of a command.
func qwDecode(t testing.TB, text string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("not a JSON object: %v\n%s", err, text)
	}
	return m
}

// qwFirstWord is the first line of a text.
func qwStatusLine(text, prefix string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

var qwRxSigCounts = regexp.MustCompile(`(?m)^the journal of signatures lists (\d+) signatures?(?:: (.*))?$`)
var qwRxBirthCount = regexp.MustCompile(`(?m)^the journal of births lists (\d+) keys?$`)

// qwKindCounts reads the lines of a journal of signatures and counts them by kind.
func qwKindCounts(t testing.TB, lines []string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, l := range lines {
		var o struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal([]byte(l), &o); err != nil {
			t.Fatalf("a journal line: %v", err)
		}
		out[o.Kind]++
	}
	return out
}

// qwWantCounts is the text of the counts of the journals, as the command prints them.
func qwWantCounts(t testing.TB, bundle, name string) (births int, sigs int, kinds string, birthsCut, signsCut bool) {
	t.Helper()
	b, bp := qwJournal(t, bundle, name, "births.jsonl")
	s, sp := qwJournal(t, bundle, name, "signatures.jsonl")
	counts := qwKindCounts(t, s)
	var names []string
	for k := range counts {
		names = append(names, k)
	}
	sort.Strings(names)
	var parts []string
	for _, k := range names {
		parts = append(parts, fmt.Sprintf("%d of the kind %s", counts[k], k))
	}
	return len(b), len(s), strings.Join(parts, ", "), bp != "", sp != ""
}

// qwCheckClosing holds one successful close to everything that is true of it, and returns the folder of the closing record.
func qwCheckClosing(t *testing.T, s *qwStop, w *qwWorld, before []string, res qwOut, asJSON bool) string {
	t.Helper()
	bundle := w.bundle()
	closings := qwClosings(t, bundle)
	if len(closings) != 1 {
		t.Fatalf("the closing folders: %v", closings)
	}
	folder := closings[0]
	after := w.list()
	added := qwAdded(before, after)
	wantAdded := []string{"run/ca/history/" + folder, "run/ca/history/" + folder + "/record.json", "run/ca/history/" + folder + "/transcript.txt"}
	if !slices.Equal(added, wantAdded) {
		t.Errorf("the close added %v, want %v", added, wantAdded)
	}
	// nothing that was there changed, but the folder history itself (its modification time)
	for _, l := range before {
		if strings.HasPrefix(l, "run/ca/history ") {
			continue
		}
		if !slices.Contains(after, l) {
			t.Errorf("the close changed %q", l)
		}
	}
	// the files of the ceremony folder are untouched byte for byte: they were in the listing before, so they are in it after
	attemptBytes := qwRead(t, filepath.Join(bundle, "history", s.name, "attempt.json"))
	rec := qwRead(t, filepath.Join(bundle, "history", folder, "record.json"))
	transcript := qwRead(t, filepath.Join(bundle, "history", folder, "transcript.txt"))
	r, err := files.ReadRecord(rec)
	if err != nil {
		t.Fatalf("the record does not read: %v", err)
	}
	if canon, err := r.Canonical(); err != nil || string(canon) != string(rec) {
		t.Errorf("the record is not canonical: %v\n%s", err, rec)
	}
	m := qwDecode(t, string(rec))
	attemptSum := files.Digest(attemptBytes)
	if r.Command != "close" || r.Outcome != "closed" || r.Ceremony != folder || r.Closes == nil || r.Closes.Ceremony != s.name ||
		r.Closes.AttemptSHA256 != attemptSum || r.TranscriptSHA256 != files.Digest(transcript) || len(r.Artifacts) != 0 ||
		r.RanOn != "workstation" || r.Version != 1 {
		t.Errorf("the record: %+v", r)
	}
	for _, absent := range []string{"root", "plan_sha256", "attempt_sha256", "births_sha256", "signatures_sha256", "prev_record_sha256", "started_at"} {
		if _, has := m[absent]; has {
			t.Errorf("the closing record has the member %s", absent)
		}
	}
	if a, ok := m["artifacts"].([]any); !ok || len(a) != 0 {
		t.Errorf("artifacts: %v", m["artifacts"])
	}
	if want := qwClosingName(s.name, attemptSum); folder != want {
		t.Errorf("the closing folder is %q, want %q", folder, want)
	}
	if r.FinishedAt != qwNow.UTC().Format("2006-01-02T15:04:05Z") || r.Confirmation == nil || r.Confirmation.At != r.FinishedAt || r.Confirmation.By != "flag" {
		t.Errorf("the time of the close and how it was confirmed: %q, %+v", r.FinishedAt, r.Confirmation)
	}
	// the transcript holds every journal line, byte for byte
	for _, file := range []string{"births.jsonl", "signatures.jsonl"} {
		lines, _ := qwJournal(t, bundle, s.name, file)
		for _, l := range lines {
			if !strings.Contains(string(transcript), "  "+l+"\n") {
				t.Errorf("the transcript lacks the line of %s: %s", file, l)
			}
		}
	}
	// what is printed equals what the journals hold
	births, sigs, kinds, bcut, scut := qwWantCounts(t, bundle, s.name)
	text := res.stderr
	if m := qwRxBirthCount.FindStringSubmatch(text); m == nil || m[1] != strconv.Itoa(births) {
		t.Errorf("the count of births: %v, the journal holds %d", m, births)
	}
	m2 := qwRxSigCounts.FindStringSubmatch(text)
	if m2 == nil || m2[1] != strconv.Itoa(sigs) || m2[2] != kinds {
		t.Errorf("the count of signatures: %q, the journal holds %d (%s)", m2, sigs, kinds)
	}
	if got := strings.Contains(text, "the last line of the journal of births was cut and is not counted\n"); got != bcut {
		t.Errorf("the cut line of births is said: %v, it is there: %v", got, bcut)
	}
	if got := strings.Contains(text, "the last line of the journal of signatures was cut and is not counted\n"); got != scut {
		t.Errorf("the cut line of signatures is said: %v, it is there: %v", got, scut)
	}
	if got := strings.Contains(text, "may have an encrypted revocation file"); got != (strings.Contains(kinds, "primary-revocation")) {
		t.Errorf("the words of the revocation files are said: %v, primary revocations: %v", got, strings.Contains(kinds, "primary-revocation"))
	}
	// the end line of the history is the one that check history prints
	chk := qwCLI(t, qwCall{}, "--dir", bundle, "check", "history")
	if chk.code != cli.ExitOK {
		t.Errorf("check history after the close: (%d) %s %s", chk.code, chk.stdout, chk.stderr)
	}
	if asJSON {
		if strings.Count(res.stdout, "\n") != 1 || !strings.HasSuffix(res.stdout, "}\n") {
			t.Errorf("standard output of --output json is not one object: %q", res.stdout)
		}
	} else if res.stdout != chk.stdout {
		t.Errorf("the line of the history: %q, check history prints %q", res.stdout, chk.stdout)
	}
	return folder
}

func TestQwCloseSettlesTheAttemptOfEveryStopOfAnAdoptionOrRefusesWithNothingWritten(t *testing.T) {
	qwCloseAtEachStop(t, qwAllStops(t), "[plan-stale]")
}

// qwCloseAtEachStop closes the attempt of every stop, or sees the refusal that it must be, and holds each to what is true of it. again is the
// reason with which the same plan run again is refused.
func qwCloseAtEachStop(t *testing.T, stops []*qwStop, again string) {
	kinds := map[string]int{}
	for _, s := range stops {
		kinds[qwKind(s)]++
	}
	t.Logf("the stops by kind: %v", kinds)
	for _, k := range []string{"no attempt", "open, signatures", "set stands", "record stands"} {
		if kinds[k] == 0 {
			t.Fatalf("the kit reached no stop of the kind %q", k)
		}
	}
	for i, s := range stops {
		t.Run(fmt.Sprintf("%02d %s", i, s.what), func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			bundle := w.bundle()
			before := w.list()
			status := qwCLI(t, qwCall{}, "--dir", bundle, "status")
			qwSame(t, "status", before, w.list())
			wantCritical := s.attempt
			// status is built for a personal bundle, and refuses a bundle whose roots stand: it says so and judges nothing
			statusRefused := status.code == cli.ExitRefused && strings.Contains(status.stderr, "status is built for a personal bundle only")
			if got := status.code == cli.ExitCritical && strings.Contains(status.stdout, "critical: attempt "+s.name+": "); got != wantCritical && !statusRefused {
				t.Errorf("status of the stopped bundle: (%d) critical attempt line %v, attempt open %v\n%s", status.code, got, wantCritical, status.stdout)
			}
			res := qwClose(t, w.root, s.name, s.plan, "the stick was lost", "--output", "json")
			obj := qwDecode(t, res.stdout)
			reasons := fmt.Sprint(obj["reasons"])
			refuse := func(want string) {
				t.Helper()
				if res.code != cli.ExitRefused || reasons != "["+want+"]" {
					t.Errorf("close: (%d) %s, want a refusal %s\n%s", res.code, reasons, want, res.stderr)
				}
				qwSame(t, "a refusal", before, w.list())
			}
			switch {
			case s.disk.record:
				refuse("already-resolved")
			case !s.disk.attempt:
				refuse("no-attempt")
			case s.set:
				refuse("set-stands")
				again := qwCLI(t, qwCall{}, "--dir", bundle, "status")
				if again.code != status.code || again.stdout != status.stdout || again.stderr != status.stderr {
					t.Errorf("status after a refused close: (%d) %s", again.code, again.stdout)
				}
			default:
				qwCheckAClose(t, s, w, before, res, obj, again)
			}
		})
	}
}

// qwCheckAClose holds a close that succeeded, in the form of --output json, to what is true of it, and then runs the other form on another copy.
func qwCheckAClose(t *testing.T, s *qwStop, w *qwWorld, before []string, res qwOut, obj map[string]any, again string) {
	t.Helper()
	bundle := w.bundle()
	if res.code != cli.ExitOK {
		t.Fatalf("close: (%d) %s\n%s", res.code, res.stdout, res.stderr)
	}
	folder := qwCheckClosing(t, s, w, before, res, true)
	attempt := files.Digest(qwRead(t, filepath.Join(bundle, "history", s.name, "attempt.json")))
	recBytes := qwRead(t, filepath.Join(bundle, "history", folder, "record.json"))
	wantObj := map[string]any{
		"output": float64(1), "command": "close", "exit_code": float64(0), "outcome": "done", "warnings": []any{}, "ceremony": folder,
		"record": map[string]any{"path": "history/" + folder + "/record.json", "sha256": files.Digest(recBytes)},
		"closes": map[string]any{"ceremony": s.name, "attempt_sha256": attempt},
	}
	if fmt.Sprint(obj) != fmt.Sprint(wantObj) {
		t.Errorf("the object:\n%v\nwant\n%v", obj, wantObj)
	}
	// afterwards: status shows no critical attempt and one closed line
	st := qwCLI(t, qwCall{}, "--dir", bundle, "status")
	if st.code == cli.ExitCritical || strings.Contains(st.stdout, "critical") || qwStatusLine(st.stdout, "closed attempt: "+s.name+", reason: the stick was lost") == "" {
		t.Errorf("status after the close: (%d)\n%s", st.code, st.stdout)
	}
	// the same plan run again is refused as stale, and a second close says that the attempt is settled; nothing is written
	settled := w.list()
	if err := qwApplyAgain(t, s, w); err == nil {
		t.Errorf("the same plan was run again")
	} else {
		var r *ceremony.RefusedError
		if qwAs(err, &r) {
			if fmt.Sprint(r.Reasons) != again {
				t.Errorf("the same plan run again: %v", err)
			}
		} else if !strings.Contains(err.Error(), again) {
			t.Errorf("the same plan run again: %v", err)
		}
	}
	qwSame(t, "the same plan run again", settled, w.list())
	second := qwClose(t, w.root, s.name, s.plan, "again", "--output", "json")
	if o := qwDecode(t, second.stdout); second.code != cli.ExitRefused || fmt.Sprint(o["reasons"]) != "[already-resolved]" {
		t.Errorf("a second close: (%d) %s", second.code, second.stderr)
	}
	qwSame(t, "a second close", settled, w.list())
	// the same close on another copy, as text, with the key directory and the exported file made unreadable: close opens neither
	w2 := qwNewWorld(t, s.tree)
	before2 := w2.list()
	var shut []string
	for _, d := range []string{filepath.Join(w2.root, "keys"), filepath.Join(w2.root, "export")} {
		if _, err := os.Stat(d); err == nil {
			shut = append(shut, d)
		}
	}
	reopen := func() {
		for _, d := range shut {
			_ = os.Chmod(d, 0o700)
		}
	}
	t.Cleanup(reopen)
	for _, d := range shut {
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	text := qwClose(t, w2.root, s.name, s.plan, "the stick was lost")
	reopen()
	if text.code != cli.ExitOK {
		t.Fatalf("close as text: (%d) %s", text.code, text.stderr)
	}
	// the key directory and the exported file are as they were: the listing of the copy changed in the history only
	for _, l := range qwAdded(before2, w2.list()) {
		if !strings.HasPrefix(l, "run/ca/history/") {
			t.Errorf("the text close added %q", l)
		}
	}
	f2 := qwCheckClosing(t, s, w2, before2, text, false)
	if f2 != folder || string(qwRead(t, filepath.Join(w2.bundle(), "history", f2, "record.json"))) != string(recBytes) {
		t.Errorf("the same close on the same bundle gave another record: %s and %s", folder, f2)
	}
}
