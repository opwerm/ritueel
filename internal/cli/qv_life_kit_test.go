//go:build linux

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The kit of the tests of the life of a personal bundle: adoptions that stop, closes, and adoptions again in the same bundle. The adoptions are
// real, with the real key store, and the stops are the stops of the kits (a key directory that cannot be written, a clock that jumps, a bundle
// that cannot be written). Every name starts with qv.

// qvLife is one bundle that goes through ceremonies.
type qvLife struct {
	t      *testing.T
	rig    *qtRig
	bundle string
	// at is the clock of the next ceremony: each is a day after the one before, so that no two ceremonies share a folder name.
	at     time.Time
	closes int
	// pass is the passphrase of the key files; the kit of the rig uses one and the kit of the fixtures another.
	pass string
}

func qvNewLife(t *testing.T) *qvLife {
	t.Helper()
	rig := qtNewRig(t, false)
	return &qvLife{t: t, rig: rig, bundle: rig.bundle, at: apClock, pass: qtNewPass}
}

// tick moves the clock a day on and returns it.
func (l *qvLife) tick() time.Time {
	l.at = l.at.Add(24 * time.Hour)
	return l.at
}

func qvCallAt(now time.Time) *qtCall {
	c := qtNewCall()
	c.Now = now
	return c
}

// plan makes the plan of an adoption at the time. It returns the plan folder's plan.json path, its digest and the result.
func (l *qvLife) plan(now time.Time) (path, digest string, res result) {
	l.t.Helper()
	res = qtDo(l.t, qvCallAt(now), "--dir", l.bundle, "--output", "json", "apply", "--plan-only", "--import", l.rig.file)
	if res.code != ExitOK {
		return "", "", res
	}
	o := apObject(l.t, res.stdout)["plan"].(map[string]any)
	return o["path"].(string), o["sha256"].(string), res
}

// mustPlan is plan that fails the test when there is none.
func (l *qvLife) mustPlan(now time.Time) (path, digest string) {
	l.t.Helper()
	path, digest, res := l.plan(now)
	if res.code != ExitOK {
		l.t.Fatalf("the plan: (%d, %q, %q)", int(res.code), res.stdout, res.stderr)
	}
	return path, digest
}

// adoptArgs are the arguments of the saved form of an adoption.
func (l *qvLife) adoptArgs(plan, digest, keys string) []string {
	return []string{"--output", "json", "--dir", l.bundle, "apply", plan, "--import", l.rig.file, "--key-dir", keys, "--confirm", digest,
		"--passphrase-fd", qtPipeFD(l.t, false, l.rig.good()).arg()}
}

// adopt runs the plan at the time with the key directory.
func (l *qvLife) adopt(plan, digest, keys string, now time.Time) result {
	l.t.Helper()
	return l.rig.run(l.t, qvCallAt(now), l.adoptArgs(plan, digest, keys)...)
}

// ceremonyOf is the name of the ceremony folder of a plan: the folder of plan.json.
func qvCeremonyOfPlan(plan string) string { return filepath.Base(filepath.Dir(plan)) }

// The stops that the kits can make, each after the attempt was opened.
const (
	stopKeyStore  = "key store"
	stopClock     = "clock"
	stopArtifacts = "artifacts"
)

// stop runs the plan so that it stops, and returns the result, which must be exit code 1.
func (l *qvLife) stop(kind, plan, digest, keys string, now time.Time) result {
	l.t.Helper()
	name := qvCeremonyOfPlan(plan)
	call := qvCallAt(now)
	switch kind {
	case stopKeyStore:
		if err := os.Chmod(keys, 0o500); err != nil {
			l.t.Fatal(err)
		}
		defer func() { _ = os.Chmod(keys, 0o700) }()
	case stopClock:
		attempt := filepath.Join(l.bundle, "history", name, "attempt.json")
		call.NowFunc = func() time.Time {
			if _, err := os.Lstat(attempt); err == nil {
				return now.Add(48 * time.Hour)
			}
			return now
		}
	case stopArtifacts:
		if err := os.Chmod(l.bundle, 0o555); err != nil {
			l.t.Fatal(err)
		}
		defer func() { _ = os.Chmod(l.bundle, 0o755) }()
	default:
		l.t.Fatalf("no stop %q", kind)
	}
	res := l.rig.run(l.t, call, l.adoptArgs(plan, digest, keys)...)
	if res.code != ExitFailure {
		l.t.Fatalf("the stop at %s: (%d, %q, %q)", kind, int(res.code), res.stdout, res.stderr)
	}
	return res
}

// closeAttempt closes the ceremony with the digest of its plan.
func (l *qvLife) closeAttempt(name, planDigest string, now time.Time) result {
	l.t.Helper()
	res := qtDo(l.t, qvCallAt(now), "--dir", l.bundle, "--output", "json", "close", name, "--reason", "the run was stopped", "--confirm", planDigest)
	if res.code == ExitOK {
		l.closes++
	}
	return res
}

// qvRecords reads every record of the bundle: folder, digest, previous digest and the record.
type qvRecord struct {
	Folder, SHA, Prev string
	Rec               *files.Record
}

func qvReadRecords(t *testing.T, bundle string) []qvRecord {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	var out []qvRecord
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(bundle, "history", e.Name(), "record.json"))
		if err != nil {
			continue
		}
		rec, err := files.ReadRecord(b)
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		out = append(out, qvRecord{Folder: e.Name(), SHA: files.Digest(b), Prev: rec.PrevRecordSHA256, Rec: rec})
	}
	return out
}

// qvChain orders the records by their links, and fails the test unless they are one chain: one record with no previous, each other record
// naming the digest of exactly one record, and no record named twice.
func qvChain(t *testing.T, recs []qvRecord) []qvRecord {
	t.Helper()
	var chain []qvRecord
	next := map[string][]qvRecord{}
	for _, r := range recs {
		next[r.Prev] = append(next[r.Prev], r)
	}
	at := ""
	for len(chain) < len(recs) {
		n := next[at]
		if len(n) != 1 {
			t.Fatalf("the chain forks or breaks after %q: %d records follow", at, len(n))
		}
		chain = append(chain, n[0])
		at = n[0].SHA
	}
	return chain
}

// qvVerifyBundle holds a bundle that ends in a completed adoption to everything that is checked after each step: the records form one chain whose
// order is the order of the ceremonies, the adoption follows the newest closing record, check history is clean with the count of the records, the
// files of the key are the files that the adoption record lists, status says nothing is due, and the restore check of a copy of the key directory
// passes with the digest that the next steps print. It returns the digest of the end of the history.
func qvVerifyAdopted(t *testing.T, l *qvLife, run result, keys string, now time.Time, wantCloses int, fingerprint string) string {
	t.Helper()
	return qvVerifyAdoptedLabel(t, l, run, keys, now, wantCloses, fingerprint, "A")
}

// qvVerifyAdoptedLabel is qvVerifyAdopted for a key of the label.
func qvVerifyAdoptedLabel(t *testing.T, l *qvLife, run result, keys string, now time.Time, wantCloses int, fingerprint, label string) string {
	t.Helper()
	_ = label
	if run.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q, %q)", int(run.code), run.stdout, run.stderr)
	}
	recs := qvReadRecords(t, l.bundle)
	chain := qvChain(t, recs)
	if len(chain) != wantCloses+1 {
		t.Fatalf("%d records, want %d", len(chain), wantCloses+1)
	}
	for i, r := range chain {
		isClose := r.Rec.Command == files.CommandClose
		if isClose != (i < wantCloses) {
			t.Errorf("record %d (%s) is a %s: the closing records come first, the adoption last", i, r.Folder, r.Rec.Command)
		}
	}
	end := chain[len(chain)-1]
	obj := apObject(t, run.stdout)
	if obj["record"].(map[string]any)["sha256"] != end.SHA {
		t.Errorf("the record of the object is not the end of the chain")
	}
	// the files of the key are those that the adoption record lists
	for _, a := range end.Rec.Artifacts {
		b, err := os.ReadFile(filepath.Join(l.bundle, filepath.FromSlash(a.Path)))
		if err != nil || files.Digest(b) != a.SHA256 {
			t.Errorf("%s is not the file that the record lists: %v", a.Path, err)
		}
	}
	if len(end.Rec.Artifacts) != 3 {
		t.Errorf("the adoption lists %d files", len(end.Rec.Artifacts))
	}
	m := regexp.MustCompile(`--expect-last ([0-9a-f]{64}) --accept-not-run 3`).FindStringSubmatch(run.stderr)
	if m == nil || m[1] != end.SHA {
		t.Fatalf("the check line of the next steps names %v, the end of the history is %s", m, end.SHA)
	}
	after := now.Add(time.Hour)
	h := qtDo(t, qvCallAt(after), "--dir", l.bundle, "check", "history")
	if h.code != ExitOK || h.stdout != fmt.Sprintf("history: %d ceremony records, end %s\n", len(chain), end.SHA[:8]) {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	st := qtDo(t, qvCallAt(after), "--dir", l.bundle, "--output", "json", "status")
	var so struct {
		Findings []qvFinding      `json:"findings"`
		Roots    []map[string]any `json:"roots"`
	}
	if err := json.Unmarshal([]byte(st.stdout), &so); err != nil {
		t.Fatal(err)
	}
	if st.code != ExitOK || len(so.Findings) != 0 || len(so.Roots) != 1 || so.Roots[0]["openpgp_fingerprint"] != fingerprint {
		t.Errorf("status: (%d, %q)", int(st.code), st.stdout)
	}
	txt := qtDo(t, qvCallAt(after), "--dir", l.bundle, "status")
	if strings.Count(txt.stdout, "closed attempt: ") != wantCloses || !strings.Contains(txt.stdout, fmt.Sprintf("history: %d ceremony records, end %s\n", len(chain), end.SHA[:8])) || !strings.Contains(txt.stdout, nothingDueLine+"\n") {
		t.Errorf("status text:\n%s", txt.stdout)
	}
	// the restore check of a copy of the key directory, with the digest of the next steps
	cp := filepath.Join(t.TempDir(), "copy")
	rcCopyTree(t, keys, cp)
	tick := newTicker(after)
	call := qtNewCall()
	call.NowFunc = tick.now
	cr := qtDo(t, call, "--dir", l.bundle, "--output", "json", "check", "restore", "--key-dir", cp, "--expect-last", end.SHA, "--accept-not-run", "3", "--passphrase-fd", qtPipeFD(t, false, qtLines(l.pass)).arg())
	if cr.code != ExitOK {
		t.Errorf("check restore with the digest of the next steps: (%d, %q, %q)", int(cr.code), cr.stdout, cr.stderr)
	}
	// an older end of the history is not the end
	for _, r := range chain[:len(chain)-1] {
		call := qtNewCall()
		call.NowFunc = tick.now
		old := qtDo(t, call, "--dir", l.bundle, "--output", "json", "check", "restore", "--key-dir", cp, "--expect-last", r.SHA, "--accept-not-run", "3", "--passphrase-fd", qtPipeFD(t, false, qtLines(l.pass)).arg())
		if old.code == ExitOK {
			t.Errorf("an older end of the history (%s) passes the restore check", r.Folder)
		}
	}
	return end.SHA
}

var _ = bytes.Equal
var _ = slices.Sort[[]int]
var _ = sort.Strings
