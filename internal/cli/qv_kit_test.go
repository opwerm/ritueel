//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
)

// The kit of the tests of status that try to make it lie. Every name starts with qv. The adoption is made once, in the one top-level test
// (TestQvStatus), and each case works on its own copy of the bundle.

// qvCase is one case: a copy of the bundle with a parent of its own, and a home, a temporary folder and a working folder that no run of
// status may touch.
type qvCase struct {
	t                    *testing.T
	fx                   *rcFixture
	root, bundle         string
	home, tmp, cwd       string
	termCalls, stdinRead atomic.Int32
	clockReads           atomic.Int32
}

// qvNew makes a case from a copy of the bundle of fx and points HOME, TMPDIR and the working folder at folders of the case.
func qvNew(t *testing.T, fx *rcFixture) *qvCase {
	t.Helper()
	c := &qvCase{t: t, fx: fx, root: t.TempDir()}
	c.bundle = filepath.Join(c.root, "bundle")
	rcCopyTree(t, fx.bundle, c.bundle)
	side := t.TempDir()
	c.home, c.tmp, c.cwd = filepath.Join(side, "home"), filepath.Join(side, "tmp"), filepath.Join(side, "cwd")
	for _, d := range []string{c.home, c.tmp, c.cwd} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", c.home)
	t.Setenv("TMPDIR", c.tmp)
	t.Chdir(c.cwd)
	return c
}

func (c *qvCase) path(rel string) string { return filepath.Join(c.bundle, filepath.FromSlash(rel)) }

func (c *qvCase) read(rel string) []byte {
	c.t.Helper()
	b, err := os.ReadFile(c.path(rel))
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c *qvCase) write(rel string, b []byte) {
	c.t.Helper()
	p := c.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		c.t.Fatal(err)
	}
}

func (c *qvCase) remove(rel string) {
	c.t.Helper()
	if err := os.RemoveAll(c.path(rel)); err != nil {
		c.t.Fatal(err)
	}
}

// glob is the one path of the bundle that the pattern matches.
func (c *qvCase) glob(pattern string) string {
	c.t.Helper()
	m, err := filepath.Glob(c.path(pattern))
	if err != nil || len(m) != 1 {
		c.t.Fatalf("%s: %v %v", pattern, m, err)
	}
	rel, _ := filepath.Rel(c.bundle, m[0])
	return filepath.ToSlash(rel)
}

const qvCeremony = "history/20261120T100000Z-apply"

// recordDigest is the digest of the one record of the case.
func (c *qvCase) recordDigest() string { return files.Digest(c.read(qvCeremony + "/record.json")) }

// snapshot is the listing of every folder that a run may not change: the parent of the bundle (and so the bundle), the home, the temporary
// folder and the working folder.
func (c *qvCase) snapshot() []string {
	var out []string
	for _, d := range []string{c.root, c.home, c.tmp, c.cwd} {
		out = append(out, qvListing(c.t, d)...)
	}
	return out
}

// run runs ritueel with the clock at now and checks what no run of a read-only command may do: write, ask a terminal, read standard input,
// describe the running program (which hashes its file), or leave a change in the home, the temporary folder, the working folder, the
// parent of the bundle or the bundle. The clock is read at least once when the command is status.
func (c *qvCase) run(now time.Time, args ...string) result {
	c.t.Helper()
	before := c.snapshot()
	res := c.runPlain(now, args...)
	crqSame(c.t, fmt.Sprint(args), before, c.snapshot())
	return res
}

// runPlain is run without the listings of the folders.
func (c *qvCase) runPlain(now time.Time, args ...string) result {
	c.t.Helper()
	term := &qtFakeTerm{is: true}
	in := &qtCount{r: strings.NewReader("")}
	var stdout, stderr bytes.Buffer
	c.termCalls.Store(0)
	c.stdinRead.Store(0)
	c.clockReads.Store(0)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	env, p := guarded(c.t, Env{
		Harden: hardenOK, Stdin: in, StdinIsTerminal: true, Terminal: term, Stdout: &stdout, Stderr: &stderr, Build: testBuild,
		Now: func() time.Time { c.clockReads.Add(1); return now },
		Self: func() (buildinfo.Program, error) {
			c.t.Errorf("%v described the running program", args)
			return buildinfo.Program{}, fmt.Errorf("not allowed")
		},
	})
	code := Run(ctx, args, env)
	p.ran(args, code)
	if term.calls.Load() != 0 {
		c.t.Errorf("%v touched the terminal", args)
	}
	if in.reads.Load() != 0 {
		c.t.Errorf("%v read standard input", args)
	}
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// qvFinding is one entry of the member findings.
type qvFinding struct {
	Level     string `json:"level"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	ExpiresAt string `json:"expires_at"`
	DaysLeft  *int   `json:"days_left"`
}

func (f qvFinding) String() string { return f.Level + " " + f.Kind + " " + f.Name }

// qvStatus is one run of status in both output modes.
type qvStatus struct {
	text, json result
	obj        map[string]json.RawMessage
	Findings   []qvFinding
	Warnings   []string
	Roots      []map[string]any
	Reasons    []string
	Outcome    string
	Code       int
}

// status runs status in text and in JSON at the time now, with the arguments before the word, and checks that the two agree.
func (c *qvCase) status(now time.Time, extra ...string) *qvStatus {
	c.t.Helper()
	s := &qvStatus{}
	s.text = c.run(now, append(append([]string{"--dir", c.bundle}, extra...), "status")...)
	s.json = c.run(now, append(append([]string{"--dir", c.bundle, "--output", "json"}, extra...), "status")...)
	if c.clockReads.Load() < 1 && s.json.code != ExitRefused && s.json.code != ExitUsage {
		c.t.Error("status did not read the clock of the environment")
	}
	if s.text.code != s.json.code {
		c.t.Errorf("text exit %d, json exit %d", int(s.text.code), int(s.json.code))
	}
	if s.text.stderr != s.json.stderr {
		c.t.Errorf("the standard error differs between the modes:\n%q\n%q", s.text.stderr, s.json.stderr)
	}
	s.Code = int(s.json.code)
	if err := json.Unmarshal([]byte(s.json.stdout), &s.obj); err != nil {
		c.t.Fatalf("not JSON: %v\n%s", err, s.json.stdout)
	}
	var all struct {
		Outcome  string           `json:"outcome"`
		Findings []qvFinding      `json:"findings"`
		Warnings []string         `json:"warnings"`
		Roots    []map[string]any `json:"roots"`
		Reasons  []string         `json:"reasons"`
	}
	if err := json.Unmarshal([]byte(s.json.stdout), &all); err != nil {
		c.t.Fatalf("%v\n%s", err, s.json.stdout)
	}
	s.Outcome, s.Findings, s.Warnings, s.Roots, s.Reasons = all.Outcome, all.Findings, all.Warnings, all.Roots, all.Reasons
	for _, w := range s.Warnings {
		if !strings.Contains(s.json.stderr, "ritueel: warning: "+w+"\n") {
			c.t.Errorf("the warning %s is not echoed on standard error: %q", w, s.json.stderr)
		}
	}
	for _, out := range []string{s.text.stdout, s.text.stderr, s.json.stdout, s.json.stderr} {
		for i := 0; i < len(out); i++ {
			if b := out[i]; (b < 0x20 || b > 0x7e) && b != '\n' {
				c.t.Errorf("a byte %#x beyond printable ASCII in the output: %.200q", b, out)
				break
			}
		}
	}
	// the text names every finding, highest first, in the words of the object
	for i, f := range s.Findings {
		_ = i
		if !strings.Contains(s.text.stdout, f.Level+": "+f.Kind+" "+f.Name+": ") {
			c.t.Errorf("the text lacks the finding %s:\n%s", f, s.text.stdout)
		}
	}
	return s
}

func (s *qvStatus) names() []string {
	var out []string
	for _, f := range s.Findings {
		out = append(out, f.String())
	}
	return out
}

func (s *qvStatus) has(finding string) bool { return slices.Contains(s.names(), finding) }

func (s *qvStatus) warn() string { return strings.Join(s.Warnings, ",") }

// shows is true when anything of the key is in the output: a root, the fingerprint, a user ID, the key line.
func (s *qvStatus) showsKey(fingerprint string) bool {
	if _, has := s.obj["roots"]; has {
		return true
	}
	for _, out := range []string{s.text.stdout, s.json.stdout, s.text.stderr} {
		for _, bad := range []string{fingerprint, "user ID", "key A", "software key", "ends 20", "made 20", "restore check:"} {
			if strings.Contains(out, bad) {
				return true
			}
		}
	}
	return false
}

// qvReport is a valid report of a restore check, as ritueel writes one.
func qvReport(started, finished time.Time, outcome, fingerprint, last string) *files.RestoreReport {
	at := started.UTC().Format(time.RFC3339)
	r := &files.RestoreReport{
		Version: files.FormatVersion, Kind: files.RestoreReportKind, StartedAt: at, FinishedAt: finished.UTC().Format(time.RFC3339),
		Ritueel:     &buildinfo.Program{Version: "v0.1.0", OSArch: "linux/amd64", SHA256: strings.Repeat("c", 64)},
		Fingerprint: fingerprint, LastRecordSHA256: last, Outcome: outcome,
	}
	for i, name := range files.RestoreStepNames {
		s := files.ReportStep{N: int64(i + 1), Name: name, Result: files.ReportPassed, StartedAt: at}
		switch outcome {
		case files.ReportFailed:
			if i == 4 {
				s.Result, s.Reasons = files.ReportFailed, []string{"key-file-bad"}
			}
		case files.ReportIncomplete:
			if i == 2 {
				s.Result, s.Reasons = files.ReportNotRun, []string{"not-run"}
			}
		}
		r.Steps = append(r.Steps, s)
	}
	return r
}

// writeReport writes the report under the name that its start gives, and returns the name.
func (c *qvCase) writeReport(r *files.RestoreReport) string {
	c.t.Helper()
	b, err := r.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	name, err := files.RestoreReportFile(r.StartedAt)
	if err != nil {
		c.t.Fatal(err)
	}
	c.write("drills/"+name, b)
	return name
}

// goodReport is a passed report of the key of the case, for the chain of the case, that started and finished at the times.
func (c *qvCase) goodReport(started, finished time.Time) *files.RestoreReport {
	return qvReport(started, finished, files.ReportPassed, c.fx.fingerprint, c.recordDigest())
}

var qvAdopted = apClock

// qvListing is every entry under dir with its mode, size, modification time and, where the file can be read, the digest of its bytes.
func qvListing(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				out = append(out, fmt.Sprintf("%s|%s unreadable", dir, p))
				return filepath.SkipDir
			}
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		line := fmt.Sprintf("%s|%s %s %d %d", dir, rel, info.Mode(), info.Size(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			if b, err := os.ReadFile(p); err == nil {
				sum := sha256.Sum256(b)
				line += " " + hex.EncodeToString(sum[:])
			}
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// showsHistory is true when the text has the line of the facts of the history.
func (s *qvStatus) showsHistory() bool { return strings.Contains(s.text.stdout, "history: ") }

// qvWrap makes a case of a bundle that a test made elsewhere.
func qvWrap(t *testing.T, dir string) *qvCase {
	t.Helper()
	c := &qvCase{t: t, root: filepath.Dir(dir), bundle: dir}
	side := t.TempDir()
	c.home, c.tmp, c.cwd = filepath.Join(side, "home"), filepath.Join(side, "tmp"), filepath.Join(side, "cwd")
	for _, d := range []string{c.home, c.tmp, c.cwd} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", c.home)
	t.Setenv("TMPDIR", c.tmp)
	t.Chdir(c.cwd)
	return c
}

// notPersonal makes a bundle that is not personal: the one that new --test-root makes, applied once.
func qvNotPersonal(t *testing.T, fx *rcFixture) *qvCase {
	t.Helper()
	dir, keys := arBundle(t)
	path, digest := arPlan(t, apClock, dir, "--key-dir", keys)
	if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", dir, "apply", path, "--key-dir", keys, "--confirm", digest); r.code != ExitOK {
		t.Fatalf("the first apply: %d %s", r.code, r.stderr)
	}
	return qvWrap(t, dir)
}

// addAttempt makes a ceremony folder with an attempt and no record, as a ceremony that was started and never ended leaves it.
func (c *qvCase) addAttempt(folder string) {
	c.t.Helper()
	c.write("history/"+folder+"/attempt.json", c.read(qvCeremony+"/attempt.json"))
}

// qvUnit is a verified state with an open attempt of the name.
func qvUnit(attempt string) *personalstate.State {
	return &personalstate.State{
		Records: 1, Last: strings.Repeat("b", 64), Chain: []string{strings.Repeat("b", 64)}, Label: "A", Fingerprint: strings.Repeat("a", 40),
		Created: time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC), End: time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC), HasEnd: true,
		AdoptedAt: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), Unfinished: []string{attempt}, AttemptOpen: true,
	}
}
