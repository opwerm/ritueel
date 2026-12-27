package ceremony_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// The kit of the tests of close. The names start with qw.
//
// A stopped bundle here comes from a run of an adoption that really stopped: the run is cut at a call of the file system, at a call of the
// key store, at a reading of the clock or at a line of the console, through the seams of the kit of the whole run. What the run left on disk
// (the bundle, the key directory and the exported file, under one folder) is kept in memory once per test binary, and every test makes its own
// copy of it in its own folder.

// qwEntry is one entry of a kept folder.
type qwEntry struct {
	rel  string
	mode fs.FileMode
	dir  bool
	data []byte
}

// qwStop is one stopped run.
type qwStop struct {
	// what says where the run was cut, and step the step of the stop that the run reported.
	what, step string
	// text is the text of the stop, as the command shows it.
	text string
	// tree is the folder of the run: ca (the bundle), keys and export.
	tree []qwEntry
	// name is the ceremony folder, and plan the digest of the plan.
	name, plan string
	disk       qwFacts
	// set is true when the stopped run left a root file or a trust set standing.
	set bool
	// attempt is true when an attempt stands with no record.
	attempt bool
	// stopped is the stop that the run reported (nil when the run went on to the end).
	stopped *ceremony.StoppedError
	// in is the input of the run, to run the same plan again; the writer, the key directory and the bundle folder are the ones of the first run
	// and are replaced by the test.
	in ceremony.RunIn
	// export is the exported file of the adoption.
	export []byte
}

// qwKept is what the stopped runs gave, and the whole run that did not stop.
var qwKept struct {
	once  sync.Once
	stops []*qwStop
	whole *qwStop
	// writes, reads, lines and clock are the counts of the whole run.
	writes []string
	err    error
}

func qwSnapshot(t testing.TB, root string) []qwEntry {
	t.Helper()
	var out []qwEntry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		e := qwEntry{rel: filepath.ToSlash(rel), mode: info.Mode().Perm(), dir: d.IsDir()}
		if !d.IsDir() {
			if e.data, err = os.ReadFile(p); err != nil {
				return err
			}
		}
		out = append(out, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// qwRestore makes a copy of a kept folder in a new folder of the test, "run" inside a folder that holds nothing else, and returns the path
// of "run". Its bundle is run/ca, the key directory run/keys and the exported file run/export/key.asc.
func qwRestore(t testing.TB, tree []qwEntry) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, e := range tree {
		full := filepath.Join(root, filepath.FromSlash(e.rel))
		if e.dir {
			if err := os.MkdirAll(full, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(full, e.data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, e.mode); err != nil {
			t.Fatal(err)
		}
	}
	for i := len(tree) - 1; i >= 0; i-- {
		if tree[i].dir {
			if err := os.Chmod(filepath.Join(root, filepath.FromSlash(tree[i].rel)), tree[i].mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

// qwBundleDigest is the digest of the bundle part of a kept folder, so that equal bundles are found.
func qwBundleDigest(tree []qwEntry) string {
	h := sha256.New()
	for _, e := range tree {
		if !strings.HasPrefix(e.rel, "ca/") && e.rel != "ca" {
			continue
		}
		_, _ = fmt.Fprintf(h, "%s %o %v %d\n", e.rel, e.mode, e.dir, len(e.data))
		h.Write(e.data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// qwTake keeps the folder of a run that was cut, and what the run said.
func qwTake(w *qsW, what string, err error) *qwStop {
	s := &qwStop{what: what, tree: qwSnapshot(w.t, w.root), name: w.f.plan.Name, plan: w.f.plan.SHA256, in: w.in(), export: w.f.export}
	if err != nil {
		var st *ceremony.StoppedError
		if errors.As(err, &st) {
			s.stopped, s.step, s.text = st, st.Step, err.Error()
		} else {
			s.text = err.Error()
		}
	}
	s.disk = qwFactsOf(s.tree, s.name)
	s.attempt = s.disk.attempt && !s.disk.record
	s.set = s.disk.rootJSON || s.disk.setDir
	return s
}

// qwAllStops makes the stopped runs once: a cut at every changing call of the whole run, a failure of every call of the key store, a clock that
// fails at every reading after the attempt, a console that fails at every line after the attempt. Runs that left the same bundle are kept once.
func qwAllStops(t *testing.T) []*qwStop {
	t.Helper()
	qwKept.once.Do(func() {
		base := qsBaselineOf(t, true)
		seen := map[string]bool{}
		add := func(s *qwStop) {
			key := qwBundleDigest(s.tree) + "|" + s.step
			if seen[key] {
				return
			}
			seen[key] = true
			qwKept.stops = append(qwKept.stops, s)
		}
		for at := 1; at <= len(base.writes); at++ {
			w := qsWNew(t, true, true, false)
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
			_, err := w.run()
			if err != nil {
				add(qwTake(w, fmt.Sprintf("a write cut at %d of %d (%s)", at, len(base.writes), base.writes[at-1]), err))
			}
		}
		for _, m := range []string{"SaveAdopted", "OpenAdopted", "SaveRevocation", "ReadRevocation", "CheckAdopted"} {
			for n := 1; n <= base.store[m]; n++ {
				w := qsWNew(t, true, true, false)
				w.storeFault(m, n, errors.New("test: the store failed"))
				_, err := w.run()
				if err != nil {
					add(qwTake(w, fmt.Sprintf("the call %d of %s of the key store failed", n, m), err))
				}
			}
		}
		for k := 1; k <= base.clock; k++ {
			w := qsWNew(t, true, true, false)
			n := 0
			w.clockHook = func(int) *time.Time {
				if w.fsst.isArmed() {
					if n++; n == k {
						return &qsNowBad
					}
				}
				return nil
			}
			if _, err := w.run(); err != nil {
				add(qwTake(w, fmt.Sprintf("the clock failed at its reading %d after the attempt", k), err))
			}
		}
		for k := 1; k <= base.lines; k++ {
			w := qsWNew(t, true, true, false)
			n := 0
			w.edit = func(in *ceremony.RunIn) {
				in.Env.Out = ceremony.NewConsole(&qsTickWriter{out: w.console, tick: func() error {
					if w.fsst.isArmed() {
						if n++; n == k {
							return errors.New("test: the console failed")
						}
					}
					return nil
				}}, &bytes.Buffer{})
			}
			if _, err := w.run(); err != nil {
				add(qwTake(w, fmt.Sprintf("the console failed at its line %d after the attempt", k), err))
			}
		}
		// the whole run, for a completed ceremony
		w := qsWNew(t, true, true, false)
		if _, err := w.run(); err != nil {
			qwKept.err = err
		} else {
			qwKept.whole = qwTake(w, "the whole run", nil)
		}
		qwKept.writes = base.writes
	})
	if qwKept.err != nil {
		t.Fatalf("the whole run: %v", qwKept.err)
	}
	return qwKept.stops
}

// qwKind says what the stopped run left: no attempt, an open attempt with the journals, and whether a set or a root stands.
func qwKind(s *qwStop) string {
	switch {
	case s.disk.record:
		return "record stands"
	case !s.disk.attempt:
		return "no attempt"
	case s.set:
		return "set stands"
	case s.disk.sigs == 0:
		return "open, no signature"
	default:
		return "open, signatures"
	}
}

// qwDir returns the bundle folder of a restored run.
func qwDir(root string) string { return filepath.Join(root, "ca") }

// qwNow is the clock of a close: two days after the plan of the kit.
var qwNow = aoClock.Add(48 * time.Hour)

// qwCall is how the command is called.
type qwCall struct {
	// reader, when it is set, is standard input, and stdin is not used.
	reader   io.Reader
	stdin    string
	terminal bool
	now      time.Time
}

// qwOut is what a run of the command gave.
type qwOut struct {
	code           cli.ExitCode
	stdout, stderr string
}

// qwCLI runs ritueel with the arguments, with the clock of the call (qwNow when it is zero).
func qwCLI(t testing.TB, c qwCall, args ...string) qwOut {
	t.Helper()
	now := c.now
	if now.IsZero() {
		now = qwNow
	}
	var stdout, stderr bytes.Buffer
	var in io.Reader = strings.NewReader(c.stdin)
	if c.reader != nil {
		in = c.reader
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	code := cli.Run(ctx, args, cli.Env{
		Harden: func(func(error)) error { return nil }, // the protection of the program, which a test does without
		Stdin:  in, StdinIsTerminal: c.terminal, Stdout: &stdout, Stderr: &stderr,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return now },
	})
	return qwOut{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// qwClose runs close on the bundle of the run for the ceremony, confirmed with the whole digest of the plan.
func qwClose(t testing.TB, root, name, plan, reason string, extra ...string) qwOut {
	t.Helper()
	args := append([]string{"--dir", qwDir(root), "close", name, "--reason", reason, "--confirm", plan}, extra...)
	return qwCLI(t, qwCall{}, args...)
}

// qwWorld is a restored run with the places that a command could write to by mistake: the home folder, the folder of temporary files and the
// working directory are three empty folders beside the run, and one listing of the folder that holds all of them (the parent of the bundle, of
// the key directory and of the exported file too) says that nothing was written.
type qwWorld struct {
	t    testing.TB
	base string
	root string
}

// qwNewWorld restores a kept folder and points HOME, TMPDIR and the working directory at folders of their own.
func qwNewWorld(t *testing.T, tree []qwEntry) *qwWorld {
	t.Helper()
	root := qwRestore(t, tree)
	base := filepath.Dir(root)
	for _, d := range []string{"home", "tmp", "work"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", filepath.Join(base, "home"))
	t.Setenv("TMPDIR", filepath.Join(base, "tmp"))
	t.Chdir(filepath.Join(base, "work"))
	return &qwWorld{t: t, base: base, root: root}
}

func (w *qwWorld) bundle() string { return qwDir(w.root) }

// list is every entry under the folder that holds the run, with its kind, mode, size, modification time and, for a file, its digest.
func (w *qwWorld) list() []string { return qwList(w.t, w.base) }

func qwList(t testing.TB, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %s %o %d %d", filepath.ToSlash(rel), info.Mode().Type(), info.Mode().Perm(), info.Size(), info.ModTime().UnixNano())
		switch {
		case info.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			line += " " + hex.EncodeToString(sum[:])
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// qwSame fails the test when two listings differ, and says what differs.
func qwSame(t testing.TB, what string, before, after []string) {
	t.Helper()
	if d := qwDiff(before, after); d != "" {
		t.Errorf("%s: the folder changed:\n%s", what, d)
	}
}

func qwDiff(before, after []string) string {
	b := map[string]bool{}
	for _, l := range before {
		b[l] = true
	}
	a := map[string]bool{}
	for _, l := range after {
		a[l] = true
	}
	var out []string
	for _, l := range before {
		if !a[l] {
			out = append(out, "- "+l)
		}
	}
	for _, l := range after {
		if !b[l] {
			out = append(out, "+ "+l)
		}
	}
	return strings.Join(out, "\n")
}

// qwAdded is the names that a listing has and the other does not, in order.
func qwAdded(before, after []string) []string {
	have := map[string]bool{}
	for _, l := range before {
		have[strings.Fields(l)[0]] = true
	}
	var out []string
	for _, l := range after {
		if n := strings.Fields(l)[0]; !have[n] {
			out = append(out, n)
		}
	}
	return out
}

// qwHistory lists the folders of history in the bundle, the temporary ones too.
func qwHistory(t testing.TB, bundle string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// qwClosings lists the folders of history that are closing ceremonies (the temporary ones are not).
func qwClosings(t testing.TB, bundle string) []string {
	var out []string
	for _, n := range qwHistory(t, bundle) {
		if strings.Contains(n, "-close-") && !strings.HasPrefix(n, ".") {
			out = append(out, n)
		}
	}
	return out
}

func qwRead(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// qwJournal reads a journal of the ceremony as it stands in the bundle: its whole lines, and what follows the last line feed.
func qwJournal(t testing.TB, bundle, name, file string) (lines []string, partial string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(bundle, "history", name, file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ""
	}
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			return lines, s
		}
		lines = append(lines, s[:i])
		s = s[i+1:]
	}
}

func qwAs[T any](err error, target *T) bool { return errors.As(err, target) }

// qwApplyAgain runs the same plan again on the bundle of the world, as the program does after a stop: the same input, a writer on this bundle,
// the key directory and the exported file of this copy.
func qwApplyAgain(t *testing.T, s *qwStop, w *qwWorld) error {
	t.Helper()
	b := openBundle(t, w.bundle(), 0)
	in := s.in
	in.Writer = b.w
	in.KeyDir = filepath.Join(w.root, "keys")
	in.BundleDir = w.bundle()
	_, err := ceremony.Run(context.Background(), in)
	return err
}

func qwDigestOf(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

// qwClosingName is the name that the closing folder of an attempt has: the time part of the name of the ceremony that is closed, -close- and the
// first eight characters of the digest of the attempt. It is the one place where the test knows the rule.
func qwClosingName(closed, attemptDigest string) string {
	stamp, _, _ := strings.Cut(closed, "-")
	return stamp + "-close-" + attemptDigest[:8]
}

// qwFacts is what a stopped run left in its bundle, read from the files.
type qwFacts struct {
	attempt, record bool
	// roots are the labels whose root.json stands, rootJSON says that one does, and setDir that a trust set (not a temporary folder) stands.
	roots            []string
	rootJSON, setDir bool
	// births and sigs are the whole lines of the journals.
	births, sigs int
}

func qwFactsOf(tree []qwEntry, name string) qwFacts {
	var f qwFacts
	h := "ca/history/" + name + "/"
	for _, e := range tree {
		switch {
		case e.rel == h+"attempt.json":
			f.attempt = true
		case e.rel == h+"record.json":
			f.record = true
		case e.rel == h+"births.jsonl":
			f.births = strings.Count(string(e.data), "\n")
		case e.rel == h+"signatures.jsonl":
			f.sigs = strings.Count(string(e.data), "\n")
		case strings.HasPrefix(e.rel, "ca/roots/") && strings.HasSuffix(e.rel, "/root.json") && !e.dir:
			f.roots = append(f.roots, strings.Split(e.rel, "/")[2])
			f.rootJSON = true
		case strings.HasPrefix(e.rel, "ca/trust/") && !e.dir && strings.Count(e.rel, "/") == 3 && !strings.Contains(e.rel, "/.rt-"):
			f.setDir = true
		}
	}
	return f
}

func fmtSprint(v any) string { return fmt.Sprint(v) }

// qwRewrite changes the plan and the attempt of the ceremony in the bundle of the world, and writes them again with the digest of the plan that the
// attempt names. It returns the digest of the new plan.
func qwRewrite(t testing.TB, w *qwWorld, name string, edit func(p *files.Plan, a *files.Attempt)) string {
	t.Helper()
	dir := filepath.Join(w.bundle(), "history", name)
	p, err := files.ReadPlan(qwRead(t, filepath.Join(dir, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := files.ReadAttempt(qwRead(t, filepath.Join(dir, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	edit(p, a)
	pb, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	a.PlanSHA256 = files.Digest(pb)
	ab, err := a.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string][]byte{"plan.json": pb, "attempt.json": ab} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return a.PlanSHA256
}
