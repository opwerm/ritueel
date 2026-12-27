//go:build linux

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The kit of the tests of check restore that hold the command to what it must never do: write, pass a copy that is not the
// kept key, or say more than a person needs. Every name starts with qu. The adoptions are made once for the whole run (the real key
// store is slow), and each case works on copies of the bundle and of the key directory.

// quPass2 is the other passphrase under which the same key is adopted a second time.
const quPass2 = "another passphrase for the key file of the test"

// quFx is one adoption: the bundle, the key directory, and what a test needs to know of the key.
type quFx struct {
	bundle, keys string
	fingerprint  string
	pass         string
	secret       []byte
	file         []byte
}

// quFixtures are the adoptions of the run: the key, another key, and the same key a second time under another passphrase.
type quFixtures struct {
	main, other, same *quFx
	// many holds the same key, adopted with the two other reasons as well: four revocation files and the key file.
	many *quFx
	// twice is the key adopted, its adoption closed as a stopped run and adopted again, with the digests of the closing record and of the second
	// adoption (quCloseAndAdoptAgain, made once: the second adoption is a real one).
	twice                     *quFx
	twiceClosing, twiceNewest string
	// ran holds the results of the outcomes that the tests of the report have run, by name and form, so that the test of the advice, which holds the same
	// results to another page, does not run each of them again (a run of a copy that is whole opens three sealed files).
	ran map[string]result
}

// twiceCase is a case of the bundle that holds two records, the closing record and the second adoption, and the key directory of the second.
func (f *quFixtures) twiceCase(t *testing.T) (c *quCase, closing, newest string) {
	t.Helper()
	c = f.twice.clone(t)
	c.runs = 1
	return c, f.twiceClosing, f.twiceNewest
}

// quAdopt adopts the key of the variant with the real key store, in a bundle and a key directory of the test, under pass.
func quAdopt(t *testing.T, variant int, pass string) *quFx {
	t.Helper()
	return quAdoptReasons(t, variant, pass, "")
}

// quAdoptReasons is quAdopt with the extra reasons of revocation that the wanted file lists, as the text of a list.
func quAdoptReasons(t *testing.T, variant int, pass, reasons string) *quFx {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{
		Variant:    variant,
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
	})
	root := strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1)
	if reasons != "" {
		root += "revocation_reasons: " + reasons + "\n"
	}
	dir := apBundle(t, map[string]string{"ritueel.yaml": aiSettings, "want/roots/openpgp.yaml": root})
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	keys := apKeys(t)
	r := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "", pass))
	if r.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
	}
	return &quFx{bundle: dir, keys: keys, fingerprint: k.Fingerprint, pass: pass, secret: qtSecret(t, k.File), file: k.File}
}

// quMake makes the adoptions (and the second adoption that a chain of two records holds).
func quMake(t *testing.T) *quFixtures {
	t.Helper()
	f := &quFixtures{main: quAdopt(t, 0, adNewPass), other: quAdopt(t, 1, adNewPass), same: quAdopt(t, 0, quPass2),
		many: quAdoptReasons(t, 0, adNewPass, "[retired, no-reason]")}
	f.ran = map[string]result{}
	c := f.main.clone(t)
	f.twiceClosing, f.twiceNewest = quCloseAndAdoptAgain(t, c)
	f.twice = &quFx{bundle: c.bundle, keys: c.keys, fingerprint: f.main.fingerprint, pass: f.main.pass, secret: f.main.secret, file: f.main.file}
	return f
}

// quCase is one case: a copy of the bundle and a copy of the key directory, with their parent, and the folder that stands for the
// temporary folder of the system while the command runs.
type quCase struct {
	t            *testing.T
	fx           *quFx
	root         string
	bundle, keys string
	tmp          string
	// copy is the copy of the key directory that the case made, which keeps its place when a test gives another one in keys.
	copy string
	// runs counts the runs of the case, for the instant of each; self describes the program (nil is quProgram); reports are the
	// names of the reports that the last run added to the bundle; allow lists paths that a run may add besides a report.
	runs    int
	self    func() (buildinfo.Program, error)
	reports []string
	report  []byte
	allow   []string
}

func (f *quFx) clone(t *testing.T) *quCase {
	t.Helper()
	root := t.TempDir()
	c := &quCase{t: t, fx: f, root: root, bundle: filepath.Join(root, "bundle"), keys: filepath.Join(root, "copy"), tmp: t.TempDir()}
	c.copy = c.keys
	rcCopyTree(t, f.bundle, c.bundle)
	rcCopyTree(t, f.keys, c.keys)
	return c
}

// quNames is the names in a folder, with the size and the modification time of each, not looking into any of them.
func quNames(t testing.TB, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %d %d", e.Name(), info.Mode(), info.Size(), info.ModTime().UnixNano()))
	}
	return out
}

// quLastCase is the case of the last run, for a test that goes through cases that make their own.
var quLastCase *quCase

// quProgram is the program that the commands of the tests describe themselves as, so that no run hashes the file of the test binary.
var quProgram = buildinfo.Program{Version: "v1.2.3", OSArch: "linux/amd64", SHA256: strings.Repeat("ab", 32)}

// quDo is qtDo with the description of the program that the report holds: nil means quProgram.
func quDo(t testing.TB, c *qtCall, self func() (buildinfo.Program, error), args ...string) result {
	t.Helper()
	if c == nil {
		c = qtNewCall()
	}
	now := c.Now
	if now.IsZero() {
		now = apClock
	}
	if self == nil {
		self = func() (buildinfo.Program, error) { return quProgram, nil }
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	clock := func() time.Time { return now }
	if c.NowFunc != nil {
		clock = c.NowFunc
	}
	env, p := guarded(t, Env{Harden: hardenOK, Stdin: c.Stdin, StdinIsTerminal: c.StdinIsTerminal, Terminal: c.Terminal, Stdout: c.Stdout, Stderr: c.Stderr, Build: testBuild, Now: clock, Self: self})
	code := Run(ctx, args, env)
	p.ran(args, code)
	return result{code: code, stdout: c.Stdout.String(), stderr: c.Stderr.String()}
}

// quMap lists dir as a map from the path in it to the line that tells its kind, mode, size, modification time, link target and the
// digest of a file. What cannot be read is listed as such, and a folder that is not there is the empty map.
func quMap(dir string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(dir, p)
		if err != nil {
			out[rel] = "UNREADABLE"
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			out[rel] = "UNREADABLE"
			return nil
		}
		line := fmt.Sprintf("%s %d %d", info.Mode(), info.Size(), info.ModTime().UnixNano())
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			to, _ := os.Readlink(p)
			line += " -> " + to
		case info.Mode().IsRegular():
			if f, err := os.Open(p); err != nil {
				line += " UNREADABLE"
			} else {
				h := sha256.New()
				if _, err := f.WriteTo(h); err != nil {
					line += " UNREADABLE"
				} else {
					line += " " + hex.EncodeToString(h.Sum(nil))
				}
				_ = f.Close()
			}
		}
		out[rel] = line
		return nil
	})
	return out
}

// quDiff is what differs between two listings.
func quDiff(before, after map[string]string) (added, removed, changed []string) {
	for k, v := range after {
		if old, ok := before[k]; !ok {
			added = append(added, k)
		} else if old != v {
			changed = append(changed, k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			removed = append(removed, k)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	slices.Sort(changed)
	return added, removed, changed
}

// quWithout is the listing without the entries at or under the folders.
func quWithout(m map[string]string, dir string, folders ...string) map[string]string {
	out := map[string]string{}
	skip := map[string]bool{}
	for _, f := range folders {
		if rel, err := filepath.Rel(dir, f); err == nil && !strings.HasPrefix(rel, "..") {
			skip[rel] = true
		}
	}
	for k, v := range m {
		drop := false
		for rel := range skip {
			if k == rel || strings.HasPrefix(k, rel+"/") {
				drop = true
			}
		}
		if !drop {
			out[k] = v
		}
	}
	return out
}

// do runs the command and, before and after, lists the copy of the key directory, the bundle, their parent, the folder that the
// command sees as the temporary folder of the system and as the home, and the working folder of the process. The copy, the parent,
// the temporary folder, the home and the working folder must be as they were; the bundle may gain only one report of a restore check
// (and the folder drills, when it was missing), and gains it exactly when the output says so; and the report is held to the page
// by checkReport.
func (c *quCase) do(call *qtCall, args ...string) result {
	c.t.Helper()
	return c.doScan(call, true, args...)
}

// doScan is do, with the scan of the words for paths and passphrases made only when scan is set.
func (c *quCase) doScan(call *qtCall, scan bool, args ...string) result {
	c.t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		c.t.Fatal(err)
	}
	if call == nil {
		call = qtNewCall()
	}
	if call.Now.IsZero() && call.NowFunc == nil {
		// every run has an instant of its own, so that two reports of one bundle never have the name of one second
		call.Now = apClock.Add(time.Duration(c.runs) * time.Minute)
	}
	c.runs++
	quLastCase = c
	// the copies that are listed: the one that the case made, and the one that the run is given when that is a folder of the case or of the
	// test and not the bundle, a folder in it or a folder above it, which a refusal is given on purpose
	copies := []string{c.copy}
	if abs, err := filepath.Abs(c.keys); err == nil && abs != c.copy && !strings.HasPrefix(c.bundle+"/", abs+"/") && !strings.HasPrefix(abs+"/", c.bundle+"/") && !strings.HasPrefix(c.root+"/", abs+"/") {
		copies = append(copies, abs)
	}
	rootB, bundleB, cwdB := quMap(c.root), quMap(c.bundle), quNames(c.t, cwd)
	rootB = quWithout(rootB, c.root, c.bundle, c.copy)
	keysB := map[string]map[string]string{}
	for _, k := range copies {
		keysB[k] = quMap(k)
	}
	// the temporary folder and the home of the person are folders of the test while the command runs, so that a file made in either shows
	home := filepath.Join(c.tmp, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		c.t.Fatal(err)
	}
	tmpB := quMap(c.tmp)
	restore := quSetenv(map[string]string{"TMPDIR": c.tmp, "HOME": home, "XDG_CACHE_HOME": home, "XDG_CONFIG_HOME": home, "XDG_STATE_HOME": home, "XDG_DATA_HOME": home})
	res := quDo(c.t, call, c.self, args...)
	restore()
	checks := []struct {
		what          string
		before, after map[string]string
	}{
		{"the parent of the bundle and the copy", rootB, quWithout(quMap(c.root), c.root, c.bundle, c.copy)},
		{"the temporary folder and the home", tmpB, quMap(c.tmp)},
	}
	for k, before := range keysB {
		checks = append(checks, struct {
			what          string
			before, after map[string]string
		}{"the copy of the key directory " + filepath.Base(k), before, quMap(k)})
	}
	for _, f := range checks {
		if a, r, ch := quDiff(f.before, f.after); len(a)+len(r)+len(ch) != 0 {
			c.t.Errorf("%s changed: added %v, removed %v, changed %v", f.what, a, r, ch)
		}
	}
	if now, err := os.Getwd(); err != nil || now != cwd {
		c.t.Errorf("the working folder moved: %v %v", now, err)
	}
	// a working folder that is one of the folders of the case is listed with it above; any other is listed here
	if !strings.HasPrefix(cwd+"/", c.root+"/") && !strings.HasPrefix(cwd+"/", c.tmp+"/") {
		crqSame(c.t, "the working folder", cwdB, quNames(c.t, cwd))
	}
	c.checkReport(call, res, args, bundleB, quMap(c.bundle))
	if scan {
		c.scan(res)
	}
	return res
}

// scan looks in an output for what none may hold: the passphrases, every path of the key directory and of the bundle and the names of
// the key files, and the secret numbers of the key in the forms that they may be written in.
func (c *quCase) scan(res result) {
	c.t.Helper()
	texts := []string{adNewPass, adExportPass, quPass2, rcWrong, c.keys, c.bundle, c.root, c.tmp, filepath.Base(c.keys) + "/", ".pgp.age", ".openpgp.key", "key.gpg", "0001-01-01"}
	ents, _ := os.ReadDir(c.keys)
	for _, e := range ents {
		texts = append(texts, filepath.Join(c.keys, e.Name()))
	}
	for _, out := range []string{res.stdout, res.stderr} {
		for _, s := range texts {
			if strings.Contains(out, s) {
				c.t.Errorf("an output holds %q:\n%s", s, out)
			}
		}
		for _, w := range qyWindows(c.fx.secret, nil) {
			if strings.Contains(out, string(w)) {
				c.t.Errorf("an output holds a window of the secret")
				break
			}
		}
	}
}

// quSetenv sets the variables and returns the function that puts them back as they were.
func quSetenv(vars map[string]string) func() {
	type was struct {
		v   string
		had bool
	}
	old := map[string]was{}
	for k, v := range vars {
		o, had := os.LookupEnv(k)
		old[k] = was{o, had}
		_ = os.Setenv(k, v)
	}
	return func() {
		for k, w := range old {
			if w.had {
				_ = os.Setenv(k, w.v)
			} else {
				_ = os.Unsetenv(k)
			}
		}
	}
}

// quRun is one run of the command with --output json, decoded.
type quRun struct {
	res      result
	obj      map[string]any
	results  [7]string
	reasons  [7]string
	accepted [7]bool
	codes    string // the member "reasons", as it prints
	verdict  string
}

const (
	quPassed = "passed"
	quFailed = "failed"
	quNotRun = "not-run"
)

// quAccept23 are the two steps that a plain run cannot run.
var quAccept23 = []string{"--accept-not-run", "2", "--accept-not-run", "3"}

// json runs check restore with the passphrase on a descriptor and --output json, accepting the steps 2 and 3, plus extra.
func (c *quCase) json(pass string, extra ...string) quRun {
	c.t.Helper()
	return c.jsonCall(nil, pass, append(slices.Clone(quAccept23), extra...)...)
}

// jsonRaw is json with no step accepted: only extra.
func (c *quCase) jsonRaw(pass string, extra ...string) quRun {
	c.t.Helper()
	return c.jsonCall(nil, pass, extra...)
}

func (c *quCase) jsonCall(call *qtCall, pass string, extra ...string) quRun {
	c.t.Helper()
	args := []string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(c.t, pass)}
	return c.decode(c.do(call, append(args, extra...)...))
}

// text runs check restore with the passphrase on a descriptor, accepting the steps 2 and 3, plus extra, and gives the plain words.
func (c *quCase) text(pass string, extra ...string) result {
	c.t.Helper()
	args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(c.t, pass)}
	return c.do(nil, append(append(args, quAccept23...), extra...)...)
}

func (c *quCase) decode(res result) quRun {
	c.t.Helper()
	r := quRun{res: res}
	r.obj = object(c.t, res.stdout)
	r.codes = fmt.Sprint(r.obj["reasons"])
	r.verdict, _ = r.obj["verdict"].(string)
	list, _ := r.obj["steps"].([]any)
	if list == nil {
		return r
	}
	if len(list) != 7 {
		c.t.Fatalf("the steps: %v", list)
	}
	for i, e := range list {
		m := e.(map[string]any)
		r.results[i], _ = m["result"].(string)
		r.reasons[i], _ = m["reason"].(string)
		r.accepted[i], _ = m["accepted"].(bool)
	}
	return r
}

// quWant holds a run to the steps that it must have, the exit code and the reason codes.
func (r quRun) want(t testing.TB, code ExitCode, results [7]string, codes string) {
	t.Helper()
	if r.res.code != code || r.results != results || r.codes != codes {
		t.Errorf("(%d) %v %s, want (%d) %v %s\nreasons %q\nstderr %q", int(r.res.code), r.results, r.codes, int(code), results, codes, r.reasons, r.res.stderr)
	}
}

// quRes writes the results of the seven steps.
func quRes(s ...string) [7]string {
	var out [7]string
	copy(out[:], s)
	return out
}

// quNoCodes is how the codes print when the object has none, as it has for a pass.
const quNoCodes = "<nil>"

var (
	quAllOK = quRes(quPassed, quNotRun, quNotRun, quPassed, quPassed, quPassed, quPassed)
)

// quMust fails the test when the plain words of a not-passed outcome hold a path of the machine, a name of a Go package or
// of a code of the command.
func quWords(t testing.TB, c *quCase, what string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		for _, bad := range []string{"/tmp", "/home", c.root, "software:", "keydir:", "ceremony:", "personalstate:", "fsx:", "0x", "%!", "runtime error", "goroutine", ".go:", "key-file", "key-dir", "wrong-passphrase", "revocation-file", "trust-set", "last-digest", "attempt-open", "key-ending", "not-personal", "no-adoption"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: the words hold %q: %q", what, bad, s)
			}
		}
	}
}

// quFlip returns b with the bit at the position (byte i, bit 0) changed.
func quFlip(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 1
	return out
}

// quWrite writes a file of the copy, so that a case can put anything under a name.
func quWrite(t testing.TB, p string, b []byte) {
	t.Helper()
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		// a folder or a link under the name
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func quRead(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// quRewrite changes the root.json of the adopted key with editRoot and the record with editRec, and writes into the record the digest
// of the new root.json, so that the two agree with each other and only what the edits make differ is left. It reports false, and
// writes nothing, when the edit makes a root.json that ritueel could not write.
func quRewrite(t testing.TB, bundle string, editRoot func(*files.RootJSON), editRec func(*files.Record)) bool {
	t.Helper()
	rootPath := filepath.Join(bundle, "roots", "A", "root.json")
	root, err := files.ReadRootJSON(quRead(t, rootPath))
	if err != nil {
		t.Fatal(err)
	}
	recPath := quRecordPath(t, bundle)
	rec, err := files.ReadRecord(quRead(t, recPath))
	if err != nil {
		t.Fatal(err)
	}
	if editRoot != nil {
		editRoot(root)
	}
	if editRec != nil {
		editRec(rec)
	}
	nb, err := root.Canonical()
	if err != nil {
		return false
	}
	for i, a := range rec.Artifacts {
		if a.Path == "roots/A/root.json" {
			rec.Artifacts[i].SHA256 = files.Digest(nb)
		}
	}
	rb, err := rec.Canonical()
	if err != nil {
		return false
	}
	quWrite(t, rootPath, nb)
	quWrite(t, recPath, rb)
	return true
}

// quRecordPath is the path of the only record.json of the bundle.
func quRecordPath(t testing.TB, bundle string) string {
	t.Helper()
	var p string
	_ = filepath.WalkDir(filepath.Join(bundle, "history"), func(q string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "record.json" {
			p = q
		}
		return nil
	})
	if p == "" {
		t.Fatal("no record.json")
	}
	return p
}

// quTrust returns the paths of the certificate (.pgp) and of the armoured file (.asc) of the personal trust set.
func quTrust(t testing.TB, bundle string) (pgp, asc string) {
	t.Helper()
	_ = filepath.WalkDir(filepath.Join(bundle, "trust"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".pgp") {
			pgp = p
		}
		if err == nil && strings.HasSuffix(p, ".asc") {
			asc = p
		}
		return nil
	})
	if pgp == "" || asc == "" {
		t.Fatal("no trust set")
	}
	return pgp, asc
}

// quSpec is a way to damage a copy or a bundle, and what the command must say of it.
type quSpec struct {
	name string
	edit func(t *testing.T, c *quCase)
	// pass is what is typed; the default is the passphrase of the key files.
	pass string
	// code is the exit code; the default is 3, the copy did not pass.
	code ExitCode
	// res are the results of the seven steps; for a refusal that has no steps (exit code 4) it is left empty.
	res [7]string
	// codes are the reason codes as the object prints them, "[key-file]".
	codes string
	// step is the number of the step whose reason must hold words, and words is the text that it holds.
	step  int
	words string
}

// quHold runs every spec on a copy of the adoption fx and holds the outcome to it. A copy that is not the kept key never passes,
// whatever else is true, and no word of the outcome names a path or a code.
func quHold(t *testing.T, fx *quFx, specs []quSpec) {
	t.Helper()
	for _, s := range specs {
		t.Run(s.name, func(t *testing.T) {
			c := fx.clone(t)
			s.edit(t, c)
			pass := s.pass
			if pass == "" {
				pass = adNewPass
			}
			code := s.code
			if code == 0 {
				code = ExitRefused
			}
			r := c.json(pass)
			if r.res.code == ExitOK || r.verdict == "passed" {
				t.Fatalf("a copy that is not the kept key passed: %v %q", r.results, r.reasons)
			}
			r.want(t, code, s.res, s.codes)
			if s.step > 0 && !strings.Contains(r.reasons[s.step-1], s.words) {
				t.Errorf("the step %d says %q, want %q", s.step, r.reasons[s.step-1], s.words)
			}
			if code == ExitRefused && r.verdict != "not-passed" {
				t.Errorf("the verdict is %q", r.verdict)
			}
			quWords(t, c, s.name, append(r.reasons[:], r.res.stderr)...)
			if r.results[6] == quFailed {
				quStep7Clean(t, fx.fingerprint, r.reasons[6])
			}
		})
	}
}

// quFail is the results of a run whose step n failed and nothing else did, with the steps 2 and 3 not run.
func quFail(n int) [7]string {
	r := quAllOK
	r[n-1] = quFailed
	return r
}

// quStripSealed takes the sealed files out of the key directory of the case: a run that follows holds the steps that do not depend on them, and the steps 5
// and 6 fail at once, with no derivation of the passphrase.
func quStripSealed(t *testing.T, c *quCase) {
	t.Helper()
	for _, name := range []string{quKeyFile, quRevComp, quRevSupe} {
		if err := os.Remove(filepath.Join(c.keys, name)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}
