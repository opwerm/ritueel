//go:build linux

package cli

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
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/prompt"
)

// check restore through the command, on a bundle and a key directory that a real adoption made with the real key store. The
// adoptions are made once, in the parent test, and each case works on its own copies. The names start with rc.

const (
	rcKeep = "Keep the original key in your own OpenPGP program until a copy has passed the restore check."
	// rcEnd is the end of the adopted key, as the wanted file of the bundle sets it.
	rcEnd = "2029-11-20T00:00:00Z"
	// rcWrong is a passphrase that is long enough and is not the one of the key files.
	rcWrong = "a passphrase that is not the right one"
)

// rcFixture is an adopted key: the bundle, the key directory, and what a test needs to know of the key.
type rcFixture struct {
	bundle, keys string
	fingerprint  string
	secret       []byte
	// the export that was adopted, and the plan that ran: the path of the plan in the bundle and its digest
	export, plan, planDigest string
}

// rcAdopt is a bundle that adopts a key of the variant, with the adoption run with the real key store: a copy of the one adoption of the variant that the binary
// makes (see fixture_shared_test.go). A test that is about the adoption itself uses rcAdoptReal.
func rcAdopt(t *testing.T, variant int) *rcFixture {
	t.Helper()
	return sharedAdopted(t, fmt.Sprintf("rc:%d", variant), func(t *testing.T) *rcFixture { return rcAdoptReal(t, variant) })
}

// rcAdoptReal makes a bundle that adopts a key of the variant, and runs the adoption with the real key store, in the folders of the test.
func rcAdoptReal(t *testing.T, variant int) *rcFixture {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{
		Variant:    variant,
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
	})
	dir := qtBundle(t, k.Fingerprint)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	keys := apKeys(t)
	r := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
	if r.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
	}
	return &rcFixture{bundle: dir, keys: keys, fingerprint: k.Fingerprint, secret: qtSecret(t, k.File), export: file, plan: plan, planDigest: digest}
}

// rcCopyTree copies a folder with the modes of its files and folders.
func rcCopyTree(t testing.TB, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(to, info.Mode().Perm()|0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// rcCase is one case: a copy of the bundle and a copy of the key directory, with a common parent.
type rcCase struct {
	t            *testing.T
	fx           *rcFixture
	root         string
	bundle, keys string
	clock        func() time.Time
	lastReport   []byte
}

func (f *rcFixture) copy(t *testing.T) *rcCase {
	t.Helper()
	root := t.TempDir()
	c := &rcCase{t: t, fx: f, root: root, bundle: filepath.Join(root, "bundle"), keys: filepath.Join(root, "copy")}
	rcCopyTree(t, f.bundle, c.bundle)
	rcCopyTree(t, f.keys, c.keys)
	return c
}

// rcListing is every entry under dir, and dir itself, with its mode, size, modification time and the digest of its bytes.
func rcListing(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		line := fmt.Sprintf("%s %s %d %d", rel, info.Mode(), info.Size(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			line += " " + hex.EncodeToString(sum[:])
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// run runs check restore on the copies, with the passphrase on a descriptor, and the extra arguments. The default
// accepts the two steps that a plain run cannot run: --expect-last was not given, and signed commits are not built.
func (c *rcCase) run(pass string, extra ...string) result {
	c.t.Helper()
	return c.runAt(nil, pass, extra...)
}

func (c *rcCase) runAt(call *qtCall, pass string, extra ...string) result {
	c.t.Helper()
	args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(c.t, pass)}
	args = append(args, extra...)
	return c.do(call, args...)
}

// do runs the command with a clock that shows one second more at each reading, unless the call has a clock of its own, so that every
// run of a case has a name of its own. The copy of the key directory is never written; the bundle gains the one report of a run that
// reached its verdict, which the output names, and nothing otherwise.
func (c *rcCase) do(call *qtCall, args ...string) result {
	c.t.Helper()
	if call == nil {
		call = qtNewCall()
	}
	if call.Now.IsZero() && call.NowFunc == nil {
		if c.clock == nil {
			c.clock = newTicker(apClock).now
		}
		call.NowFunc = c.clock
	}
	keys, bundle, reports := rcListing(c.t, c.keys), rcBundleListing(c.t, c.bundle), rcReports(c.t, c.bundle)
	res := qtDo(c.t, call, args...)
	crqSame(c.t, "check restore: the copy of the key directory", keys, rcListing(c.t, c.keys))
	crqSame(c.t, "check restore: the bundle outside drills", bundle, rcBundleListing(c.t, c.bundle))
	now := rcReports(c.t, c.bundle)
	named := strings.Contains(res.stdout, "drills/") || strings.Contains(res.stderr, "drills/")
	var added []string
	for n := range now {
		if _, ok := reports[n]; !ok {
			added = append(added, n)
		}
	}
	for n, sum := range reports {
		if now[n] != sum {
			c.t.Errorf("the report %s was changed or removed", n)
		}
	}
	if len(added) > 1 || (len(added) == 1) != named {
		c.t.Errorf("the bundle gained %v and the output names a report: %v\n%s%s", added, named, res.stdout, res.stderr)
	}
	for _, n := range added {
		data, err := os.ReadFile(filepath.Join(c.bundle, "drills", n))
		if err != nil {
			c.t.Fatal(err)
		}
		r, err := files.ReadRestoreReport(data)
		if err != nil {
			c.t.Fatalf("the report is not valid: %v\n%s", err, data)
		}
		if want, _ := files.RestoreReportFile(r.StartedAt); want != n {
			c.t.Errorf("the report %s says it started at %s", n, r.StartedAt)
		}
		c.lastReport = data
		c.scanText(string(data))
	}
	c.scan(res)
	return res
}

// rcBundleListing is the listing of the bundle without its folder drills and without the line of the folder itself, whose
// modification time a new report changes.
func rcBundleListing(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	for _, l := range rcListing(t, dir) {
		if strings.HasPrefix(l, ". ") || strings.HasPrefix(l, "drills ") || strings.HasPrefix(l, "drills/") {
			continue
		}
		out = append(out, l)
	}
	return out
}

// rcReports is the digest of every file of the folder drills by name.
func rcReports(t testing.TB, bundle string) map[string]string {
	t.Helper()
	out := map[string]string{}
	ents, err := os.ReadDir(filepath.Join(bundle, "drills"))
	if err != nil {
		return out
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(bundle, "drills", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		out[e.Name()] = hex.EncodeToString(sum[:])
	}
	return out
}

var rcAccept = []string{"--accept-not-run", "2", "--accept-not-run", "3"}

// scan looks for what no output may hold: the passphrases, the paths of the folders, and the secret numbers of the key.
func (c *rcCase) scan(res result) {
	c.t.Helper()
	c.scanText(res.stdout, res.stderr)
}

func (c *rcCase) scanText(outs ...string) {
	c.t.Helper()
	texts := []string{adNewPass, adExportPass, rcWrong, c.keys, c.root, filepath.Base(c.keys) + "/"}
	for _, out := range outs {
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

// steps decodes the member steps of the JSON object into (n, result) pairs and the reasons by number.
func rcSteps(t testing.TB, res result) (results [7]string, reasons [7]string, obj map[string]any) {
	t.Helper()
	tt := t.(*testing.T)
	obj = object(tt, res.stdout)
	list, ok := obj["steps"].([]any)
	if !ok || len(list) != 7 {
		t.Fatalf("the steps: %v", obj["steps"])
	}
	for i, e := range list {
		m := e.(map[string]any)
		if n, _ := m["n"].(interface{ String() string }); n == nil || n.String() != fmt.Sprint(i+1) {
			t.Fatalf("the step %d: %v", i+1, m)
		}
		results[i], _ = m["result"].(string)
		reasons[i], _ = m["reason"].(string)
	}
	return results, reasons, obj
}

func rcWant(t testing.TB, got [7]string, want ...string) {
	t.Helper()
	if !slices.Equal(got[:], want) {
		t.Errorf("the results are %v, want %v", got, want)
	}
}

// The whole of the command with the real key store, on whole copies and on copies that are not whole.
func TestCheckRestoreOfACopyOfAnAdoptedKey(t *testing.T) {
	fx := rcAdopt(t, 0)
	other := rcAdopt(t, 1)
	const passed, failed, notRun = "passed", "failed", "not-run"

	t.Run("a whole copy passes, and nothing is written", func(t *testing.T) {
		c := fx.copy(t)
		res := c.run(adNewPass, rcAccept...)
		if res.code != ExitOK || res.stderr != "" {
			t.Fatalf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
		for _, line := range []string{
			"1. The ceremony records: passed\n",
			"2. The last digest: not run, accepted (--expect-last was not given)\n",
			"3. The signed commits: not run, accepted (the check of signed commits is not built yet)\n",
			"4. The key and what expires: passed\n",
			"5. The key file: passed\n",
			"6. The revocation files: passed\n",
			"7. The trust files: passed\n",
			"The copy passed the restore check.\n",
			"It holds the adopted key, fingerprint " + fx.fingerprint + ", and its recorded revocations, and they opened with the passphrase that was typed. Compare that fingerprint with the one you know for your key.\n",
			"The newest ceremony record of the bundle has the digest ",
			"The bundle itself was not held to a digest that you kept apart from it (--expect-last), so this shows that the copy matches this bundle, not that the bundle is the one you made.\n",
			"It does not show that another copy is the same: run this check on each copy.\n",
			"It does not decide whether the original key may be removed from your own OpenPGP program.\n",
		} {
			if !strings.Contains(res.stdout, line) {
				t.Errorf("the output lacks %q:\n%s", line, res.stdout)
			}
		}
		j := c.runAt(nil, adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, _, obj := rcSteps(t, j)
		rcWant(t, results, passed, notRun, notRun, passed, passed, passed, passed)
		if j.code != ExitOK || obj["verdict"] != "passed" || obj["fingerprint"] != fx.fingerprint || obj["outcome"] != "done" || obj["command"] != "check" {
			t.Errorf("(%d) %v", int(j.code), obj)
		}
		if last, _ := obj["last_record_sha256"].(string); len(last) != 64 {
			t.Errorf("last_record_sha256: %v", obj["last_record_sha256"])
		}
		for _, e := range obj["steps"].([]any) {
			m := e.(map[string]any)
			if m["result"] == notRun && m["accepted"] != true {
				t.Errorf("an accepted step: %v", m)
			}
		}
	})

	t.Run("a copy of the key directory that cannot be written passes too, and the report goes into the bundle", func(t *testing.T) {
		c := fx.copy(t)
		// no write permission on the copy and on the key files
		var paths []string
		for _, root := range []string{c.keys} {
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err == nil {
					paths = append(paths, p)
				}
				return nil
			})
		}
		slices.Reverse(paths)
		for _, p := range paths {
			info, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.IsDir() {
				continue
			}
			if err := os.Chmod(p, 0o400); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range paths {
			if info, err := os.Lstat(p); err == nil && info.IsDir() {
				if err := os.Chmod(p, 0o500); err != nil {
					t.Fatal(err)
				}
			}
		}
		t.Cleanup(func() {
			for _, p := range paths {
				if info, err := os.Lstat(p); err == nil && info.IsDir() {
					_ = os.Chmod(p, 0o700)
				}
			}
		})
		res := c.run(adNewPass, rcAccept...)
		if res.code != ExitOK {
			t.Fatalf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
	})

	t.Run("a bundle that cannot be written ends with exit 1 and no report, and the verdict is still said", func(t *testing.T) {
		c := fx.copy(t)
		if err := os.Chmod(c.bundle, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(c.bundle, 0o700) })
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		o := object(t, res.stdout)
		msg, _ := o["error"].(string)
		if res.code != ExitFailure || !strings.Contains(msg, "the copy passed the restore check, but no report was written: the bundle folder cannot be written to") ||
			o["verdict"] != "passed" || o["advice"] != nil || o["report"] != nil || strings.Contains(res.stderr, "Keep the original") {
			t.Errorf("a pass: (%d, %q) %v", int(res.code), res.stderr, o)
		}
		if steps, _ := o["steps"].([]any); len(steps) != 7 {
			t.Errorf("the steps are not said: %v", o["steps"])
		}
		text := c.run(adNewPass, rcAccept...)
		if text.code != ExitFailure || !strings.Contains(text.stdout, "The copy passed the restore check.\n") || strings.Contains(text.stdout, "Report written") {
			t.Errorf("text: (%d, %q)", int(text.code), text.stdout)
		}
		// a copy that did not pass says so, and the advice stays
		_ = os.Remove(filepath.Join(c.keys, "A.revocation.compromised.pgp.age"))
		bad := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		o = object(t, bad.stdout)
		msg, _ = o["error"].(string)
		if bad.code != ExitFailure || !strings.Contains(msg, "the copy did not pass the restore check, and no report was written: the bundle folder cannot be written to. "+rcKeep) ||
			o["verdict"] != "not-passed" || o["advice"] != rcKeep || o["report"] != nil {
			t.Errorf("not passed: (%d, %q) %v", int(bad.code), bad.stderr, o)
		}
	})

	t.Run("a run that reaches a verdict writes one report with the members of the page and nothing of the bundle but two values", func(t *testing.T) {
		c := fx.copy(t)
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		o := object(t, res.stdout)
		r, err := files.ReadRestoreReport(c.lastReport)
		if err != nil {
			t.Fatal(err)
		}
		name, _ := files.RestoreReportFile(r.StartedAt)
		if res.code != ExitOK || o["report"] != "drills/"+name {
			t.Fatalf("(%d) %v", int(res.code), o)
		}
		t.Logf("a report as written by the test:\n%s", c.lastReport)
		if r.Kind != "restore" || r.Version != 1 || r.Outcome != "passed" || r.Fingerprint != fx.fingerprint || len(r.LastRecordSHA256) != 64 ||
			r.Ritueel.Version != buildinfo.Read().Version || r.Ritueel.OSArch != runtime.GOOS+"/"+runtime.GOARCH || r.Ritueel.SHA256 != rcSelfDigest(t) {
			t.Errorf("the report: %+v", r)
		}
		started, _ := time.Parse(time.RFC3339, r.StartedAt)
		finished, _ := time.Parse(time.RFC3339, r.FinishedAt)
		if started.Before(apClock) || finished.Before(started) {
			t.Errorf("the times come from the clock of the command: %s %s", r.StartedAt, r.FinishedAt)
		}
		for i, s := range r.Steps {
			if st, _ := time.Parse(time.RFC3339, s.StartedAt); st.Before(started) || st.After(finished) || s.DurationMS%1000 != 0 || s.N != int64(i+1) {
				t.Errorf("step %d: %+v", i+1, s)
			}
		}
		for _, i := range []int{1, 2} {
			if s := r.Steps[i]; s.Result != "not-run" || !s.Accepted || len(s.Reasons) != 1 || s.Reasons[0] != "not-run" {
				t.Errorf("step %d: %+v", i+1, s)
			}
		}
		for _, st := range r.Steps {
			if st.Result == "not-run" && st.DurationMS != 0 {
				t.Errorf("a step that did not run has a duration: %+v", st)
			}
		}
		// the text names the report, in the line that follows the verdict
		again := c.run(adNewPass, rcAccept...)
		if again.code != ExitOK || !strings.Contains(again.stdout, "\nReport written: drills/") || !strings.HasSuffix(again.stdout, "-restore.json\n") {
			t.Errorf("text: %q", again.stdout)
		}
		if n := len(rcReports(t, c.bundle)); n != 2 {
			t.Errorf("%d reports after two runs", n)
		}
	})

	t.Run("the member ritueel is the member of the plan, filled as the plan fills it, and a program that cannot be described writes no report", func(t *testing.T) {
		c := fx.copy(t)
		want := buildinfo.Program{Version: "v9.9.9", OSArch: "linux/amd64", SHA256: strings.Repeat("e", 64)}
		run := func(self func() (buildinfo.Program, error)) result {
			var stdout bytes.Buffer
			stderr := &qtLocked{}
			args := append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, rcAccept...)
			env, p := guarded(t, Env{Harden: hardenOK, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: stderr, Build: testBuild, Self: self, Now: newTicker(apClock).now})
			code := Run(context.Background(), args, env)
			p.ran(args, code)
			return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
		}
		res := run(func() (buildinfo.Program, error) { return want, nil })
		reports := rcReports(t, c.bundle)
		if res.code != ExitOK || len(reports) != 1 {
			t.Fatalf("(%d, %q) %v", int(res.code), res.stderr, reports)
		}
		for name := range reports {
			data, _ := os.ReadFile(filepath.Join(c.bundle, "drills", name))
			r, err := files.ReadRestoreReport(data)
			if err != nil || *r.Ritueel != want {
				t.Errorf("%v: %+v", err, r)
			}
			t.Logf("the member as written: %s", regexp.MustCompile(`"ritueel":\{[^}]*\}`).Find(data))
		}
		d := fx.copy(t)
		c = d
		res = run(func() (buildinfo.Program, error) {
			return buildinfo.Program{}, errors.New("the program cannot be found")
		})
		if o := object(t, res.stdout); res.code != ExitFailure || len(rcReports(t, d.bundle)) != 0 || o["verdict"] != "passed" || o["advice"] != nil ||
			!strings.Contains(o["error"].(string), "the copy passed the restore check, but no report was written: the report could not be written") {
			t.Errorf("(%d, %q) %v", int(res.code), res.stderr, o)
		}
		// the same words for a cause that looks like a fault of the folder, and for a program description that panics
		for name, self := range map[string]func() (buildinfo.Program, error){
			"a permission": func() (buildinfo.Program, error) {
				return buildinfo.Program{}, fmt.Errorf("the program file: %w", fs.ErrPermission)
			},
			"a panic": func() (buildinfo.Program, error) { panic("the description failed") },
		} {
			e := fx.copy(t)
			c = e
			res = run(self)
			o := object(t, res.stdout)
			if msg, _ := o["error"].(string); res.code != ExitFailure || len(rcReports(t, e.bundle)) != 0 || o["verdict"] != "passed" ||
				!strings.Contains(msg, "but no report was written: the report could not be written") || strings.Contains(msg, "cannot be written to") {
				t.Errorf("%s: (%d, %q) %v", name, int(res.code), res.stderr, o)
			}
		}
	})

	t.Run("a copy that failed and a copy that is incomplete each have their outcome", func(t *testing.T) {
		c := fx.copy(t)
		inc := c.run(adNewPass, "--output", "json")
		r, err := files.ReadRestoreReport(c.lastReport)
		if err != nil || inc.code != ExitRefused || r.Outcome != "incomplete" || r.Steps[1].Accepted || r.Steps[1].Reasons[0] != "not-run" {
			t.Errorf("incomplete: (%d) %+v %v", int(inc.code), r, err)
		}
		_ = os.Remove(filepath.Join(c.keys, "A.revocation.compromised.pgp.age"))
		bad := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		r, err = files.ReadRestoreReport(c.lastReport)
		if err != nil || bad.code != ExitRefused || r.Outcome != "failed" || r.Steps[5].Result != "failed" || fmt.Sprint(r.Steps[5].Reasons) != "[revocation-file]" {
			t.Errorf("failed: (%d) %+v %v", int(bad.code), r, err)
		}
		if o := object(t, bad.stdout); o["report"] == nil {
			t.Errorf("the object of a failed check names no report: %v", o)
		}
		if strings.Contains(string(c.lastReport), "compromised") || strings.Contains(string(c.lastReport), "not in the copy") {
			t.Errorf("a word is in the report: %s", c.lastReport)
		}
	})

	t.Run("a history that is not clean is a verdict with a report that holds no value of the bundle", func(t *testing.T) {
		c := fx.copy(t)
		_ = os.Remove(filepath.Join(c.bundle, "roots", "A", "root.json"))
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		r, err := files.ReadRestoreReport(c.lastReport)
		if err != nil || res.code != ExitRefused || r.Outcome != "failed" || r.Fingerprint != "" || r.LastRecordSHA256 != "" || r.Steps[0].Result != "failed" {
			t.Errorf("(%d) %+v %v", int(res.code), r, err)
		}
		for _, st := range r.Steps[1:] {
			if st.DurationMS != 0 {
				t.Errorf("a step that did not run has a duration: %+v", st)
			}
		}
	})

	t.Run("no verdict, no report: exit 4, exit 1, usage and a bundle with nothing to check", func(t *testing.T) {
		c := fx.copy(t)
		before := len(rcReports(t, c.bundle))
		runs := map[string]result{
			"a wrong passphrase":   c.run(rcWrong, rcAccept...),
			"a key directory":      c.do(nil, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", filepath.Join(c.root, "none"), "--passphrase-fd", adPipe(t, adNewPass)}, rcAccept...)...),
			"a source that is cut": c.run(adNewPass+"\nsurplus", rcAccept...),
			"a usage error":        c.do(nil, "--dir", c.bundle, "check", "restore", "--passphrase-fd", adPipe(t, adNewPass)),
			"no terminal":          c.do(nil, "--dir", c.bundle, "check", "restore", "--key-dir", c.keys),
		}
		for name, res := range runs {
			if res.code == ExitOK || res.code == ExitRefused && strings.Contains(res.stdout, "Report written") {
				t.Errorf("%s: (%d, %q)", name, int(res.code), res.stdout)
			}
		}
		n := fx.copy(t)
		for _, d := range []string{"history", "trust", "roots"} {
			_ = os.RemoveAll(filepath.Join(n.bundle, d))
		}
		if res := n.run(adNewPass, rcAccept...); res.code != ExitRefused || len(rcReports(t, n.bundle)) != 0 {
			t.Errorf("no adoption: (%d, %q)", int(res.code), res.stderr)
		}
		if len(rcReports(t, c.bundle)) != before {
			t.Error("a run that reached no verdict wrote a report")
		}
		if _, err := os.Stat(filepath.Join(n.bundle, "drills")); err == nil {
			t.Error("the folder drills was made for a run with nothing to check")
		}
	})

	t.Run("a report is never replaced: a second report of the same second is a failure", func(t *testing.T) {
		c := fx.copy(t)
		call := func() *qtCall { k := qtNewCall(); k.Now = apClock; return k }
		first := c.runAt(call(), adNewPass, rcAccept...)
		kept := c.lastReport
		second := c.runAt(call(), adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		o := object(t, second.stdout)
		msg, _ := o["error"].(string)
		if first.code != ExitOK || second.code != ExitFailure || !strings.Contains(msg, "the copy passed the restore check, but no report was written: a report of that name exists already") || o["advice"] != nil {
			t.Errorf("(%d) (%d, %q)", int(first.code), int(second.code), msg)
		}
		if len(rcReports(t, c.bundle)) != 1 || !bytes.Equal(kept, c.lastReport) {
			t.Error("the first report was changed, or a second was written")
		}
	})

	t.Run("the rest of the tool does not mind the reports", func(t *testing.T) {
		c := fx.copy(t)
		commands := map[string][]string{
			"check history":     {"--dir", c.bundle, "check", "history"},
			"check request":     {"--dir", c.bundle, "check", "request", "a-request"},
			"apply --plan-only": {"--dir", c.bundle, "apply", "--plan-only"},
		}
		take := func() map[string]result {
			out := map[string]result{}
			for name, args := range commands {
				out[name] = qtDo(t, nil, args...)
			}
			return out
		}
		before := take()
		for i := 0; i < 2; i++ {
			if res := c.run(adNewPass, rcAccept...); res.code != ExitOK {
				t.Fatalf("the check: (%d, %q)", int(res.code), res.stderr)
			}
		}
		if len(rcReports(t, c.bundle)) != 2 {
			t.Fatal("two reports were expected")
		}
		for name, got := range take() {
			if got != before[name] {
				t.Errorf("%s changed with the reports under drills:\nbefore %+v\nafter  %+v", name, before[name], got)
			}
		}
		if before["check history"].code != ExitOK {
			t.Errorf("check history: %+v", before["check history"])
		}
		fsys, err := fsx.OpenFS(c.bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys.Close() }()
		if st, err := personalstate.Read(context.Background(), fsys); err != nil || st == nil {
			t.Errorf("the state of the key with reports under drills: %v", err)
		}
	})

	t.Run("a wrong passphrase is exit 4, wrong-passphrase, and it is not asked again", func(t *testing.T) {
		c := fx.copy(t)
		res := c.run(rcWrong, append([]string{"--output", "json"}, rcAccept...)...)
		obj := object(t, res.stdout)
		if res.code != ExitBackend || obj["outcome"] != "refused" || fmt.Sprint(obj["reasons"]) != "[wrong-passphrase]" {
			t.Fatalf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "that passphrase did not open the key file") {
			t.Errorf("stderr: %q", res.stderr)
		}
		// a passphrase that the rules refuse cannot be the one of the key files either
		short := c.run("too short", rcAccept...)
		if short.code != ExitBackend || !strings.Contains(short.stderr, "that passphrase is not accepted") {
			t.Errorf("a short passphrase: (%d, %q)", int(short.code), short.stderr)
		}
	})

	t.Run("a key file of another key", func(t *testing.T) {
		c := fx.copy(t)
		swap, err := os.ReadFile(filepath.Join(other.keys, "A.openpgp.key.age"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.keys, "A.openpgp.key.age"), swap, 0o600); err != nil {
			t.Fatal(err)
		}
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, reasons, obj := rcSteps(t, res)
		rcWant(t, results, passed, notRun, notRun, passed, failed, passed, passed)
		if res.code != ExitRefused || !strings.Contains(reasons[4], "holds another key than the adopted one") || fmt.Sprint(obj["reasons"]) != "[key-file]" || obj["verdict"] != "not-passed" {
			t.Errorf("(%d) %v %v", int(res.code), reasons, obj)
		}
	})

	t.Run("a key file that is removed", func(t *testing.T) {
		c := fx.copy(t)
		if err := os.Remove(filepath.Join(c.keys, "A.openpgp.key.age")); err != nil {
			t.Fatal(err)
		}
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, reasons, _ := rcSteps(t, res)
		rcWant(t, results, passed, notRun, notRun, passed, failed, passed, passed)
		if res.code != ExitRefused || reasons[4] != "the key file is not in the copy" {
			t.Errorf("(%d) %q", int(res.code), reasons[4])
		}
	})

	for name, c := range map[string]struct {
		edit  func(t *testing.T, copy, other string)
		words string
	}{
		"a revocation file that is removed": {func(t *testing.T, copy, _ string) {
			if err := os.Remove(filepath.Join(copy, "A.revocation.compromised.pgp.age")); err != nil {
				t.Fatal(err)
			}
		}, "the revocation file for compromised is not in the copy"},
		"a revocation file swapped with the one of the other reason": {func(t *testing.T, copy, _ string) {
			a, b := filepath.Join(copy, "A.revocation.compromised.pgp.age"), filepath.Join(copy, "A.revocation.superseded.pgp.age")
			da, _ := os.ReadFile(a)
			db, _ := os.ReadFile(b)
			if err := os.WriteFile(a, db, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(b, da, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the revocation file for compromised is not the revocation whose digest the bundle holds; the revocation file for superseded is not the revocation whose digest the bundle holds"},
		"a revocation file of another key": {func(t *testing.T, copy, other string) {
			d, err := os.ReadFile(filepath.Join(other, "A.revocation.compromised.pgp.age"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(copy, "A.revocation.compromised.pgp.age"), d, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the revocation file for compromised is not the revocation whose digest the bundle holds"},
		"an extra revocation file": {func(t *testing.T, copy, _ string) {
			d, err := os.ReadFile(filepath.Join(copy, "A.revocation.superseded.pgp.age"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(copy, "A.revocation.retired.pgp.age"), d, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the copy holds a revocation file for retired that root.json does not list"},
		"a revocation file that is not encrypted under the passphrase": {func(t *testing.T, copy, _ string) {
			if err := os.WriteFile(filepath.Join(copy, "A.revocation.compromised.pgp.age"), []byte("not an age file"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the revocation file for compromised is not of the form that ritueel keeps, or is damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			cp := fx.copy(t)
			c.edit(t, cp.keys, other.keys)
			res := cp.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
			results, reasons, obj := rcSteps(t, res)
			rcWant(t, results, passed, notRun, notRun, passed, passed, failed, passed)
			if res.code != ExitRefused || reasons[5] != c.words || fmt.Sprint(obj["reasons"]) != "[revocation-file]" {
				t.Errorf("(%d) %q\nwant %q", int(res.code), reasons[5], c.words)
			}
		})
	}

	t.Run("a revocation file under another passphrase than the key file fails its step and not the passphrase", func(t *testing.T) {
		c := fx.copy(t)
		rcResealRevocation(t, c, "compromised", "another passphrase of the test")
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, reasons, _ := rcSteps(t, res)
		rcWant(t, results, passed, notRun, notRun, passed, passed, failed, passed)
		if res.code != ExitRefused || reasons[5] != "the revocation file for compromised did not open with the passphrase that opened another file of the copy" {
			t.Errorf("(%d) %q", int(res.code), reasons[5])
		}
	})

	t.Run("a damaged certificate in the bundle stops at the history, and the key directory is not opened", func(t *testing.T) {
		c := fx.copy(t)
		var cert string
		_ = filepath.WalkDir(filepath.Join(c.bundle, "trust"), func(p string, d fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, ".pgp") {
				cert = p
			}
			return nil
		})
		b, err := os.ReadFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)/2] ^= 0xff
		if err := os.WriteFile(cert, b, 0o644); err != nil {
			t.Fatal(err)
		}
		in := &qtCount{r: strings.NewReader(adNewPass + "\n")}
		call := qtNewCall()
		call.Stdin = in
		res := c.do(call, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0"}, rcAccept...)...)
		results, reasons, obj := rcSteps(t, res)
		rcWant(t, results, failed, notRun, notRun, notRun, notRun, notRun, notRun)
		if res.code != ExitRefused || !strings.Contains(reasons[0], "the history is not clean") || fmt.Sprint(obj["reasons"]) != "[history not-run]" {
			t.Errorf("(%d) %q %v", int(res.code), reasons[0], obj["reasons"])
		}
		if in.reads.Load() != 0 {
			t.Errorf("the passphrase was read %d times for a bundle that fails at step 1", in.reads.Load())
		}
	})

	t.Run("an open attempt", func(t *testing.T) {
		c := fx.copy(t)
		var attempt string
		_ = filepath.WalkDir(filepath.Join(c.bundle, "history"), func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Name() == "attempt.json" {
				attempt = p
			}
			return nil
		})
		b, err := os.ReadFile(attempt)
		if err != nil {
			t.Fatal(err)
		}
		folder := filepath.Join(c.bundle, "history", "20261121T000000Z-apply")
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "attempt.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, reasons, obj := rcSteps(t, res)
		if res.code != ExitRefused || results[3] != failed || reasons[3] != "1 ceremony attempt is open: no record settles it" || fmt.Sprint(obj["reasons"]) != "[attempt-open]" {
			t.Errorf("(%d) %v %q %v", int(res.code), results, reasons[3], obj["reasons"])
		}
		if results[4] != passed || results[5] != passed {
			t.Errorf("the key steps are independent of the attempt: %v", results)
		}
	})

	t.Run("a key that ends within 30 days, by the clock of the command", func(t *testing.T) {
		end, _ := time.Parse(time.RFC3339, rcEnd)
		for name, c := range map[string]struct {
			now    time.Time
			failed bool
			words  string
		}{
			"31 days before the end":                {end.Add(-31 * 24 * time.Hour), false, ""},
			"30 days before the end, to the second": {end.Add(-30 * 24 * time.Hour), false, ""},
			"one second less than 30 days":          {end.Add(-30*24*time.Hour + time.Second), true, "the key ends on 2029-11-20, within 30 days"},
			"after the end":                         {end.Add(time.Hour), true, "the key ended on 2029-11-20"},
		} {
			t.Run(name, func(t *testing.T) {
				cp := fx.copy(t)
				call := qtNewCall()
				call.Now = c.now
				res := cp.runAt(call, adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
				results, reasons, obj := rcSteps(t, res)
				if c.failed {
					if res.code != ExitRefused || results[3] != failed || reasons[3] != c.words || fmt.Sprint(obj["reasons"]) != "[key-ending]" {
						t.Errorf("(%d) %v %q %v", int(res.code), results, reasons[3], obj["reasons"])
					}
				} else if res.code != ExitOK || results[3] != passed {
					t.Errorf("(%d) %v %q", int(res.code), results, reasons[3])
				}
			})
		}
	})

	t.Run("--expect-last, right and wrong", func(t *testing.T) {
		c := fx.copy(t)
		var last string
		_ = filepath.WalkDir(filepath.Join(c.bundle, "history"), func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Name() == "record.json" {
				b, _ := os.ReadFile(p)
				sum := sha256.Sum256(b)
				last = hex.EncodeToString(sum[:])
			}
			return nil
		})
		res := c.run(adNewPass, "--expect-last", last, "--accept-not-run", "3", "--output", "json")
		results, _, obj := rcSteps(t, res)
		rcWant(t, results, passed, passed, notRun, passed, passed, passed, passed)
		if res.code != ExitOK || obj["last_record_sha256"] != last {
			t.Errorf("right: (%d) %v", int(res.code), obj)
		}
		txt := c.run(adNewPass, "--expect-last", last, "--accept-not-run", "3")
		if !strings.Contains(txt.stdout, "The newest ceremony record of the bundle has the digest "+last+".\n") || strings.Contains(txt.stdout, "not held to a digest that you kept apart") {
			t.Errorf("the text of a pass with --expect-last: %q", txt.stdout)
		}
		wrong := strings.Repeat("0", 64)
		res = c.run(adNewPass, "--expect-last", wrong, "--accept-not-run", "3", "--accept-not-run", "2", "--output", "json")
		results, reasons, obj := rcSteps(t, res)
		rcWant(t, results, passed, failed, notRun, passed, passed, passed, passed)
		if res.code != ExitRefused || reasons[1] != "the digest of the newest record is not the one that was given" || fmt.Sprint(obj["reasons"]) != "[last-digest]" {
			t.Errorf("wrong: (%d) %q %v", int(res.code), reasons[1], obj)
		}
		for _, bad := range []string{strings.ToUpper(last), last[:8], last + "0"} {
			if r := c.run(adNewPass, "--expect-last", bad); r.code != ExitUsage {
				t.Errorf("%q: (%d, %q)", bad, int(r.code), r.stderr)
			}
		}
	})

	t.Run("a step that did not run stops the copy unless it is accepted by its number", func(t *testing.T) {
		c := fx.copy(t)
		res := c.run(adNewPass, "--output", "json")
		_, _, obj := rcSteps(t, res)
		if res.code != ExitRefused || obj["verdict"] != "not-passed" || fmt.Sprint(obj["reasons"]) != "[not-run]" ||
			!strings.Contains(res.stderr, "refused: the restore check is not complete, and nothing wrong was found (step 2, the last digest did not run)") {
			t.Errorf("none accepted: (%d, %q) %v", int(res.code), res.stderr, obj)
		}
		text := c.run(adNewPass, "--accept-not-run", "2")
		if text.code != ExitRefused || !strings.Contains(text.stdout, "3. The signed commits: not run (the check of signed commits is not built yet)\n") ||
			!strings.Contains(text.stdout, "\nThe check is not complete, so the copy has not passed it yet. Nothing wrong was found.\n"+
				"Step 3, the signed commits, did not run: this check is not built yet, so accept it with --accept-not-run 3.\n"+
				"Run the check again with the full line that apply printed:\n  "+runAgainLine+"\n"+rcKeep+"\n") ||
			strings.Contains(text.stdout, "did not pass") {
			t.Errorf("one accepted: (%d, %q)", int(text.code), text.stdout)
		}
		if res := c.run(adNewPass, append([]string{"--accept-not-run", "2", "--accept-not-run", "3"}, "--accept-not-run", "3")...); res.code != ExitOK {
			t.Errorf("a number twice: (%d, %q)", int(res.code), res.stderr)
		}
		// accepting a step that failed does not pass it
		d := fx.copy(t)
		_ = os.Remove(filepath.Join(d.keys, "A.revocation.compromised.pgp.age"))
		if res := d.run(adNewPass, append([]string{"--accept-not-run", "6"}, rcAccept...)...); res.code != ExitRefused || !strings.Contains(res.stderr, "(step 6, the revocation files)") ||
			!strings.Contains(res.stdout, "The copy did not pass the restore check. ") || strings.Contains(res.stdout+res.stderr, "not complete") {
			t.Errorf("a failed step that was accepted: (%d, %q)", int(res.code), res.stderr)
		}
		for _, bad := range []string{"0", "8", "x", "01", "-1", ""} {
			if r := c.run(adNewPass, "--accept-not-run", bad); r.code != ExitUsage {
				t.Errorf("--accept-not-run %q: (%d, %q)", bad, int(r.code), r.stderr)
			}
		}
	})

	t.Run("no terminal and no descriptor is a usage error, and nothing is read", func(t *testing.T) {
		c := fx.copy(t)
		in := &qtCount{r: strings.NewReader(adNewPass + "\n")}
		term := &qtFakeTerm{}
		call := qtNewCall()
		call.Stdin, call.Terminal = in, term
		res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, rcAccept...)...)
		if res.code != ExitUsage || !strings.Contains(res.stderr, "standard input is not a terminal: run it at a terminal, or give the passphrase with --passphrase-fd N") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		if in.reads.Load() != 0 || term.calls.Load() != 0 {
			t.Errorf("reads %d, terminal calls %d", in.reads.Load(), term.calls.Load())
		}
		for name, args := range map[string][]string{
			"no --key-dir":        {"--dir", c.bundle, "check", "restore", "--passphrase-fd", "0"},
			"an argument":         {"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0", "extra"},
			"--key-dir twice":     {"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--key-dir", c.keys, "--passphrase-fd", "0"},
			"--passphrase-fd 1":   {"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "1"},
			"--expect-last twice": {"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0", "--expect-last", strings.Repeat("a", 64), "--expect-last", strings.Repeat("a", 64)},
		} {
			call := qtNewCall()
			call.Stdin = &qtCount{r: strings.NewReader(adNewPass + "\n")}
			if r := c.do(call, args...); r.code != ExitUsage {
				t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
			}
		}
	})

	t.Run("the passphrase is typed once at a terminal, with no second typing", func(t *testing.T) {
		c := fx.copy(t)
		term := &rcTerm{lines: [][]byte{[]byte(adNewPass)}}
		call := qtNewCall()
		call.Terminal = term
		res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, rcAccept...)...)
		if res.code != ExitOK {
			t.Fatalf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
		if term.asked != 1 || strings.Count(term.written, "Passphrase of the key file") != 1 || strings.Contains(term.written, "Again") {
			t.Errorf("the terminal was asked %d times: %q", term.asked, term.written)
		}
		// a wrong one typed is exit 4 and is not asked again
		term = &rcTerm{lines: [][]byte{[]byte(rcWrong), []byte(adNewPass)}}
		call = qtNewCall()
		call.Terminal = term
		res = c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, rcAccept...)...)
		if res.code != ExitBackend || term.asked != 1 {
			t.Errorf("a wrong passphrase: (%d, %q) asked %d", int(res.code), res.stderr, term.asked)
		}
		// an interrupt at the prompt ends the command at once
		term = &rcTerm{interrupt: true}
		call = qtNewCall()
		call.Terminal = term
		res = c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, rcAccept...)...)
		if res.code != ExitFailure || !strings.Contains(res.stderr, "interrupted") || term.asked != 1 || !term.restored {
			t.Errorf("an interrupt: (%d, %q) asked %d restored %v", int(res.code), res.stderr, term.asked, term.restored)
		}
	})

	t.Run("a key directory that is refused or cannot be read is exit 4, key-dir, with no path", func(t *testing.T) {
		c := fx.copy(t)
		inside := filepath.Join(c.bundle, "copy-in-the-bundle")
		rcCopyTree(t, c.keys, inside)
		missing := filepath.Join(c.root, "no-such-folder")
		unreadable := filepath.Join(t.TempDir(), "no-access")
		rcCopyTree(t, c.keys, unreadable)
		if err := os.Chmod(unreadable, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o700) })
		for name, dir := range map[string]string{"inside the bundle": inside, "missing": missing, "without any access": unreadable} {
			res := c.do(nil, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", dir, "--passphrase-fd", adPipe(t, adNewPass)}, rcAccept...)...)
			obj := object(t, res.stdout)
			if res.code != ExitBackend || fmt.Sprint(obj["reasons"]) != "[key-dir]" {
				t.Errorf("%s: (%d, %q, %q)", name, int(res.code), res.stdout, res.stderr)
			}
			if strings.Contains(res.stderr, dir) || strings.Contains(res.stderr, "software:") || strings.Contains(res.stderr, "keydir:") {
				t.Errorf("%s: the line shows a path or a package: %q", name, res.stderr)
			}
		}
	})

	t.Run("a key directory that is the bundle folder or contains it is refused before it is opened, and nothing is written", func(t *testing.T) {
		c := fx.copy(t)
		link := filepath.Join(t.TempDir(), "link-to-the-parent")
		if err := os.Symlink(c.root, link); err != nil {
			t.Fatal(err)
		}
		for name, dir := range map[string]string{
			"the parent of the bundle":      c.root,
			"the bundle folder itself":      c.bundle,
			"a link to the parent":          link,
			"the parent with a trailing /.": c.root + "/.",
		} {
			in := &qtCount{r: strings.NewReader(adNewPass + "\n")}
			call := qtNewCall()
			call.Stdin = in
			whole := rcListing(t, c.root)
			res := c.do(call, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", dir, "--passphrase-fd", "0"}, rcAccept...)...)
			crqSame(t, name+": the folders", whole, rcListing(t, c.root))
			o := object(t, res.stdout)
			if res.code != ExitBackend || fmt.Sprint(o["reasons"]) != "[key-dir]" || o["advice"] != rcKeep || o["report"] != nil ||
				!strings.Contains(res.stderr, "the bundle folder is the key directory or lies inside it, so the report of the check would be written into the copy") ||
				!strings.Contains(res.stderr, rcKeep) {
				t.Errorf("%s: (%d, %q) %v", name, int(res.code), res.stderr, o)
			}
			if in.reads.Load() != 0 {
				t.Errorf("%s: the passphrase was read", name)
			}
			if strings.Contains(res.stderr, dir) {
				t.Errorf("%s: the line shows the path", name)
			}
		}
		if len(rcReports(t, c.bundle)) != 0 {
			t.Error("a report was written")
		}
		// a copy beside the bundle, and a bundle beside the copy, are fine
		if res := c.run(adNewPass, rcAccept...); res.code != ExitOK {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
	})

	t.Run("the report is written into the folder that was read, also when its path is taken by another folder", func(t *testing.T) {
		c := fx.copy(t)
		fsys, err := fsx.OpenFS(c.bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys.Close() }()
		moved := filepath.Join(c.root, "moved")
		if err := os.Rename(c.bundle, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(c.bundle, 0o755); err != nil {
			t.Fatal(err)
		}
		rep := &ceremony.RestoreReport{StartedAt: apClock, FinishedAt: apClock, Outcome: "passed", Passed: true}
		for i, name := range files.RestoreStepNames {
			rep.Steps = append(rep.Steps, ceremony.RestoreStep{N: i + 1, Name: name, Result: "passed", StartedAt: apClock})
		}
		path, err := writeReport(rep, fsys, func() (buildinfo.Program, error) {
			return buildinfo.Program{Version: "v1", OSArch: "linux/amd64", SHA256: strings.Repeat("a", 64)}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(moved, filepath.FromSlash(path))); err != nil {
			t.Errorf("the report is not in the folder that was read: %v", err)
		}
		if ents, _ := os.ReadDir(c.bundle); len(ents) != 0 {
			t.Errorf("the report went into the folder that took the path: %v", ents)
		}
	})

	t.Run("a bundle that is not personal is refused as not applicable", func(t *testing.T) {
		dir, keys := arBundle(t)
		path, digest := arPlan(t, apClock, dir, "--key-dir", keys)
		if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", dir, "apply", path, "--key-dir", keys, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the first apply: %d %s", r.code, r.stderr)
		}
		c := &rcCase{t: t, fx: fx, root: filepath.Dir(dir), bundle: dir, keys: keys}
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		obj := object(t, res.stdout)
		if res.code != ExitRefused || fmt.Sprint(obj["reasons"]) != "[not-personal]" || !strings.Contains(res.stderr, "this is not a personal bundle: it holds a root list, and only a personal bundle holds an adopted key") {
			t.Errorf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
	})

	t.Run("a personal bundle with no completed adoption is refused, and the bundle says which", func(t *testing.T) {
		c := fx.copy(t)
		if err := os.RemoveAll(filepath.Join(c.bundle, "history")); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(c.bundle, "trust")); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(c.bundle, "roots")); err != nil {
			t.Fatal(err)
		}
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		obj := object(t, res.stdout)
		if res.code != ExitRefused || fmt.Sprint(obj["reasons"]) != "[no-adoption]" || !strings.Contains(res.stderr, "this personal bundle has no completed adoption of a key") {
			t.Errorf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
	})

	t.Run("a bundle whose files disagree with its record fails the trust files, with the history clean", func(t *testing.T) {
		c := fx.copy(t)
		rcRewriteRecord(t, c.bundle, func(rec *files.Record, root *files.RootJSON) {
			root.Revocations["compromised"] = strings.Repeat("a", 64)
		})
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, reasons, _ := rcSteps(t, res)
		if res.code != ExitRefused {
			t.Fatalf("(%d, %q)", int(res.code), res.stdout)
		}
		if results[0] == passed {
			rcWant(t, results, passed, notRun, notRun, notRun, notRun, notRun, failed)
			if !strings.Contains(reasons[6], "lists other revocations than the record does") {
				t.Errorf("step 7: %q", reasons[6])
			}
		} else {
			t.Logf("the history refused it first: %v %q", results, reasons[0])
		}
		if strings.Contains(reasons[6], "/") || strings.Contains(reasons[6], "root.json") || strings.Contains(reasons[6], fx.fingerprint) {
			t.Errorf("the words of the step 7 hold a path or a name: %q", reasons[6])
		}
		// the fingerprint is the record's claim, not a verified fact: it is in no output of a run that did not verify it
		_, _, obj := rcSteps(t, res)
		if _, has := obj["fingerprint"]; has {
			t.Errorf("the object shows a fingerprint that was not verified: %v", obj)
		}
		if _, has := obj["last_record_sha256"]; has {
			t.Errorf("the object shows a digest of a state that was not verified: %v", obj)
		}
		text := c.run(adNewPass, rcAccept...)
		if strings.Contains(text.stdout, fx.fingerprint) || strings.Contains(text.stderr, fx.fingerprint) {
			t.Errorf("a not-passed run shows the fingerprint: %q %q", text.stdout, text.stderr)
		}
		// the reader gives no state with an error, and says what it had settled under a name that says it is not verified
		fsys, err := fsx.OpenFS(c.bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys.Close() }()
		st, err := personalstate.Read(context.Background(), fsys)
		var pe *personalstate.Error
		if st != nil || !errors.As(err, &pe) || pe.Stage != personalstate.StageFiles || pe.Unverified.Fingerprint != fx.fingerprint || pe.Unverified.Records != 1 {
			t.Errorf("Read: state %v, error %v", st, err)
		}
	})

	t.Run("a bundle with a broken history gives no state either", func(t *testing.T) {
		c := fx.copy(t)
		if err := os.Remove(filepath.Join(c.bundle, "roots", "A", "root.json")); err != nil {
			t.Fatal(err)
		}
		fsys, err := fsx.OpenFS(c.bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys.Close() }()
		st, err := personalstate.Read(context.Background(), fsys)
		var pe *personalstate.Error
		if st != nil || !errors.As(err, &pe) || pe.Stage != personalstate.StageHistory || pe.Report == nil || pe.Unverified.Fingerprint != "" || pe.Unverified.Records != 0 {
			t.Errorf("Read: state %v, error %v", st, err)
		}
		whole := fx.copy(t)
		fsys2, err := fsx.OpenFS(whole.bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys2.Close() }()
		st, err = personalstate.Read(context.Background(), fsys2)
		if err != nil || st == nil || st.Fingerprint != fx.fingerprint || st.Label != "A" {
			t.Errorf("Read of a whole bundle: %v, %v", st, err)
		}
	})

	t.Run("every outcome that is not a pass says to keep the original key, in the text and in the object", func(t *testing.T) {
		c := fx.copy(t)
		json := []string{"--output", "json"}
		// exit 3: a step that did not run
		r3 := c.run(adNewPass, json...)
		_, _, obj := rcSteps(t, r3)
		if r3.code != ExitRefused || obj["advice"] != rcKeep || !strings.Contains(r3.stderr, rcKeep) {
			t.Errorf("exit 3: (%d, %q) %v", int(r3.code), r3.stderr, obj["advice"])
		}
		// exit 4: a wrong passphrase, and a key directory that is not there
		r4 := c.run(rcWrong, append(json, rcAccept...)...)
		if o := object(t, r4.stdout); r4.code != ExitBackend || o["advice"] != rcKeep || !strings.Contains(r4.stderr, rcKeep) {
			t.Errorf("exit 4, wrong passphrase: (%d, %q) %v", int(r4.code), r4.stderr, o)
		}
		gone := c.do(nil, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", filepath.Join(c.root, "none"), "--passphrase-fd", adPipe(t, adNewPass)}, rcAccept...)...)
		if o := object(t, gone.stdout); gone.code != ExitBackend || o["advice"] != rcKeep || !strings.Contains(gone.stderr, rcKeep) {
			t.Errorf("exit 4, key directory: (%d, %q) %v", int(gone.code), gone.stderr, o)
		}
		// exit 1: an interrupt at the prompt, and a descriptor that does not follow its protocol
		for name, run := range map[string]func() result{
			"an interrupt": func() result {
				call := qtNewCall()
				call.Terminal = &rcTerm{interrupt: true}
				return c.do(call, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys}, rcAccept...)...)
			},
			"a descriptor with more than one line": func() result {
				return c.run(adNewPass+"\nsurplus", append(json, rcAccept...)...)
			},
		} {
			r1 := run()
			o := object(t, r1.stdout)
			if msg, _ := o["error"].(string); r1.code != ExitFailure || !strings.Contains(msg, rcKeep) || o["advice"] != rcKeep || !strings.Contains(r1.stderr, rcKeep) {
				t.Errorf("%s: (%d, %q) %v", name, int(r1.code), r1.stderr, o)
			}
		}
		// a bundle that the check does not apply to says that there is nothing to check, and carries the advice too
		n := fx.copy(t)
		_ = os.RemoveAll(filepath.Join(n.bundle, "history"))
		_ = os.RemoveAll(filepath.Join(n.bundle, "trust"))
		_ = os.RemoveAll(filepath.Join(n.bundle, "roots"))
		na := n.run(adNewPass, append(json, rcAccept...)...)
		if o := object(t, na.stdout); na.code != ExitRefused || !strings.Contains(na.stderr, rcKeep) || o["advice"] != rcKeep || !strings.Contains(na.stderr, "nothing to restore-check") {
			t.Errorf("not applicable: (%d, %q) %v", int(na.code), na.stderr, o)
		}
		// the bundle cannot be opened: the folder is not there, a file, or a link
		for name, dir := range map[string]string{
			"a folder that is not there": filepath.Join(c.root, "missing"),
			"a file":                     filepath.Join(c.keys, "A.openpgp.key.age"),
		} {
			// the words of the opening of a folder are those that every command shows (they hold the path that was given), so the
			// scan for paths is not made here
			r := qtDo(t, nil, append([]string{"--dir", dir, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, rcAccept...)...)
			o := object(t, r.stdout)
			if msg, _ := o["error"].(string); r.code != ExitFailure || !strings.Contains(msg, rcKeep) || o["advice"] != rcKeep || !strings.Contains(r.stderr, rcKeep) {
				t.Errorf("%s: (%d, %q) %v", name, int(r.code), r.stderr, o)
			}
		}
	})

	t.Run("after the key file opened and was judged to be another key, a revocation file under another passphrase is named", func(t *testing.T) {
		c := fx.copy(t)
		swap, err := os.ReadFile(filepath.Join(other.keys, "A.openpgp.key.age"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.keys, "A.openpgp.key.age"), swap, 0o600); err != nil {
			t.Fatal(err)
		}
		rcResealRevocation(t, c, "compromised", "another passphrase of the test")
		res := c.run(adNewPass, append([]string{"--output", "json"}, rcAccept...)...)
		results, reasons, _ := rcSteps(t, res)
		rcWant(t, results, passed, notRun, notRun, passed, failed, failed, passed)
		if res.code != ExitRefused || !strings.Contains(reasons[4], "holds another key") || reasons[5] != "the revocation file for compromised did not open with the passphrase that opened another file of the copy" {
			t.Errorf("(%d) %q | %q", int(res.code), reasons[4], reasons[5])
		}
		// a wrong passphrase names the file that did not open
		wrong := c.run(rcWrong, append([]string{"--output", "json"}, rcAccept...)...)
		if wrong.code != ExitBackend || !strings.Contains(wrong.stderr, "that passphrase did not open the key file, or the file is damaged") {
			t.Errorf("(%d, %q)", int(wrong.code), wrong.stderr)
		}
		gone := fx.copy(t)
		_ = os.Remove(filepath.Join(gone.keys, "A.openpgp.key.age"))
		wrong = gone.run(rcWrong, append([]string{"--output", "json"}, rcAccept...)...)
		if wrong.code != ExitBackend || !strings.Contains(wrong.stderr, "that passphrase did not open the revocation file for compromised, or the file is damaged") {
			t.Errorf("a missing key file, a wrong passphrase at the first revocation file: (%d, %q)", int(wrong.code), wrong.stderr)
		}
	})

	t.Run("an acceptance for a step that ran is said in its line", func(t *testing.T) {
		c := fx.copy(t)
		res := c.run(adNewPass, append([]string{"--accept-not-run", "4"}, rcAccept...)...)
		if res.code != ExitOK || !strings.Contains(res.stdout, "4. The key and what expires: passed (accepted, but it ran)\n") {
			t.Errorf("(%d, %q)", int(res.code), res.stdout)
		}
		d := fx.copy(t)
		_ = os.Remove(filepath.Join(d.keys, "A.revocation.compromised.pgp.age"))
		res = d.run(adNewPass, append([]string{"--accept-not-run", "6"}, rcAccept...)...)
		if res.code != ExitRefused || !strings.Contains(res.stdout, "6. The revocation files: failed (the revocation file for compromised is not in the copy) (accepted, but it ran)\n") {
			t.Errorf("(%d, %q)", int(res.code), res.stdout)
		}
	})
}

// rcResealRevocation writes the revocation file of a reason again under another passphrase, with the real key store.
func rcResealRevocation(t *testing.T, c *rcCase, reason, pass string) {
	t.Helper()
	sess, err := software.NewSession(software.ReaderSource(strings.NewReader(adNewPass+"\n")), software.ZeroIsRemembered)
	if err != nil {
		t.Fatal(err)
	}
	st, err := software.Open(software.Config{KeyDir: c.keys, BundleDir: c.bundle, Mode: software.ModePassphrase, Passphrases: sess})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := st.ReadRevocation(context.Background(), "A", reason)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	_ = sess.Close()
	if err := os.Remove(filepath.Join(c.keys, "A.revocation."+reason+".pgp.age")); err != nil {
		t.Fatal(err)
	}
	sess2, err := software.NewSession(software.ReaderSource(strings.NewReader(pass+"\n")), software.ZeroIsChosen)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := software.Open(software.Config{KeyDir: c.keys, BundleDir: c.bundle, Mode: software.ModePassphrase, Passphrases: sess2})
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SaveRevocation("A", reason, sig); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()
	_ = sess2.Close()
}

// rcSelfDigest is the SHA-256 of the file of the running program, as the plan of a ceremony takes it.
func rcSelfDigest(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return files.Digest(b)
}

// rcRewriteRecord changes the root.json of the adopted key with edit, and writes the digest of the new bytes into the record
// that lists it, so that the files agree with each other and only the record's other members disagree.
func rcRewriteRecord(t *testing.T, bundle string, edit func(*files.Record, *files.RootJSON)) {
	t.Helper()
	rootPath := filepath.Join(bundle, "roots", "A", "root.json")
	rb, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := files.ReadRootJSON(rb)
	if err != nil {
		t.Fatal(err)
	}
	var recPath string
	_ = filepath.WalkDir(filepath.Join(bundle, "history"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "record.json" {
			recPath = p
		}
		return nil
	})
	b, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := files.ReadRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	edit(rec, root)
	nb, err := root.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range rec.Artifacts {
		if a.Path == "roots/A/root.json" {
			rec.Artifacts[i].SHA256 = files.Digest(nb)
		}
	}
	rbytes, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, nb, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, rbytes, 0o644); err != nil {
		t.Fatal(err)
	}
}

// rcTerm is a terminal that a test puts into Env.Terminal: it gives the lines in order, one for each entry, and counts what it is
// asked.
type rcTerm struct {
	lines     [][]byte
	interrupt bool
	asked     int
	written   string
	restored  bool
}

func (r *rcTerm) IsTerminal() bool { return true }
func (r *rcTerm) Write(s string) error {
	r.written += s
	return nil
}
func (r *rcTerm) Hide(context.Context) (prompt.Hidden, error) { return &rcHidden{t: r}, nil }

type rcHidden struct {
	t   *rcTerm
	hit bool
}

func (h *rcHidden) ReadLine() ([]byte, error) {
	h.t.asked++
	if h.t.interrupt {
		h.hit = true
		return nil, prompt.ErrInterrupted
	}
	if len(h.t.lines) == 0 {
		return nil, io.EOF
	}
	l := h.t.lines[0]
	h.t.lines = h.t.lines[1:]
	return bytes.Clone(l), nil
}
func (h *rcHidden) Restore() error    { h.t.restored = true; return nil }
func (h *rcHidden) Interrupted() bool { return h.hit }

// The advice is its own sentence after a message, whether the message ends with a full stop or not, and never follows one with another.
func TestTheAdviceFollowsAMessageAsOneSentence(t *testing.T) {
	for _, msg := range []string{"it failed", "it failed.", "it failed. ", "it failed..", "it failed; nothing was written"} {
		got := withAdvice(msg)
		if strings.Contains(got, "..") || strings.Contains(got, ". .") || !strings.HasSuffix(got, ". "+rcKeep) || strings.Count(got, rcKeep) != 1 {
			t.Errorf("%q gives %q", msg, got)
		}
	}
	if got := (adviceError{err: errors.New("the entry was cut.")}).Error(); strings.Contains(got, "..") {
		t.Errorf("the text of an advice error: %q", got)
	}
	// a fault of the prompt itself (not a usage error) is a run that could not start, and carries the advice
	if err := attempted(errors.New("the terminal cannot be used")); !strings.HasSuffix(err.Error(), rcKeep) {
		t.Errorf("%v", err)
	}
	if err := attempted(UsageError{Msg: "a usage"}); err.Error() != "a usage" {
		t.Errorf("a usage error gets the advice: %v", err)
	}
}
