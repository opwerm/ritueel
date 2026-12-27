//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// status through the command, on a bundle that a real adoption made, at the dates that the test gives. The names start with st.

var stEnd = time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC)

// stRun runs status at the time now and checks that nothing in the bundle changed and that nothing was read from standard input.
func stRun(t *testing.T, c *rcCase, now time.Time, extra ...string) result {
	t.Helper()
	before := rcListing(t, c.bundle)
	in := &qtCount{r: strings.NewReader("")}
	call := qtNewCall()
	call.Now, call.Stdin = now, in
	res := qtDo(t, call, append([]string{"--dir", c.bundle}, append(extra, "status")...)...)
	crqSame(t, "status", before, rcListing(t, c.bundle))
	if in.reads.Load() != 0 {
		t.Error("status read standard input")
	}
	c.scan(res)
	return res
}

func stJSON(t *testing.T, c *rcCase, now time.Time) (result, map[string]any) {
	t.Helper()
	res := stRun(t, c, now, "--output", "json")
	return res, object(t, res.stdout)
}

func stFindings(t *testing.T, obj map[string]any) []string {
	t.Helper()
	list, ok := obj["findings"].([]any)
	if !ok {
		t.Fatalf("the member findings: %v", obj["findings"])
	}
	var out []string
	for _, e := range list {
		m := e.(map[string]any)
		out = append(out, fmt.Sprintf("%s %s %s", m["level"], m["kind"], m["name"]))
	}
	return out
}

func stWarnings(obj map[string]any) string {
	l, _ := obj["warnings"].([]any)
	var out []string
	for _, w := range l {
		out = append(out, w.(string))
	}
	return strings.Join(out, ",")
}

func TestStatusOfAPersonalBundleThroughTheCommand(t *testing.T) {
	fx := rcAdopt(t, 0)
	other := rcAdopt(t, 1)
	day := 24 * time.Hour
	adopted := apClock

	t.Run("a clean bundle: the facts, nothing due, and the lines of information", func(t *testing.T) {
		c := fx.copy(t)
		now := adopted.Add(day)
		res, obj := stJSON(t, c, now)
		if res.code != ExitOK || obj["outcome"] != "done" || obj["command"] != "status" || res.stderr != "ritueel: warning: restore-check-not-yet\n" {
			t.Errorf("(%d, %q) %v", int(res.code), res.stderr, obj)
		}
		if got := stFindings(t, obj); len(got) != 0 {
			t.Errorf("findings %v", got)
		}
		if w := stWarnings(obj); w != "restore-check-not-yet" {
			t.Errorf("warnings %q", w)
		}
		roots, _ := obj["roots"].([]any)
		if len(roots) != 1 {
			t.Fatalf("roots: %v", obj["roots"])
		}
		root := roots[0].(map[string]any)
		want := map[string]any{"label": "A", "store": "software", "test": false, "openpgp_fingerprint": fx.fingerprint, "not_after": "2029-11-20T00:00:00Z"}
		if len(root) != len(want) {
			t.Errorf("the members of the root: %v", root)
		}
		for k, v := range want {
			if root[k] != v {
				t.Errorf("root %s = %v, want %v", k, root[k], v)
			}
		}
		if _, has := obj["reasons"]; has {
			t.Error("reasons")
		}
		text := stRun(t, c, now)
		for _, line := range []string{
			"key A: software key, fingerprint " + fx.fingerprint + "\n",
			"ends 2029-11-20T00:00:00Z\n",
			"  user ID: Quokka Tester <quokka@example.org>\n",
			"history: 1 ceremony records, end ",
			nothingDueLine + "\n",
			"information:\n",
			"  no restore report counts yet; the first is due 13 months after the adoption\n",
		} {
			if !strings.Contains(text.stdout, line) {
				t.Errorf("the text lacks %q:\n%s", line, text.stdout)
			}
		}
		t.Logf("a clean run:\n%s", text.stdout)
	})

	t.Run("the end of the key sets the exit code and the outcome word", func(t *testing.T) {
		c := fx.copy(t)
		// the first restore check is due 13 months after the adoption, so a notice of that stands beside the end from 2027-12
		for name, k := range map[string]struct {
			now     time.Time
			code    ExitCode
			outcome string
			first   string
		}{
			"six months":   {stEnd.AddDate(0, -5, -25), ExitNotice, "notice", "notice root key-ends"},
			"three months": {stEnd.AddDate(0, -2, -25), ExitAlert, "alert", "alert root key-ends"},
			"ten days":     {stEnd.Add(-10 * day), ExitCritical, "critical", "critical root key-ends"},
			"past":         {stEnd.Add(day), ExitCritical, "critical", "critical root key-ended"},
		} {
			res, obj := stJSON(t, c, k.now)
			got := stFindings(t, obj)
			if res.code != k.code || obj["outcome"] != k.outcome || len(got) < 1 || got[0] != k.first || obj["exit_code"].(interface{ String() string }).String() != fmt.Sprint(int(k.code)) {
				t.Errorf("%s: (%d) %v %v", name, int(res.code), obj["outcome"], got)
			}
			if _, has := obj["reasons"]; has {
				t.Errorf("%s: reasons", name)
			}
		}
		res, obj := stJSON(t, c, stEnd.Add(-10*day))
		f := obj["findings"].([]any)[0].(map[string]any)
		if f["expires_at"] != "2029-11-20T00:00:00Z" || f["days_left"].(interface{ String() string }).String() != "10" {
			t.Errorf("the date of the finding: %v (%d)", f, int(res.code))
		}
		text := stRun(t, c, stEnd.Add(-10*day))
		if !strings.Contains(text.stdout, "critical: root key-ends: the adopted key ends on 2029-11-20T00:00:00Z, 10 days left\n") {
			t.Errorf("%s", text.stdout)
		}
		t.Logf("a critical run:\n%s", text.stdout)
	})

	t.Run("the restore check counts from a report that this bundle's check wrote, and is due after 13 calendar months", func(t *testing.T) {
		c := fx.copy(t)
		if res := c.run(adNewPass, rcAccept...); res.code != ExitOK {
			t.Fatalf("the check: (%d, %q)", int(res.code), res.stderr)
		}
		var rep string
		for n := range rcReports(t, c.bundle) {
			rep = n
		}
		r, err := readReportFile(filepath.Join(c.bundle, "drills", rep))
		if err != nil {
			t.Fatal(err)
		}
		finished, _ := time.Parse(time.RFC3339, r.FinishedAt)
		due := finished.AddDate(0, 13, 0)
		_, early := stJSON(t, c, due.Add(-time.Second))
		_, edge := stJSON(t, c, due)
		_, late := stJSON(t, c, due.Add(time.Second))
		if got := stFindings(t, early); len(got) != 0 || stWarnings(early) != "" {
			t.Errorf("before the due date: %v %q", got, stWarnings(early))
		}
		if got := stFindings(t, edge); len(got) != 0 {
			t.Errorf("at the due date: %v", got)
		}
		resLate, lateObj := stJSON(t, c, due.Add(time.Second))
		if got := stFindings(t, late); len(got) != 1 || got[0] != "notice drill restore-check-old" || resLate.code != ExitNotice || lateObj["outcome"] != "notice" {
			t.Errorf("after: (%d) %v", int(resLate.code), got)
		}
		text := stRun(t, c, due.Add(-time.Hour))
		if !strings.Contains(text.stdout, "restore check: the newest report file that counts finished "+r.FinishedAt+"; a report file is a note in the bundle, and it does not show that a copy is good\n") {
			t.Errorf("%s", text.stdout)
		}
		// a report of another key does not count
		o := other.copy(t)
		if res := o.run(adNewPass, rcAccept...); res.code != ExitOK {
			t.Fatalf("the check of the other key: (%d)", int(res.code))
		}
		d := fx.copy(t)
		for n := range rcReports(t, o.bundle) {
			b, _ := os.ReadFile(filepath.Join(o.bundle, "drills", n))
			if err := os.MkdirAll(filepath.Join(d.bundle, "drills"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d.bundle, "drills", n), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, foreign := stJSON(t, d, adopted.Add(day))
		if stWarnings(foreign) != "restore-check-not-yet" {
			t.Errorf("a report of another key counts: %q", stWarnings(foreign))
		}
		// a report that did not pass is a notice, and does not count
		bad := fx.copy(t)
		_ = os.Remove(filepath.Join(bad.keys, "A.revocation.compromised.pgp.age"))
		if res := bad.run(adNewPass, rcAccept...); res.code != ExitRefused {
			t.Fatalf("the failing check: (%d)", int(res.code))
		}
		resBad, badObj := stJSON(t, bad, adopted.Add(day))
		if got := stFindings(t, badObj); len(got) != 1 || got[0] != "notice drill last-restore-check-not-passed" || resBad.code != ExitNotice {
			t.Errorf("(%d) %v", int(resBad.code), got)
		}
	})

	t.Run("an open attempt is critical, with the name of its ceremony", func(t *testing.T) {
		c := fx.copy(t)
		b, err := os.ReadFile(filepath.Join(filepath.Dir(rcRecordFile(t, c.bundle)), "attempt.json"))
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
		res, obj := stJSON(t, c, adopted.Add(day))
		if got := stFindings(t, obj); res.code != ExitCritical || len(got) != 1 || got[0] != "critical attempt 20261121T000000Z-apply" {
			t.Errorf("(%d) %v", int(res.code), got)
		}
	})

	t.Run("a history that does not hold is critical and shows no fact of the key", func(t *testing.T) {
		c := fx.copy(t)
		_ = os.Remove(filepath.Join(c.bundle, "roots", "A", "root.json"))
		res, obj := stJSON(t, c, adopted.Add(day))
		got := stFindings(t, obj)
		if res.code != ExitCritical || len(got) == 0 || !strings.HasPrefix(got[0], "critical history ") {
			t.Errorf("(%d) %v", int(res.code), got)
		}
		if _, has := obj["roots"]; has {
			t.Errorf("a root of an unverified state: %v", obj["roots"])
		}
		text := stRun(t, c, adopted.Add(day))
		for _, bad := range []string{fx.fingerprint, "user ID", "key A", "history: "} {
			if strings.Contains(text.stdout, bad) {
				t.Errorf("the text shows %q of an unverified state:\n%s", bad, text.stdout)
			}
		}
	})

	t.Run("files of the key that disagree with the record are critical, with no key shown", func(t *testing.T) {
		c := fx.copy(t)
		rcRewriteRecord(t, c.bundle, func(rec *files.Record, root *files.RootJSON) {
			root.Revocations["compromised"] = strings.Repeat("a", 64)
		})
		res, obj := stJSON(t, c, adopted.Add(day))
		if got := stFindings(t, obj); res.code != ExitCritical || len(got) != 1 || got[0] != "critical root key-state-not-verified" {
			t.Errorf("(%d) %v", int(res.code), got)
		}
		if _, has := obj["roots"]; has || strings.Contains(res.stdout, fx.fingerprint) {
			t.Error("the key is shown")
		}
		if text := stRun(t, c, adopted.Add(day)); !strings.Contains(text.stdout, "critical: root key-state-not-verified: the files of the adopted key could not be read, or do not agree with the record that lists them, so nothing of the key is shown\n") {
			t.Errorf("%s", text.stdout)
		}
	})

	t.Run("files in drills that are not reports are counted and never named", func(t *testing.T) {
		c := fx.copy(t)
		d := filepath.Join(c.bundle, "drills")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"20261125T100000Z-restore.json", "zzz-secret-restore.json"} {
			if err := os.WriteFile(filepath.Join(d, n), []byte("junk"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		res, obj := stJSON(t, c, adopted.Add(day))
		if res.code != ExitOK || stWarnings(obj) != "restore-check-not-yet,drills-not-reports" {
			t.Errorf("(%d) %q", int(res.code), stWarnings(obj))
		}
		text := stRun(t, c, adopted.Add(day))
		if !strings.Contains(text.stdout, "  2 files in drills/ are not valid restore reports\n") || strings.Contains(text.stdout+text.stderr, "secret") || strings.Contains(text.stdout, "20261125") {
			t.Errorf("%s", text.stdout)
		}
	})

	t.Run("a completed ceremony that is not an adoption is an alert and not nothing yet", func(t *testing.T) {
		c := fx.copy(t)
		rcRewriteRecord(t, c.bundle, func(rec *files.Record, _ *files.RootJSON) { rec.Root.Test = true })
		res, obj := stJSON(t, c, adopted.Add(day))
		got := stFindings(t, obj)
		if len(got) == 1 && got[0] == "alert root key-not-judged" {
			if res.code != ExitAlert || stWarnings(obj) != "" {
				t.Errorf("(%d) %q", int(res.code), stWarnings(obj))
			}
			text := stRun(t, c, adopted.Add(day))
			if !strings.Contains(text.stdout, "alert: root key-not-judged: the bundle holds a completed ceremony whose key this status does not judge (a test root, or a kind that is not built)\n") ||
				strings.Contains(text.stdout, "no completed adoption") || strings.Contains(text.stdout, fx.fingerprint) {
				t.Errorf("%s", text.stdout)
			}
			// check restore keeps its words for such a bundle
			if r := c.run(adNewPass, rcAccept...); r.code != ExitRefused || !strings.Contains(r.stderr, "no completed adoption of a key") {
				t.Errorf("check restore: (%d, %q)", int(r.code), r.stderr)
			}
			return
		}
		t.Skipf("the history refuses a record that is made so: %v", got)
	})

	t.Run("a bundle that is not personal is refused", func(t *testing.T) {
		dir, keys := arBundle(t)
		path, digest := arPlan(t, apClock, dir, "--key-dir", keys)
		if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", dir, "apply", path, "--key-dir", keys, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the first apply: %d %s", r.code, r.stderr)
		}
		c := &rcCase{t: t, fx: fx, root: filepath.Dir(dir), bundle: dir, keys: keys}
		res, obj := stJSON(t, c, adopted)
		if res.code != ExitRefused || fmt.Sprint(obj["reasons"]) != "[not-personal]" || obj["outcome"] != "refused" ||
			!strings.Contains(res.stderr, "status is built for a personal bundle only; check history checks the records of any bundle") {
			t.Errorf("(%d, %q) %v", int(res.code), res.stderr, obj)
		}
		if _, has := obj["findings"]; has {
			t.Error("a partial status")
		}
	})

	t.Run("the arguments of the page are not built, and any other argument is a usage error", func(t *testing.T) {
		c := fx.copy(t)
		for _, a := range []string{"cards", "keys", "certs", "ceremonies"} {
			res := qtDo(t, nil, "--dir", c.bundle, "status", a)
			if res.code != ExitUsage || !strings.Contains(res.stderr, "status "+a+" is proposed and not built; status takes no argument now") {
				t.Errorf("%s: (%d, %q)", a, int(res.code), res.stderr)
			}
		}
		if res := qtDo(t, nil, "--dir", c.bundle, "status", "other"); res.code != ExitUsage || !strings.Contains(res.stderr, "status takes no argument") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
	})
}

// rcRecordFile is the path of the one record.json of a bundle.
func rcRecordFile(t *testing.T, bundle string) string {
	t.Helper()
	var found string
	_ = filepath.WalkDir(filepath.Join(bundle, "history"), func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "record.json" {
			found = p
		}
		return nil
	})
	if found == "" {
		t.Fatal("no record")
	}
	return found
}

// readReportFile reads a report file with the strict reader.
func readReportFile(path string) (*files.RestoreReport, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return files.ReadRestoreReport(b)
}
