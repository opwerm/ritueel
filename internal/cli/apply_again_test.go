//go:build linux

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// An adoption again in the same bundle after a close, through the command. The adoptions are real, with the real key store; a stop is made by taking
// away what the stopped run had not written yet. The names start with ag.

// agStop makes the newest ceremony of the bundle look like a run that stopped after its signatures: the attempt, the plan and the journals stand, and the
// record, the root file and the trust set do not. The folders roots/<label>/ and trust/ stay, empty, as a stop between the making of a folder and the write
// of its file leaves them. It returns the name of the ceremony.
func agStop(t *testing.T, bundle string) string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "-apply") && e.Name() > name {
			name = e.Name()
		}
	}
	if name == "" {
		t.Fatal("no ceremony folder")
	}
	for _, p := range []string{filepath.Join(bundle, "history", name, "record.json")} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	labels, _ := os.ReadDir(filepath.Join(bundle, "roots"))
	for _, l := range labels {
		if err := os.RemoveAll(filepath.Join(bundle, "roots", l.Name(), "root.json")); err != nil {
			t.Fatal(err)
		}
	}
	sets, _ := os.ReadDir(filepath.Join(bundle, "trust"))
	for _, s := range sets {
		if err := os.RemoveAll(filepath.Join(bundle, "trust", s.Name())); err != nil {
			t.Fatal(err)
		}
	}
	return name
}

func agClose(t *testing.T, bundle, name, digest string, now time.Time) result {
	t.Helper()
	call := qtNewCall()
	call.Now = now
	return qtDo(t, call, "--dir", bundle, "--output", "json", "close", name, "--reason", "the run was stopped", "--confirm", digest)
}

// agAdopt makes a plan of the bundle at the time and runs it with the key directory: the plan folder, the object of the run, and the digest of the plan.
func agAdopt(t *testing.T, bundle, export, keys string, now time.Time) (plan, planDigest string, run result) {
	t.Helper()
	p := apPlanOnly(t, now, bundle, "--import", export, "--output", "json")
	if p.code != ExitOK {
		t.Fatalf("the plan: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
	o := apObject(t, p.stdout)["plan"].(map[string]any)
	plan, planDigest = o["path"].(string), o["sha256"].(string)
	run = adRun(t, func(e *Env) { e.Now = func() time.Time { return now } }, "--dir", bundle, "--output", "json", "apply", plan, "--import", export,
		"--key-dir", keys, "--confirm", planDigest, "--passphrase-fd", adPipe(t, "", adNewPass))
	return plan, planDigest, run
}

func agDigestOf(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// agClosingRecord is the digest of the record of the newest closing folder.
func agClosingRecord(t *testing.T, bundle string) string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, e := range ents {
		if strings.Contains(e.Name(), "-close-") && e.Name() > name {
			name = e.Name()
		}
	}
	return agDigestOf(t, filepath.Join(bundle, "history", name, "record.json"))
}

// agPlanMembers reads plan.json of the plan folder into its members.
func agPlanMembers(t *testing.T, bundle, plan string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(bundle, plan))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// agAfter holds an adoption that ran to what a person is told to do next: the history is clean, status judges the bundle, and the restore check with the
// digest that the next steps print passes for the key directory of that adoption. It returns the digest of the end of the history.
func agAfter(t *testing.T, bundle, keys string, run result, now time.Time, closed int) string {
	t.Helper()
	if run.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(run.code), run.stderr)
	}
	obj := apObject(t, run.stdout)
	rec := obj["record"].(map[string]any)["sha256"].(string)
	m := regexp.MustCompile(`--expect-last ([0-9a-f]{64}) --accept-not-run 3`).FindStringSubmatch(run.stderr)
	if m == nil || m[1] != rec {
		t.Fatalf("the check line of the next steps names %v, and the end of the history is %s:\n%s", m, rec, run.stderr)
	}
	call := qtNewCall()
	call.Now = now.Add(time.Hour)
	if h := qtDo(t, call, "--dir", bundle, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	call = qtNewCall()
	call.Now = now.Add(time.Hour)
	st := qtDo(t, call, "--dir", bundle, "status")
	if st.code != ExitOK {
		t.Errorf("status: (%d, %q, %q)", int(st.code), st.stdout, st.stderr)
	}
	if n := strings.Count(st.stdout, "closed attempt: "); n != closed {
		t.Errorf("status shows %d closed attempts, want %d:\n%s", n, closed, st.stdout)
	}
	call = qtNewCall()
	call.Now = now.Add(time.Hour)
	cr := qtDo(t, call, "--dir", bundle, "--output", "json", "check", "restore", "--key-dir", keys, "--expect-last", m[1], "--accept-not-run", "3", "--passphrase-fd", adPipe(t, adNewPass))
	if cr.code != ExitOK {
		t.Errorf("check restore with the digest of the next steps: (%d, %q, %q)", int(cr.code), cr.stdout, cr.stderr)
	}
	return m[1]
}

// agPlanOnly makes the plan of the bundle at the clock and returns the result with its object.
func agPlanOnly(t *testing.T, bundle, export string, now time.Time) (result, map[string]any) {
	t.Helper()
	r := apPlanOnly(t, now, bundle, "--import", export, "--output", "json")
	var obj map[string]any
	if r.stdout != "" {
		obj = apObject(t, r.stdout)
	}
	return r, obj
}

func agReasons(obj map[string]any) []string {
	var out []string
	rs, _ := obj["reasons"].([]any)
	for _, r := range rs {
		out = append(out, r.(string))
	}
	return out
}

// Every state of a personal bundle, as apply judges it. The words are the ones the page will say.
func TestApplyJudgesEveryPhaseOfAPersonalBundle(t *testing.T) {
	fx := rcAdopt(t, 0)
	now := apClock.Add(72 * time.Hour)
	refused := func(t *testing.T, bundle string, code ExitCode, reason, words string) {
		t.Helper()
		before := rcBundleListing(t, bundle)
		r, obj := agPlanOnly(t, bundle, fx.export, now)
		if r.code != code {
			t.Fatalf("(%d, %q, %q), want exit %d", int(r.code), r.stdout, r.stderr, int(code))
		}
		text := r.stderr + " " + r.stdout
		if reason != "" && !slices.Equal(agReasons(obj), []string{reason}) {
			t.Errorf("reasons %v, want %s", agReasons(obj), reason)
		}
		if !strings.Contains(text, words) {
			t.Errorf("the words lack %q:\n%s", words, text)
		}
		crqSame(t, "a refusal writes nothing", before, rcBundleListing(t, bundle))
	}

	t.Run("1 first: a bundle with no record is planned, with no last_record_sha256", func(t *testing.T) {
		bundle := qtBundle(t, fx.fingerprint)
		r, obj := agPlanOnly(t, bundle, fx.export, now)
		if r.code != ExitOK {
			t.Fatalf("(%d, %q)", int(r.code), r.stderr)
		}
		m := agPlanMembers(t, bundle, obj["plan"].(map[string]any)["path"].(string))
		if _, has := m["last_record_sha256"]; has || m["trust_sequence"] != float64(1) {
			t.Errorf("the members: %v", m)
		}
	})
	t.Run("2 closed-only: planned against the closing record; 10 an empty folder of the root stands", func(t *testing.T) {
		c := fx.copy(t)
		name := agStop(t, c.bundle)
		if cl := agClose(t, c.bundle, name, fx.planDigest, apClock.Add(48*time.Hour)); cl.code != ExitOK {
			t.Fatalf("the close: (%d, %q)", int(cl.code), cl.stderr)
		}
		if _, err := os.Stat(filepath.Join(c.bundle, "roots", "A")); err != nil {
			t.Fatalf("the stop was to leave the empty folder roots/A/: %v", err)
		}
		r, obj := agPlanOnly(t, c.bundle, fx.export, now)
		if r.code != ExitOK {
			t.Fatalf("(%d, %q)", int(r.code), r.stderr)
		}
		m := agPlanMembers(t, c.bundle, obj["plan"].(map[string]any)["path"].(string))
		if m["last_record_sha256"] != agClosingRecord(t, c.bundle) {
			t.Errorf("last_record_sha256 %v", m["last_record_sha256"])
		}
		if r.stdout != "" && strings.Contains(r.stderr, "fresh") {
			t.Logf("%s", r.stderr)
		}
	})
	t.Run("3 open, nothing stands: close, then apply again in this bundle", func(t *testing.T) {
		c := fx.copy(t)
		agStop(t, c.bundle)
		refused(t, c.bundle, ExitRefused, "unfinished-ceremony", "until it is closed with ritueel close and the name of that folder; after the close, apply can be run again in this bundle; nothing was written")
	})
	t.Run("3b open, a root file stands: close cannot settle it, nothing can be applied", func(t *testing.T) {
		c := fx.copy(t)
		if err := os.Remove(filepath.Join(c.bundle, "history", clName(t, c), "record.json")); err != nil {
			t.Fatal(err)
		}
		refused(t, c.bundle, ExitRefused, "unfinished-ceremony", "a root file or a trust set stands from the stopped run of history/"+clName(t, c)+", so ritueel close cannot settle it yet and nothing can be applied to this bundle; nothing was written")
	})
	t.Run("7 adopted, and the files of the key are not what the record says", func(t *testing.T) {
		// the record lists the digest of a root file that says another thing than the record: the history holds, and the key files do not agree
		c := fx.copy(t)
		rootFile := filepath.Join(c.bundle, "roots", "A", "root.json")
		rb, err := os.ReadFile(rootFile)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(rb), `"adopted":true`, `"adopted":false`, 1)
		if edited == string(rb) {
			t.Fatalf("no member adopted in root.json: %s", rb)
		}
		if err := os.WriteFile(rootFile, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		recFile := filepath.Join(c.bundle, "history", clName(t, c), "record.json")
		recB, err := os.ReadFile(recFile)
		if err != nil {
			t.Fatal(err)
		}
		oldSum, newSum := sha256.Sum256(rb), sha256.Sum256([]byte(edited))
		fixed := strings.Replace(string(recB), hex.EncodeToString(oldSum[:]), hex.EncodeToString(newSum[:]), 1)
		if fixed == string(recB) {
			t.Fatal("the record does not list the digest of root.json")
		}
		if err := os.WriteFile(recFile, []byte(fixed), 0o644); err != nil {
			t.Fatal(err)
		}
		if h := qtDo(t, nil, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
			t.Skipf("the history check holds this change: (%d, %q); another damage is needed", int(h.code), h.stderr)
		}
		refused(t, c.bundle, ExitRefused, "key-state", "the bundle holds a completed adoption, and the files of its key are not what the record says: ")
	})
	t.Run("8 the history does not hold: as inspect says", func(t *testing.T) {
		c := fx.copy(t)
		if err := os.WriteFile(filepath.Join(c.bundle, "history", clName(t, c), "transcript.txt"), []byte("not the transcript\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		refused(t, c.bundle, ExitRefused, "", "the history of the bundle fails its own check")
	})
	t.Run("9 a record of another kind", func(t *testing.T) {
		c := fx.copy(t)
		file := filepath.Join(c.bundle, "history", clName(t, c), "record.json")
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(b), `"change":"adopt"`, `"change":"create"`, 1)
		if edited == string(b) {
			t.Fatal("the record has no change adopt")
		}
		if err := os.WriteFile(file, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		refused(t, c.bundle, ExitRefused, "ceremony-kind", "the bundle holds a ceremony record that is not the adoption of a key or a change of its user IDs; nothing was written")
		// status and the restore check do not judge the key of such a bundle: they show no fact of it
		call := qtNewCall()
		call.Now = now
		st := qtDo(t, call, "--dir", c.bundle, "--output", "json", "status")
		if st.code != ExitAlert || !strings.Contains(st.stdout, `"key-not-judged"`) || strings.Contains(st.stdout, fx.fingerprint) || strings.Contains(st.stdout, "Quokka") {
			t.Errorf("status: (%d, %q)", int(st.code), st.stdout)
		}
		cr := c.run(adNewPass, "--output", "json")
		if cr.code != ExitRefused || !strings.Contains(cr.stdout, "record-not-judged") || !strings.Contains(cr.stderr, "a ceremony record stands that this version does not judge, so there is nothing to restore-check; nothing was read from the key directory") || !strings.Contains(cr.stdout, `"advice"`) {
			t.Errorf("check restore: (%d, %q)", int(cr.code), cr.stdout)
		}
		if got := rcReports(t, c.bundle); len(got) != 0 {
			t.Errorf("a report was written: %v", got)
		}
	})
	t.Run("10 a root file stands that no record lists, and history is gone", func(t *testing.T) {
		c := fx.copy(t)
		for _, d := range []string{"history", "trust"} {
			if err := os.RemoveAll(filepath.Join(c.bundle, d)); err != nil {
				t.Fatal(err)
			}
		}
		refused(t, c.bundle, ExitRefused, "files-stand", "roots/A/root.json stands and no record lists it")
		// status shows it too, and does not say that nothing is due
		call := qtNewCall()
		call.Now = now
		st := qtDo(t, call, "--dir", c.bundle, "--output", "json", "status")
		if st.code != ExitCritical {
			t.Fatalf("status: (%d, %q, %q)", int(st.code), st.stdout, st.stderr)
		}
		if !strings.Contains(st.stdout, `"files-stand"`) {
			t.Errorf("no finding files-stand:\n%s", st.stdout)
		}
		txt := qtDo(t, call, "--dir", c.bundle, "status")
		if strings.Contains(txt.stdout, "nothing is due") || !strings.Contains(txt.stdout, "critical: history files-stand: a root file or a trust set stands that no ceremony record lists") {
			t.Errorf("the text of status:\n%s", txt.stdout)
		}
		// with the file gone, the empty folder of the root is allowed
		if err := os.Remove(filepath.Join(c.bundle, "roots", "A", "root.json")); err != nil {
			t.Fatal(err)
		}
		if r, _ := agPlanOnly(t, c.bundle, fx.export, now); r.code != ExitOK {
			t.Errorf("an empty folder roots/A/ stops the plan: (%d, %q)", int(r.code), r.stderr)
		}
	})
	t.Run("10 after a close, a root file stands", func(t *testing.T) {
		c := fx.copy(t)
		name := agStop(t, c.bundle)
		if cl := agClose(t, c.bundle, name, fx.planDigest, apClock.Add(48*time.Hour)); cl.code != ExitOK {
			t.Fatalf("the close: (%d, %q)", int(cl.code), cl.stderr)
		}
		if err := os.WriteFile(filepath.Join(c.bundle, "roots", "A", "root.json"), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		refused(t, c.bundle, ExitRefused, "files-stand", "roots/A/root.json stands and no record lists it")
	})
}

// The way on after a close is promised only when it is true: with a file standing under roots/ that no record lists, apply cannot be run again,
// and the words say so before and after the close.
func TestTheWayOnAfterACloseIsSaidFromTheFactsOfTheBundle(t *testing.T) {
	fx := rcAdopt(t, 0)
	now := apClock.Add(72 * time.Hour)
	c := fx.copy(t)
	name := agStop(t, c.bundle)
	// the plain bundle: apply again is promised, before and after the close
	r, _ := agPlanOnly(t, c.bundle, fx.export, now)
	if !strings.Contains(r.stderr+r.stdout, "after the close, apply can be run again in this bundle") {
		t.Fatalf("before the close: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	d := fx.copy(t)
	dname := agStop(t, d.bundle)
	if err := os.MkdirAll(filepath.Join(d.bundle, "roots", "B"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.bundle, "roots", "B", "note.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// the bundle with a file that no record lists: nothing is promised
	r2, _ := agPlanOnly(t, d.bundle, fx.export, now)
	words := "after the close, apply still cannot be run in this bundle: a file stands under roots/ or trust/ that no ceremony record lists"
	if r2.code != ExitRefused || !strings.Contains(r2.stderr+r2.stdout, words) || strings.Contains(r2.stderr+r2.stdout, "apply can be run again") {
		t.Errorf("before the close, a file stands: (%d, %q, %q)", int(r2.code), r2.stdout, r2.stderr)
	}
	cl := agClose(t, d.bundle, dname, fx.planDigest, apClock.Add(48*time.Hour))
	if cl.code != ExitOK || !strings.Contains(cl.stderr, "ritueel apply cannot be run again in this bundle yet: a file stands under roots/ or trust/ that no ceremony record lists") || strings.Contains(cl.stderr, "run ritueel apply again in this bundle") {
		t.Errorf("close, a file stands: (%d, %q)", int(cl.code), cl.stderr)
	}
	ok := agClose(t, c.bundle, name, fx.planDigest, apClock.Add(48*time.Hour))
	if ok.code != ExitOK || !strings.Contains(ok.stderr, "to try again, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan") {
		t.Errorf("close, nothing stands: (%d, %q)", int(ok.code), ok.stderr)
	}
}

// A closed attempt leaves an empty folder roots/<label>/. If the wanted label is changed and the adoption is made again, the empty folder of the old
// label is no file of the bundle: the bundle is healthy.
func TestAnAdoptionWithAnotherLabelAfterAClosedAttemptLeavesAHealthyBundle(t *testing.T) {
	fx := rcAdopt(t, 0)
	c := fx.copy(t)
	name := agStop(t, c.bundle)
	if cl := agClose(t, c.bundle, name, fx.planDigest, apClock.Add(48*time.Hour)); cl.code != ExitOK {
		t.Fatalf("the close: (%d, %q)", int(cl.code), cl.stderr)
	}
	if _, err := os.Stat(filepath.Join(c.bundle, "roots", "A")); err != nil {
		t.Fatalf("the stopped run was to leave the empty folder roots/A/: %v", err)
	}
	rootFile := filepath.Join(c.bundle, "want", "roots", "openpgp.yaml")
	b, err := os.ReadFile(rootFile)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(b), "label: A", "label: B", 1)
	if edited == string(b) {
		t.Fatalf("no label A in %s", b)
	}
	if err := os.WriteFile(rootFile, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	t2 := apClock.Add(72 * time.Hour)
	keys := apKeys(t)
	_, _, run := agAdopt(t, c.bundle, fx.export, keys, t2)
	agAfter(t, c.bundle, keys, run, t2, 1)
	if _, err := os.Stat(filepath.Join(c.bundle, "roots", "B", "root.json")); err != nil {
		t.Errorf("the key of the new label: %v", err)
	}
	// a file in the folder of the old label is a file that no record lists
	if err := os.WriteFile(filepath.Join(c.bundle, "roots", "A", "note.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	call := qtNewCall()
	call.Now = t2.Add(time.Hour)
	if st := qtDo(t, call, "--dir", c.bundle, "status"); st.code != ExitCritical || !strings.Contains(st.stdout, "key-state-not-verified") {
		t.Errorf("a file in the old folder: (%d, %q)", int(st.code), st.stdout)
	}
}
