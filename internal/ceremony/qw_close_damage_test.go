package ceremony_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// B. Files of the attempt that were changed by hand: close refuses them or prints what is true of them, and writes nothing when it refuses.

// qwFile is a path in the folder of the ceremony of a world.
func qwFile(w *qwWorld, name, file string) string {
	return filepath.Join(w.bundle(), "history", name, file)
}

// qwHuge is a file longer than a read takes.
const qwHuge = 24 << 20

type qwDamage struct {
	what string
	file string
	do   func(t *testing.T, w *qwWorld, p string)
	// want is "ok" or the outcome of the refusal; any of the listed ones passes.
	want []string
}

func qwTruncate(t *testing.T, w *qwWorld, p string) {
	b := qwRead(t, p)
	if err := os.WriteFile(p, b[:len(b)/2], 0o644); err != nil {
		t.Fatal(err)
	}
}

func qwEmpty(t *testing.T, w *qwWorld, p string) {
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func qwLink(t *testing.T, w *qwWorld, p string) {
	b := qwRead(t, p)
	other := filepath.Join(w.base, "work", "copy-"+filepath.Base(p))
	if err := os.WriteFile(other, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
}

func qwFolderFor(t *testing.T, w *qwWorld, p string) {
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func qwBig(t *testing.T, w *qwWorld, p string) {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Truncate(qwHuge); err != nil {
		t.Fatal(err)
	}
}

func qwFlip(t *testing.T, w *qwWorld, p string) {
	b := qwRead(t, p)
	b[len(b)/2] ^= 0x01
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func qwAppend(text string) func(t *testing.T, w *qwWorld, p string) {
	return func(t *testing.T, w *qwWorld, p string) {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
}

func qwRemove(t *testing.T, w *qwWorld, p string) {
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}

// qwLastLine is the last whole line of a journal of the world.
func qwLastLine(t *testing.T, w *qwWorld, name, file string) string {
	lines, _ := qwJournal(t, w.bundle(), name, file)
	if len(lines) == 0 {
		t.Fatalf("the journal %s holds no line", file)
	}
	return lines[len(lines)-1]
}

func TestQwCloseRefusesFilesOfTheAttemptThatWereChangedAndPrintsOnlyWhatIsTrueOfTheOnesItTakes(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	refused := []string{"refused:[attempt-damaged]", "refused:[history]"}
	damages := []qwDamage{
		{"the attempt cut in half", "attempt.json", qwTruncate, refused},
		{"the attempt emptied", "attempt.json", qwEmpty, refused},
		{"the attempt a link", "attempt.json", qwLink, refused},
		{"the attempt a folder", "attempt.json", qwFolderFor, refused},
		{"the attempt huge", "attempt.json", qwBig, refused},
		{"the attempt with a byte changed", "attempt.json", qwFlip, refused},
		{"the attempt with a line feed more", "attempt.json", qwAppend("\n"), []string{"ok"}},
		{"the attempt gone", "attempt.json", qwRemove, []string{"refused:[no-attempt]"}},
		{"the plan cut in half", "plan.json", qwTruncate, refused},
		{"the plan emptied", "plan.json", qwEmpty, refused},
		{"the plan a link", "plan.json", qwLink, refused},
		{"the plan a folder", "plan.json", qwFolderFor, refused},
		{"the plan huge", "plan.json", qwBig, refused},
		{"the plan with a byte changed", "plan.json", qwFlip, refused},
		{"the plan with a line feed more", "plan.json", qwAppend("\n"), refused},
		{"the plan gone", "plan.json", qwRemove, refused},
		{"the births a link", "births.jsonl", qwLink, refused},
		{"the births a folder", "births.jsonl", qwFolderFor, refused},
		{"the births huge", "births.jsonl", qwBig, refused},
		{"the births with a line that is no line", "births.jsonl", qwAppend("not json\n"), refused},
		{"the signatures a link", "signatures.jsonl", qwLink, refused},
		{"the signatures a folder", "signatures.jsonl", qwFolderFor, refused},
		{"the signatures huge", "signatures.jsonl", qwBig, refused},
		{"the signatures with a line that is no line", "signatures.jsonl", qwAppend("not json\n"), refused},
		{"the signatures with an escape sequence for a line", "signatures.jsonl", qwAppend("\x1b[2J\x1b]0;x\x07\n"), refused},
		{"the signatures with a line of 5000 bytes", "signatures.jsonl", qwAppend(strings.Repeat("a", 5000) + "\n"), refused},
		{"the signatures with a blank line", "signatures.jsonl", qwAppend("\n"), refused},
		{"the signatures with a line of the form and a member more", "signatures.jsonl", qwAppend(`{"at":"2026-11-26T12:10:00Z","extra":"\\u202e","key":"6dca81ef54deae3eaf7d768e7df3779e26dfb72e","kind":"primary-self-signature","n":9,"signature_sha256":"5009a1138c10240341d7af9ba381a5d2e8a62976c4ee3429cd2fb10a9f139160"}` + "\n"), refused},
		{"the births with a line of the signatures", "births.jsonl", func(t *testing.T, w *qwWorld, p string) {
			qwAppend(qwLastLine(t, w, s.name, "signatures.jsonl")+"\n")(t, w, p)
		}, refused},
		{"the signatures with a line of the births", "signatures.jsonl", func(t *testing.T, w *qwWorld, p string) {
			qwAppend(`{"at":"2026-11-26T12:10:00Z","label":"A","place":"x","public_key_sha256":"5009a1138c10240341d7af9ba381a5d2e8a62976c4ee3429cd2fb10a9f139160","purpose":"root","store":"software"}`+"\n")(t, w, p)
		}, refused},
	}
	for _, d := range damages {
		t.Run(d.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			d.do(t, w, qwFile(w, s.name, d.file))
			before := w.list()
			got, res := qwOutcome(t, w, s.name, s.plan)
			ok := false
			for _, want := range d.want {
				ok = ok || got == want
			}
			if !ok {
				t.Errorf("%s, want one of %v\n%s", got, d.want, res.stderr)
			}
			if !qwPrintable(res.stderr) {
				t.Errorf("the output is not printable ASCII: %q", res.stderr)
			}
			if got == "ok" {
				// a change that the files still agree with: what is printed is what the files hold
				qwCheckClosing(t, s, w, before, res, true)
				return
			}
			qwSame(t, "a refusal", before, w.list())
			if st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status"); strings.Contains(st.stdout, "closed attempt:") {
				t.Errorf("status after the refusal: (%d) %s", st.code, st.stdout)
			}
		})
	}
}

// What a journal that a person changed shows: a cut line, an emptied journal, a missing journal and a whole line of the right form that was
// added by hand are taken as they are, and what is printed is what the file holds.
func TestQwCloseTakesAJournalThatIsCutEmptyMissingOrGrownAndPrintsWhatTheFileHolds(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	line := func(w *qwWorld) string { return qwLastLine(t, w, s.name, "signatures.jsonl") }
	cases := []struct {
		what string
		do   func(t *testing.T, w *qwWorld)
	}{
		{"the signatures cut in half", func(t *testing.T, w *qwWorld) { qwTruncate(t, w, qwFile(w, s.name, "signatures.jsonl")) }},
		{"the signatures emptied", func(t *testing.T, w *qwWorld) { qwEmpty(t, w, qwFile(w, s.name, "signatures.jsonl")) }},
		{"the signatures missing", func(t *testing.T, w *qwWorld) { qwRemove(t, w, qwFile(w, s.name, "signatures.jsonl")) }},
		{"the births missing", func(t *testing.T, w *qwWorld) { qwRemove(t, w, qwFile(w, s.name, "births.jsonl")) }},
		{"both journals missing", func(t *testing.T, w *qwWorld) {
			qwRemove(t, w, qwFile(w, s.name, "births.jsonl"))
			qwRemove(t, w, qwFile(w, s.name, "signatures.jsonl"))
		}},
		{"the last line of the signatures twice", func(t *testing.T, w *qwWorld) {
			qwAppend(line(w)+"\n")(t, w, qwFile(w, s.name, "signatures.jsonl"))
		}},
		{"a line of the form added by hand", func(t *testing.T, w *qwWorld) {
			qwAppend(`{"at":"2026-11-26T12:10:00Z","key":"6dca81ef54deae3eaf7d768e7df3779e26dfb72e","kind":"primary-self-signature","n":6,"signature_sha256":"5009a1138c10240341d7af9ba381a5d2e8a62976c4ee3429cd2fb10a9f139160"}`+"\n")(t, w, qwFile(w, s.name, "signatures.jsonl"))
		}},
		{"a cut line after the lines", func(t *testing.T, w *qwWorld) {
			qwAppend(`{"at":"2026-11-26T12:`)(t, w, qwFile(w, s.name, "signatures.jsonl"))
		}},
		{"hostile bytes after the last line feed", func(t *testing.T, w *qwWorld) {
			qwAppend("\x1b[31m"+qwU(0x202e))(t, w, qwFile(w, s.name, "signatures.jsonl"))
		}},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			c.do(t, w)
			before := w.list()
			got, res := qwOutcome(t, w, s.name, s.plan)
			t.Logf("%s: %s", c.what, got)
			if got != "ok" {
				qwSame(t, "a refusal", before, w.list())
				return
			}
			folder := qwCheckClosing(t, s, w, before, res, true)
			if !qwPrintable(res.stderr) {
				t.Errorf("the output is not printable ASCII: %q", res.stderr)
			}
			tr := string(qwRead(t, filepath.Join(w.bundle(), "history", folder, "transcript.txt")))
			if strings.ContainsAny(tr, "\x1b"+qwU(0x202e)) || !qwPrintable(tr) {
				t.Errorf("the transcript holds raw bytes: %q", tr)
			}
		})
	}
}

// The attempt and the plan are held to each other and to the ceremony that is named.
func TestQwCloseHoldsTheAttemptAndThePlanToEachOtherAndToTheCeremonyNamed(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	rewrite := func(t *testing.T, w *qwWorld, edit func(p *files.Plan, a *files.Attempt)) {
		t.Helper()
		pb := qwRead(t, qwFile(w, s.name, "plan.json"))
		ab := qwRead(t, qwFile(w, s.name, "attempt.json"))
		p, err := files.ReadPlan(pb)
		if err != nil {
			t.Fatal(err)
		}
		a, err := files.ReadAttempt(ab)
		if err != nil {
			t.Fatal(err)
		}
		edit(p, a)
		pb2, err := p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		a.PlanSHA256 = files.Digest(pb2)
		ab2, err := a.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(qwFile(w, s.name, "plan.json"), pb2, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(qwFile(w, s.name, "attempt.json"), ab2, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		what string
		edit func(p *files.Plan, a *files.Attempt)
		want []string
		says string
	}{
		{"a plan of another ceremony", func(p *files.Plan, a *files.Attempt) { p.Ceremony = "20261127T120000Z-apply" }, []string{"refused:[attempt-damaged]", "refused:[history]"}, ""},
		{"an attempt of another ceremony", func(p *files.Plan, a *files.Attempt) { a.Ceremony = "20261127T120000Z-apply" }, []string{"refused:[attempt-damaged]", "refused:[history]"}, ""},
		{"an attempt with another root", func(p *files.Plan, a *files.Attempt) { a.Root = "B" }, []string{"refused:[attempt-damaged]", "refused:[history]"}, ""},
		{"an attempt with no root", func(p *files.Plan, a *files.Attempt) { a.Root = "" }, []string{"refused:[attempt-damaged]", "refused:[history]"}, ""},
		{"a plan with another root", func(p *files.Plan, a *files.Attempt) {
			if p.Root == nil {
				t.Fatal("the plan has no root")
			}
			r := *p.Root
			r.Label = "B"
			p.Root = &r
		}, []string{"refused:[attempt-damaged]", "refused:[history]"}, ""},
		{"a plan with no root", func(p *files.Plan, a *files.Attempt) { p.Root = nil }, []string{"refused:[attempt-damaged]", "refused:[history]"}, ""},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			rewrite(t, w, c.edit)
			before := w.list()
			got, res := qwOutcome(t, w, s.name, s.plan)
			t.Logf("%s: %s | %s", c.what, got, strings.TrimSpace(res.stderr[strings.LastIndex(strings.TrimSpace(res.stderr), "\n")+1:]))
			ok := false
			for _, want := range c.want {
				ok = ok || got == want
			}
			if !ok {
				t.Errorf("%s, want one of %v\n%s", got, c.want, res.stderr)
			}
			qwSame(t, "a refusal", before, w.list())
		})
	}
	_ = fmt.Sprint
}

// A bundle with two open attempts: close settles the one that is named, and the other stays open and critical until it is closed too.
func TestQwCloseOfOneOfTwoOpenAttemptsLeavesTheOtherCriticalAndTheChainWhole(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	w := qwNewWorld(t, s.tree)
	name2 := "20261127T120000Z-apply"
	dst := filepath.Join(w.bundle(), "history", name2)
	if err := os.CopyFS(dst, os.DirFS(filepath.Join(w.bundle(), "history", s.name))); err != nil {
		t.Fatal(err)
	}
	p, err := files.ReadPlan(qwRead(t, filepath.Join(dst, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := files.ReadAttempt(qwRead(t, filepath.Join(dst, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	p.Ceremony, a.Ceremony = name2, name2
	pb, _ := p.Canonical()
	a.PlanSHA256 = files.Digest(pb)
	ab, _ := a.Canonical()
	for f, b := range map[string][]byte{"plan.json": pb, "attempt.json": ab} {
		if err := os.WriteFile(filepath.Join(dst, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
	if st.code != 12 || strings.Count(st.stdout, "critical: attempt ") != 2 {
		t.Fatalf("two open attempts: (%d) %s", st.code, st.stdout)
	}
	before := w.list()
	// the name decides: an attempt of one ceremony is never closed with the plan of the other
	res := qwCLI(t, qwCall{}, "--dir", w.bundle(), "close", name2, "--reason", "x", "--confirm", s.plan)
	if res.code != cli.ExitNotConfirmed {
		t.Errorf("the plan of the first, the name of the second: (%d) %s", res.code, res.stderr)
	}
	qwSame(t, "a wrong digest", before, w.list())
	if got, r := qwOutcome(t, w, s.name, s.plan); got != "ok" {
		t.Fatalf("%s %s", got, r.stderr)
	}
	st = qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
	if st.code != 12 || !strings.Contains(st.stdout, "closed attempt: "+s.name+", reason: the stick was lost\n") || !strings.Contains(st.stdout, "critical: attempt "+name2+": ") || strings.Contains(st.stdout, "critical: attempt "+s.name) {
		t.Errorf("status after the first close: (%d) %s", st.code, st.stdout)
	}
	digest2 := files.Digest(pb)
	if got, r := qwOutcome(t, w, name2, digest2); got != "ok" {
		t.Fatalf("the second close: %s %s", got, r.stderr)
	}
	h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history")
	if h.code != 0 || !strings.HasPrefix(h.stdout, "history: 2 ceremony records") || h.stderr != "" {
		t.Errorf("check history: (%d) %s %s", h.code, h.stdout, h.stderr)
	}
	if st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status"); st.code != 0 || strings.Count(st.stdout, "closed attempt: ") != 2 || strings.Contains(st.stdout, "critical") {
		t.Errorf("status after both: (%d) %s", st.code, st.stdout)
	}
}

// A close that is overtaken by the close of another attempt of the same bundle: the end of the history moves between its look and its rename, and the
// record that it writes then has a predecessor that is no longer the end. There is no lock, which is known: close says what it found after the write, and
// the check of the history refuses the bundle, which nothing repairs.
func TestQwACloseThatIsOvertakenByTheCloseOfAnotherAttemptSaysThatTheHistoryDoesNotEndAtItsRecord(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	w := qwNewWorld(t, s.tree)
	name2 := "20261127T120000Z-apply"
	dst := filepath.Join(w.bundle(), "history", name2)
	if err := os.CopyFS(dst, os.DirFS(filepath.Join(w.bundle(), "history", s.name))); err != nil {
		t.Fatal(err)
	}
	p, err := files.ReadPlan(qwRead(t, filepath.Join(dst, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := files.ReadAttempt(qwRead(t, filepath.Join(dst, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	p.Ceremony, a.Ceremony = name2, name2
	pb, _ := p.Canonical()
	a.PlanSHA256 = files.Digest(pb)
	ab, _ := a.Canonical()
	for f, b := range map[string][]byte{"plan.json": pb, "attempt.json": ab} {
		if err := os.WriteFile(filepath.Join(dst, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// the call number of the rename of a close of the first attempt
	probe := qwNewWorld(t, s.tree)
	pb0 := openBundle(t, probe.bundle(), 0)
	if _, err := qwLibClose(t, context.Background(), probe, s, pb0, qwNow); err != nil {
		t.Fatal(err)
	}
	rename := 0
	for i, e := range pb0.r.snapshot() {
		if strings.HasPrefix(e, "rename history/") && strings.Contains(e, "-close-") {
			rename = i + 1
		}
	}
	b := openBundle(t, w.bundle(), 0)
	fired := false
	b.r.hook = func(n int, desc string) {
		if n == rename && !fired {
			fired = true
			if r := qwCLI(t, qwCall{now: qwNow.Add(time.Minute)}, "--dir", w.bundle(), "close", name2, "--reason", "the other", "--confirm", files.Digest(pb)); r.code != cli.ExitOK {
				t.Errorf("the close of the other attempt: (%d) %s", r.code, r.stderr)
			}
		}
	}
	done, err := qwLibClose(t, context.Background(), w, s, b, qwNow)
	if !fired {
		t.Fatal("the rename was not reached")
	}
	const want = "the closing record is written, and the check of the history refuses the bundle or does not end at it: run ritueel check history and read what it says"
	if err == nil || err.Error() != want {
		t.Errorf("the overtaken close: %v", err)
	}
	// the record stands, and the result says it, so that the failure of the command can carry it
	folder := qwClosingName(s.name, qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", s.name, "attempt.json"))))
	if done == nil || done.Ceremony != folder || done.Closed != s.name || done.RecordSHA256 != qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", folder, "record.json"))) {
		t.Errorf("the result of the overtaken close: %+v", done)
	}
	if got := len(qwClosings(t, w.bundle())); got != 2 {
		t.Errorf("%d closing folders", got)
	}
	if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code == cli.ExitOK {
		t.Errorf("check history is clean after two records that follow the same one: %s", h.stdout)
	}
}

// A ceremony folder whose name does not start with a time cannot be given a closing folder: close refuses it before it asks for the confirmation.
func TestQwCloseRefusesACeremonyFolderWhoseNameStartsWithNoTimeAndWritesNothing(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	for _, name2 := range []string{"apply-one", "20261127-apply", "20261127T120000-apply", "20261327T120000Z-apply", "x"} {
		t.Run(name2, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			dst := filepath.Join(w.bundle(), "history", name2)
			if err := os.Rename(filepath.Join(w.bundle(), "history", s.name), dst); err != nil {
				t.Fatal(err)
			}
			p, err := files.ReadPlan(qwRead(t, filepath.Join(dst, "plan.json")))
			if err != nil {
				t.Fatal(err)
			}
			a, err := files.ReadAttempt(qwRead(t, filepath.Join(dst, "attempt.json")))
			if err != nil {
				t.Fatal(err)
			}
			p.Ceremony, a.Ceremony = name2, name2
			pb, _ := p.Canonical()
			a.PlanSHA256 = files.Digest(pb)
			ab, _ := a.Canonical()
			for f, b := range map[string][]byte{"plan.json": pb, "attempt.json": ab} {
				if err := os.WriteFile(filepath.Join(dst, f), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before := w.list()
			res := qwClose(t, w.root, name2, files.Digest(pb), "the test", "--output", "json")
			got := fmt.Sprint(qwDecode(t, res.stdout)["reasons"])
			if res.code != cli.ExitRefused || got != "[attempt-damaged]" {
				t.Errorf("(%d) %s %s", res.code, got, res.stderr)
			}
			if !strings.Contains(res.stderr, "the name of the folder of the ceremony does not start with a time, so no closing folder can be named for it") {
				t.Errorf("the words: %s", res.stderr)
			}
			qwSame(t, "a refusal", before, w.list())
		})
	}
}
