package ceremony_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// The way on after the close of the attempt of an adoption in a personal bundle: to apply again in this bundle, said only when nothing stands in its way, and
// otherwise what stands in the way. The refusal of a new plan while the attempt is open says the same beforehand.

const (
	qwWayOtherOpen = "another attempt is open in this bundle, and it must be closed too"
	qwWayFiles     = "a file stands under roots/ or trust/ that no ceremony record lists"
)

func qwCannotWords(reasons ...string) string {
	return "ritueel apply cannot be run again in this bundle yet: " + strings.Join(reasons, "; ") + "; nothing is to be deleted or changed in the history by hand"
}

// qwLines are the lines of a text.
func qwHasLine(text, line string) bool { return strings.Contains("\n"+text, "\n"+line+"\n") }

// qwAddAttempt copies the ceremony of a stop into the bundle of the world under another name, as a second open attempt, and returns the digest of its plan.
func qwAddAttempt(t *testing.T, w *qwWorld, from *qwWorld, s *qwStop, name2 string, edit func(p *files.Plan, a *files.Attempt)) string {
	t.Helper()
	if err := os.CopyFS(filepath.Join(w.bundle(), "history", name2), os.DirFS(filepath.Join(from.bundle(), "history", s.name))); err != nil {
		t.Fatal(err)
	}
	return qwRewrite(t, w, name2, func(p *files.Plan, a *files.Attempt) {
		p.Ceremony, a.Ceremony = name2, name2
		if edit != nil {
			edit(p, a)
		}
	})
}

func TestQwTheWayOnAfterACloseNamesWhatStandsInTheWayAndPromisesNothingThen(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	const name2 = "20261127T120000Z-apply"
	const head = "ritueel: an attempt is open in "
	const mid = ": the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder; after the close, apply "
	refuse := func(t *testing.T, w *qwWorld, names string, words string) {
		t.Helper()
		plan := qwPlanOnly(t, w)
		want := head + names + mid + "still cannot be run in this bundle: " + words + "; nothing was written\n"
		if words == "" {
			want = head + names + mid + "can be run again in this bundle; nothing was written\n"
		}
		if plan.code != cli.ExitRefused || plan.stderr != want {
			t.Errorf("a new plan while the attempt is open: (%d) %q\nwant %q", plan.code, plan.stderr, want)
		}
	}
	t.Run("another attempt is open", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		plan2 := qwAddAttempt(t, w, w, s, name2, nil)
		refuse(t, w, "history/"+s.name+", history/"+name2, qwWayOtherOpen)
		res := qwClose(t, w.root, s.name, s.plan, "the first")
		if res.code != cli.ExitOK || !qwHasLine(res.stderr, qwCannotWords(qwWayOtherOpen)) || !qwHasLine(res.stderr, qwWordsOldKeyDir) || strings.Contains(res.stderr, qwWordsAgainHere) {
			t.Fatalf("(%d) %s", res.code, res.stderr)
		}
		// the other is the only one open now, and nothing else stands in the way
		refuse(t, w, "history/"+name2, "")
		res = qwClose(t, w.root, name2, plan2, "the second")
		if res.code != cli.ExitOK || !qwHasLine(res.stderr, qwWordsAgainHere) || strings.Contains(res.stderr, "cannot be run again") {
			t.Fatalf("(%d) %s", res.code, res.stderr)
		}
		if plan := qwPlanOnly(t, w); plan.code != cli.ExitOK {
			t.Errorf("a new plan after both are closed: (%d) %s", plan.code, plan.stderr)
		}
	})
	t.Run("a file stands that no record lists", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		if err := os.MkdirAll(filepath.Join(w.bundle(), "roots", "C"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.bundle(), "roots", "C", "root.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		refuse(t, w, "history/"+s.name, qwWayFiles)
		res := qwClose(t, w.root, s.name, s.plan, "the first")
		if res.code != cli.ExitOK || !qwHasLine(res.stderr, qwCannotWords(qwWayFiles)) || strings.Contains(res.stderr, qwWordsAgainHere) || !qwHasLine(res.stderr, qwWordsOldKeyDir) {
			t.Fatalf("(%d) %s", res.code, res.stderr)
		}
	})
}
