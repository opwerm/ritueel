package ceremony_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// In a bundle that holds a completed adoption, whose record lists the root file and the trust set, the words that say what stands in the way of an apply do not
// say "a file stands under roots/ or trust/ that no ceremony record lists": the files of the completed adoption are listed, so it would not be true. The look at
// the files (personalstate.FilesStand) is asked only of a bundle that holds no completed apply.
func TestQwTheWayOnOfABundleWithACompletedAdoptionNamesNoFileThatNoRecordLists(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	qwAllStops(t)
	w := qwNewWorld(t, qwKept.whole.tree)
	from := qwNewWorld(t, s.tree)
	const name2 = "20261127T120000Z-apply"
	plan2 := qwAddAttempt(t, w, from, s, name2, func(p *files.Plan, a *files.Attempt) {
		r := *p.Root
		r.Label = "B"
		p.Root = &r
		a.Root = "B"
	})
	// every file under roots/ and trust/ is listed by the record of the completed adoption
	if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK {
		t.Fatalf("check history: (%d) %s", h.code, h.stderr)
	}
	plan := qwPlanOnly(t, w)
	if strings.Contains(plan.stderr, "no ceremony record lists") {
		t.Errorf("the refusal of a new plan says that a file stands that no record lists, in a bundle whose record lists them all: %s", plan.stderr)
	}
	res := qwClose(t, w.root, name2, plan2, "the second")
	if res.code != cli.ExitOK {
		t.Fatalf("(%d) %s", res.code, res.stderr)
	}
	if strings.Contains(res.stderr, "no ceremony record lists") {
		t.Errorf("close says that a file stands that no record lists, in a bundle whose record lists them all:\n%s", res.stderr)
	}
}
