//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"
)

// Plans and their staleness: a saved plan is bound to the end of the chain that it was made against.

const (
	qvStaleSequence = "the plan was made against the trust set of sequence 0, and the newest trust set of the bundle is another; nothing was written"
	qvStaleNoRecord = "the plan was made against a bundle with no ceremony record, and the bundle holds one now; nothing was written"
	qvStaleEnd      = "the plan was made against a history that ended at a ceremony record that is not the end of the history now: a record was written after the plan was made; nothing was written"
)

// refusedRun runs the plan and holds the result to a refusal with the reason and the words, and the bundle and the key directory to what they were.
func (l *qvLife) refusedRun(plan, digest, keys string, now time.Time, code ExitCode, reason, words string) {
	l.t.Helper()
	before, keysBefore := rcBundleListing(l.t, l.bundle), rcListing(l.t, keys)
	r := l.adopt(plan, digest, keys, now)
	var reasons []string
	if r.stdout != "" {
		reasons = agReasons(apObject(l.t, r.stdout))
	}
	if r.code != code || (reason != "" && (len(reasons) != 1 || reasons[0] != reason)) || !strings.Contains(r.stderr, words) {
		l.t.Errorf("(%d, %v, %q), want %d %s %q", int(r.code), reasons, r.stderr, int(code), reason, words)
	}
	crqSame(l.t, "a refused run writes nothing to the bundle", before, rcBundleListing(l.t, l.bundle))
	crqSame(l.t, "a refused run writes nothing to the key directory", keysBefore, rcListing(l.t, keys))
}

func TestQvPlansAndStaleness(t *testing.T) {
	t.Run("a plan made with no record, run after a close", func(t *testing.T) {
		l := qvNewLife(t)
		p0, d0 := l.mustPlan(l.tick())
		now := l.tick()
		p1, d1 := l.mustPlan(now)
		keys1 := apKeys(t)
		l.stop(stopClock, p1, d1, keys1, now)
		if cl := l.closeAttempt(qvCeremonyOfPlan(p1), d1, l.tick()); cl.code != ExitOK {
			t.Fatalf("close: (%d, %q)", int(cl.code), cl.stderr)
		}
		// the first plan is the plan of a bundle with no record, and the bundle holds one: stale, before plan-used, with nothing written
		l.refusedRun(p0, d0, apKeys(t), l.at, ExitRefused, "plan-stale", qvStaleNoRecord)
	})

	t.Run("a plan made after a close, run after another close", func(t *testing.T) {
		l := qvNewLife(t)
		now := l.tick()
		p0, d0 := l.mustPlan(now)
		l.stop(stopClock, p0, d0, apKeys(t), now)
		l.closeAttempt(qvCeremonyOfPlan(p0), d0, l.tick())
		t2, t3 := l.tick(), l.tick()
		p2, d2 := l.mustPlan(t2)
		p3, d3 := l.mustPlan(t3)
		l.stop(stopClock, p3, d3, apKeys(t), t3)
		l.closeAttempt(qvCeremonyOfPlan(p3), d3, l.tick())
		l.refusedRun(p2, d2, apKeys(t), t2, ExitRefused, "plan-stale", qvStaleEnd)
	})

	t.Run("a plan run twice, and a plan made before a completed adoption by another plan", func(t *testing.T) {
		l := qvNewLife(t)
		now := l.tick()
		p0, d0 := l.mustPlan(now)
		l.stop(stopClock, p0, d0, apKeys(t), now)
		l.closeAttempt(qvCeremonyOfPlan(p0), d0, l.tick())
		ta, tb := l.tick(), l.tick()
		pa, da := l.mustPlan(ta)
		pb, db := l.mustPlan(tb)
		keysB := apKeys(t)
		run := l.adopt(pb, db, keysB, tb)
		if run.code != ExitOK {
			t.Fatalf("(%d, %q)", int(run.code), run.stderr)
		}
		// the first plan of the two: the end of the chain is the adoption now
		// (the trust set of the adoption is the newest, and no plan of the two names it)
		l.refusedRun(pa, da, apKeys(t), ta, ExitRefused, "plan-stale", qvStaleSequence)
		// the plan that ran, run again: it names the closing record and no trust set, and the adoption wrote the first
		l.refusedRun(pb, db, apKeys(t), tb, ExitRefused, "plan-stale", qvStaleSequence)
	})

}

// A plan made in the second of the stopped plan, which a clock that went back could do, is refused and writes nothing: the folder of the closed
// ceremony and its plan are history.
func TestQvAPlanInTheSecondOfAStoppedPlanIsRefused(t *testing.T) {
	l := qvNewLife(t)
	now := l.tick()
	p1, d1 := l.mustPlan(now)
	l.stop(stopClock, p1, d1, apKeys(t), now)
	l.closeAttempt(qvCeremonyOfPlan(p1), d1, l.tick())
	before := rcBundleListing(t, l.bundle)
	p2, _, r := l.plan(now)
	if p2 != "" || r.code != ExitFailure || !strings.Contains(r.stderr, "a plan was made in the same second, and the folder history/"+qvCeremonyOfPlan(p1)+" exists already") {
		t.Errorf("(%d, %q, %q)", int(r.code), p2, r.stderr)
	}
	crqSame(t, "a refused plan writes nothing", before, rcBundleListing(t, l.bundle))
	if h := qtDo(t, qvCallAt(l.at), "--dir", l.bundle, "check", "history"); h.code != ExitOK {
		t.Errorf("check history (%d, %q)", int(h.code), h.stderr)
	}
}
