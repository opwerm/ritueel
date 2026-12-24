package ceremony_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

// The stops of the first apply of a bundle that is not personal, which births two roots, A and B, with the kit of the run: a cut at every changing
// call of the file system. Its journals hold birth lines and removal and certificate signatures, and its plan lists two roots.
var qwMade struct {
	once  sync.Once
	stops []*qwStop
	whole *qwStop
	total int
}

func qwMakeStops(t *testing.T) []*qwStop {
	t.Helper()
	qwMade.once.Do(func() {
		l := rtLayoutOf(t, pfName)
		qwMade.total = l.total
		seen := map[string]bool{}
		for n := 1; n <= l.total; n++ {
			r := rtNew(t, rtFailAt(n))
			p, f := r.plan()
			in := r.in(p, f, rtFlag(p))
			_, err := ceremony.Run(context.Background(), in)
			s := &qwStop{what: fmt.Sprintf("a first apply cut at write %d of %d", n, l.total), tree: qwSnapshot(t, r.root), name: p.Name, plan: p.SHA256, in: in}
			if err != nil {
				s.text = err.Error()
				if st, ok := rtStopped(err); ok {
					s.stopped, s.step = st, st.Step
				}
			}
			s.disk = qwFactsOf(s.tree, s.name)
			s.attempt = s.disk.attempt && !s.disk.record
			s.set = s.disk.rootJSON || s.disk.setDir
			key := qwBundleDigest(s.tree) + "|" + s.step
			if !seen[key] {
				seen[key] = true
				qwMade.stops = append(qwMade.stops, s)
			}
		}
		r := rtNew(t)
		p, f := r.plan()
		if _, err := ceremony.Run(context.Background(), r.in(p, f, rtFlag(p))); err == nil {
			qwMade.whole = &qwStop{what: "the whole first apply", tree: qwSnapshot(t, r.root), name: p.Name, plan: p.SHA256}
			qwMade.whole.disk = qwFactsOf(qwMade.whole.tree, p.Name)
		}
	})
	return qwMade.stops
}

func TestQwCloseSettlesTheAttemptOfEveryStopOfAFirstApplyOrRefusesWithNothingWritten(t *testing.T) {
	stops := qwMakeStops(t)
	if len(stops) < 20 || qwMade.whole == nil {
		t.Fatalf("the kit made %d stops", len(stops))
	}
	qwCloseAtEachStop(t, stops, "the bundle has a ceremony record")
}
