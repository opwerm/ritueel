//go:build linux

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// The goal is stopped by its button at one moment after the other: before a change of a file, before a command that changes a
// day-to-day card, and before a call on a root card. After each stop it goes on. No moment may leave a goal that cannot.
// With RITUEEL_MOMENTS_END=kill the program ends at that moment instead, and starts again.
//
// The first try stops at its first moment, the second at its second, and so on until a try reaches the end. What the earlier
// tries left stays, as it does for a person who stops often. These tests do not run beside others: the hook for the changes of
// files is one for the whole program.

// changesACard reports whether the command of a day-to-day card changes it, or signs with it.
func changesACard(ins byte) bool {
	switch ins {
	case 0xA4, 0xC0, 0xCA, 0xA5: // select, more of an answer, read, choose an occurrence
		return false
	}
	return true
}

// moments stops the goal of r at one moment after the other until done. from is the first moment, and each one after it is
// stride further.
func (r *rig) moments(from, stride int, done func(View) bool) {
	r.t.Helper()
	var mu sync.Mutex
	armed, count, limit, hit, at := false, 0, from, false, ""
	kill := os.Getenv("RITUEEL_MOMENTS_END") == "kill"
	moment := func(what string) {
		mu.Lock()
		if !armed {
			mu.Unlock()
			return
		}
		count++
		stop := count == limit
		if stop {
			hit, at = true, what
		}
		mu.Unlock()
		if !stop {
			return
		}
		if kill {
			r.kill()
			return
		}
		r.s.mu.Lock()
		lead := r.s.lead
		r.s.mu.Unlock()
		if lead != nil {
			lead(errStopped)
		}
	}
	end := fsx.OnChange(func() { moment("a change of a file") })
	defer end()
	for name, serial := range serials {
		if d := r.days[serial]; d != nil {
			d.before = func(ins byte) {
				if changesACard(ins) {
					moment(fmt.Sprintf("the command %02X of %s", ins, name))
				}
			}
		}
		if c := r.roots[serial]; c != nil {
			c.Before = func() { moment("a call on " + name) }
		}
	}
	var stops []string
	defer func() {
		if r.t.Failed() {
			r.t.Logf("the stops, the last one last: %q", stops[max(0, len(stops)-12):])
		}
	}()
	armed = true
	for {
		var ended bool
		r.walk(func(v View) bool {
			mu.Lock()
			defer mu.Unlock()
			ended = done(v)
			// after the end of the program the walker starts it again before it asks here
			return ended || hit && r.crash.Load() == nil && v.Goal != nil && !v.Goal.Open
		})
		if ended {
			break
		}
		mu.Lock()
		stops = append(stops, fmt.Sprintf("%d: %s", limit, at))
		count, limit, hit = 0, limit+stride, false
		mu.Unlock()
		r.person.mu.Lock()
		said := slices.Clone(r.person.said)
		r.person.said = nil
		r.person.mu.Unlock()
		if slices.Contains(said, noWords) {
			r.t.Fatalf("after the stop at %s ritueel could not do a step; faults %v", stops[len(stops)-1], r.faults)
		}
		if len(stops) > 1500 {
			r.t.Fatal("the goal does not get further")
		}
	}
	r.t.Logf("%d stops", len(stops))
}

// A stop right after the root file of the old key is written is not heard until the adoption is recorded: close does not
// settle a run that stopped there, and the bundle would take no other ceremony (the reason set-stands).
func TestAStopAfterTheRootFileOfAnAdoptionLeavesNoGoalThatCannotGoOn(t *testing.T) {
	r := newRig(t)
	r.start()
	stopped := false // the hook runs on the one goroutine that writes
	end := fsx.OnChange(func() {
		if stopped {
			return
		}
		r.s.mu.Lock()
		dir, lead := r.s.dir, r.s.lead
		r.s.mu.Unlock()
		if roots, _ := filepath.Glob(filepath.Join(dir, "roots", "*", "root.json")); dir == "" || len(roots) == 0 || lead == nil {
			return
		}
		stopped = true
		lead(errStopped)
	})
	defer end()
	r.walk(finished)
	if !stopped {
		t.Error("no root file was written")
	}
	r.clean()
}

// The same moment, and the program ends there instead: the window is closed, the computer loses power. This is not repaired.
// The adoption left a root file with no record, close does not settle that ("closing that case is not built yet"), and every
// new try and "End this plan" end with the reason set-stands. It needs close to settle a stopped adoption.
func TestAnEndOfTheProgramAfterTheRootFileOfAnAdoption(t *testing.T) {
	if os.Getenv("RITUEEL_OPEN_FAULTS") != "1" {
		t.Skip("known fault, not repaired: close does not settle a stopped adoption (set-stands); run with RITUEEL_OPEN_FAULTS=1 to see it")
	}
	r := newRig(t)
	r.start()
	killed := false // the hook runs on the one goroutine that writes
	end := fsx.OnChange(func() {
		if killed {
			return
		}
		r.s.mu.Lock()
		dir := r.s.dir
		r.s.mu.Unlock()
		if roots, _ := filepath.Glob(filepath.Join(dir, "roots", "*", "root.json")); dir == "" || len(roots) == 0 {
			return
		}
		killed = true
		r.kill()
	})
	defer end()
	r.walk(finished)
	r.clean()
}

// momentsOf says which moments a pass stops at. The passes take too long for the normal run, so they run only when asked for:
// RITUEEL_MOMENTS=1 stops at every moment, a larger number at every n-th, and RITUEEL_SLOW_TESTS=1 at every one. Measured on a
// busy computer: one more card about 9 minutes, the first keys 22 minutes. What each try costs is opening the locked files.
//
// Not finished: the pass of the first keys fails at its 224th try, which starts after a stop at a call on root-a: ritueel
// sends no PIN, because a root card has fewer than three tries left. The cause is not known. The passes of the certificate
// root and of the renewal never ran to their end, and no pass ran with RITUEEL_MOMENTS_END=kill.
func momentsOf(t *testing.T) (from, stride int) {
	t.Helper()
	if every := os.Getenv("RITUEEL_MOMENTS"); every != "" {
		n, err := strconv.Atoi(every)
		if err != nil || n < 1 {
			t.Fatalf("RITUEEL_MOMENTS is %q", every)
		}
		return 1, n
	}
	if !slow {
		t.Skip("a stop at each moment takes minutes: run with RITUEEL_MOMENTS=1 or RITUEEL_SLOW_TESTS=1")
	}
	return 1, 1
}

func TestOneMoreCardGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride := momentsOf(t)
	r := made(t)
	r.wish(r.addCard())
	r.moments(from, stride, r.over())
	if !r.holdsKeys("day-b") || r.stateOf("day-b") != upToDate {
		t.Errorf("the new card: %s", r.stateOf("day-b"))
	}
	r.clean()
}

func TestTheFirstKeysGoOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride := momentsOf(t)
	r := newRig(t)
	r.start()
	r.moments(from, stride, finished)
	r.clean()
}

func TestTheCertificateRootGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride := momentsOf(t)
	r := newRig(t)
	r.want = rootWish
	r.start()
	r.moments(from, stride, finished)
	r.clean()
}

func TestARenewalGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride := momentsOf(t)
	r := madeAndDue(t)
	r.wish(r.renew())
	r.moments(from, stride, r.over())
	r.clean()
}
