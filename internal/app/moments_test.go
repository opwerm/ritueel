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
// The program can end at that moment instead, and start again.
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
func (r *rig) moments(from, stride int, kill bool, done func(View) bool) {
	r.t.Helper()
	var mu sync.Mutex
	armed, count, limit, hit, at := false, 0, from, false, ""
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
		r.t.Logf("stopped at %s", stops[len(stops)-1]) // with -v it says how far a long pass is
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

// momentsOf says which moments a pass stops at, and whether the program ends there. The normal run ends the program at
// every normal-th moment: a full pass takes many minutes, because each try opens locked files. RITUEEL_MOMENTS=1 passes
// every moment, a larger number every n-th, by the button, or by the end of the program with RITUEEL_MOMENTS_END=kill.
// RITUEEL_SLOW_TESTS=1 passes every moment by the button.
func momentsOf(t *testing.T, normal int) (from, stride int, kill bool) {
	t.Helper()
	kill = os.Getenv("RITUEEL_MOMENTS_END") == "kill"
	if every := os.Getenv("RITUEEL_MOMENTS"); every != "" {
		n, err := strconv.Atoi(every)
		if err != nil || n < 1 {
			t.Fatalf("RITUEEL_MOMENTS is %q", every)
		}
		return 1, n, kill
	}
	if slow {
		return 1, 1, kill
	}
	return normal, normal, true
}

func TestOneMoreCardGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride, kill := momentsOf(t, 40)
	r := made(t)
	r.wish(r.addCard())
	r.moments(from, stride, kill, r.over())
	if !r.holdsKeys("day-b") || r.stateOf("day-b") != upToDate {
		t.Errorf("the new card: %s", r.stateOf("day-b"))
	}
	r.clean()
}

func TestTheFirstKeysGoOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride, kill := momentsOf(t, 150)
	r := newRig(t)
	r.start()
	r.moments(from, stride, kill, finished)
	r.clean()
}

func TestTheCertificateRootGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride, kill := momentsOf(t, 80)
	r := newRig(t)
	r.want = rootWish
	r.start()
	r.moments(from, stride, kill, finished)
	r.clean()
}

func TestARenewalGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride, kill := momentsOf(t, 20)
	r := madeAndDue(t)
	r.wish(r.renew())
	r.moments(from, stride, kill, r.over())
	r.clean()
}
