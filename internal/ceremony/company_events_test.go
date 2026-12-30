//go:build linux || darwin

package ceremony_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

// The events of the birth of a certificate root without recovery keys: the list that a program shows, with every touch.
func TestTheEventsOfABirthOfACertificateRoot(t *testing.T) {
	w := ceNew(t, ckOptions{both: true, noRecovery: true})
	e := &evWatch{t: t}
	w.events = e.hear
	if _, err := w.run(aoClock, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	p := w.crunW.plan
	evIs(t, p, p.Plan.Touches,
		"check-management-key|root-a|A||0-0|1", "check-management-key|root-b|B||0-0|1",
		"write-placeholder|root-b|B||0-0|1", "make-key|root-b|B||0-0|1", "write-placeholder|root-a|A||0-0|1", "make-key|root-a|A||0-0|1",
		"sign-own-certificate|root-a|A||1-1|1", "sign-end-notices|root-a|A||2-2|1",
		"sign-own-certificate|root-b|B||3-3|1", "sign-end-notices|root-b|B||4-4|1", "sign-root-list|root-b|B||5-5|1")
	e.are("a whole run", evWant(p.Lines()))
	w.touches(e.waits)
}

// A signature that nobody touches is told as the stop of its line.
func TestTheEventsOfABirthOfACertificateRootThatStops(t *testing.T) {
	w := ceNew(t, ckOptions{both: true, noRecovery: true})
	e := &evWatch{t: t}
	w.events = e.hear
	w.signs["101 x509-root"] = "touch"
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("no stop")
	}
	e.are("stopped", evStop(w.crunW.plan.Lines(), 7))
}

// A birth with recovery keys has no list yet.
func TestTheEventsOfABirthWithRecoveryKeysAreNotTold(t *testing.T) {
	w := ceNew(t, ckOptions{both: true})
	w.events = func(ev ceremony.Event) { t.Errorf("told %v", ev.Kind) }
	if _, err := w.run(aoClock, nil); err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
}
