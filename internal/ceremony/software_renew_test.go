package ceremony_test

// The yearly renewal of a software key on simulated cards: the main key of the published card is extended when what it
// signs would end after it, the standby on its own card, and the keyring file holds the new signatures. The names have
// Software, the helpers start with sr.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// srNew is a software key the given months after its birth, with or without a signing key on a card.
func srNew(t *testing.T, months int, subkey bool) *rnW {
	t.Helper()
	k := sbLife(t)
	if subkey {
		k.sbSign("day-rel", suSerial, "release")
	} else {
		// no day-to-day card: a model that nothing opens
		k.day = cdNewCard(t, k.now, openpgpcardtest.Options{Serial: suSerial, AdminPIN: "12345678"})
		k.ride = k.inputs
	}
	w := &rnW{rkW: k, bound: k.now}
	w.now = w.bound.AddDate(0, months, 1)
	w.tree0 = qwSnapshot(t, w.root)
	w.opens0, w.asks0 = w.day.opens, w.day.asks
	w.reset()
	return w
}

// srYear plans and runs the renewal that is due and holds what a software key is after it. It says whether the main key was extended.
func (w *rnW) srYear(what string) (extended bool) {
	t := w.t
	t.Helper()
	w.reset()
	p, found := w.plan()
	sbWords(t, what+", the plan", strings.Join(p.Words(), "\n"))
	at := w.now
	if _, err := w.renew(p, found); err != nil {
		for e := err; e != nil; e = errors.Unwrap(e) {
			t.Logf("%T %.300v", e, e)
		}
		t.Fatalf("%s: %v\n%s", what, err, w.console)
	}
	w.clean(what)
	sbWords(t, what, w.console.String())
	if w.rootSigns != int(p.Plan.Touches) || !slices.Equal(w.asked, []string{"pin root-a"}) {
		t.Errorf("%s: %d signatures, asked %v", what, w.rootSigns, w.asked)
	}
	extended = slices.ContainsFunc(p.Plan.Renewal.Items, func(i files.RenewalItem) bool { return i.Object == "roots/B" })
	st := w.state()
	if end := at.AddDate(0, 36, 0).Truncate(time.Second); extended != st.Published().End.Equal(end) {
		t.Errorf("%s: extended %v, and the main key ends %s", what, extended, st.Published().End)
	}
	if !slices.Equal(st.Published().UserIDs, []string{sbUserB}) {
		t.Errorf("%s: the user IDs %q", what, st.Published().UserIDs)
	}
	w.sbKeyring()
	w.dayUntouched()
	w.now = w.now.Add(time.Minute)
	if w.due() {
		t.Errorf("%s: still due after it", what)
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		out := w.cli("", args...)
		// half a year before its end the standby has a notice of its own
		visit := out.code == 10 && strings.Contains(out.stdout, "notice: root standby-key-ends") && strings.Contains(out.stdout, "ritueel apply --with root-b")
		if out.code != 0 && !visit || strings.Contains(out.stdout, "neither is extending") {
			t.Errorf("%s, %v: %d %s %s", what, args, out.code, out.stdout, out.stderr)
		}
	}
	return extended
}

// srVisit extends the standby on its own card.
func (w *rnW) srVisit(what string) {
	t := w.t
	t.Helper()
	v := &svW{rnW: w}
	found, err := w.find()
	if err != nil {
		t.Fatal(err)
	}
	card, _, ok := found.StandbyVisit()
	if !ok || card != "root-b" {
		t.Fatalf("%s: the card of the standby: %q", what, card)
	}
	v.card, v.label = card, v.standby().Label
	w.reset()
	w.rootAt, w.rootPIN = 1, bytes.Clone(mmkPINs[1])
	defer func() { w.rootAt, w.rootPIN = 0, bytes.Clone(mmkPINs[0]) }()
	before, at := v.newestSet(), w.now
	p, found := v.visit()
	if _, err := w.renew(p, found); err != nil {
		t.Fatalf("%s: %v\n%s", what, err, w.console)
	}
	w.clean(what)
	if s := v.standby(); !s.End.Equal(at.AddDate(0, 36, 0).Truncate(time.Second)) || !slices.Equal(s.UserIDs, []string{sbUserC}) {
		t.Errorf("%s: the standby ends %s, user IDs %q", what, s.End, s.UserIDs)
	}
	_, a, _ := strings.Cut(before, "-")
	if _, b, _ := strings.Cut(v.newestSet(), "-"); a != b {
		t.Errorf("%s: the published certificate changed", what)
	}
	w.sbKeyring()
	w.dayUntouched()
}

// Seven years: a renewal every ten months, and the card of the standby once before it ends. No main key ends in between.
func TestASoftwareKeyLivesSevenYears(t *testing.T) {
	for _, subkey := range []bool{true, false} {
		t.Run(fmt.Sprintf("signing key %v", subkey), func(t *testing.T) {
			w := srNew(t, 0, subkey)
			var extended []int
			for n := 1; n <= 8; n++ {
				w.now = w.now.AddDate(0, 10, 0)
				st := w.state()
				for _, k := range st.MainKeys {
					if !k.End.After(w.now) {
						t.Fatalf("run %d: the key %s ended %s", n, k.Label, k.End)
					}
				}
				if w.srYear(fmt.Sprintf("run %d", n)) {
					extended = append(extended, n)
				}
				if n == 3 || n == 6 {
					w.srVisit(fmt.Sprintf("the visit after run %d", n))
				}
			}
			if !slices.Equal(extended, []int{3, 6}) {
				t.Errorf("the main key was extended in the runs %v", extended)
			}
		})
	}
}

// A renewal after everything has ended: the main key first, then what is below it, and the standby on its own card.
func TestASoftwareKeyIsRenewedAfterItsEnd(t *testing.T) {
	for _, subkey := range []bool{true, false} {
		t.Run(fmt.Sprintf("signing key %v", subkey), func(t *testing.T) {
			w := srNew(t, 40, subkey)
			if out := w.cli("", "status"); out.code != 12 || !strings.Contains(out.stdout, "ended on") {
				t.Errorf("status: %d %s %s", out.code, out.stdout, out.stderr)
			}
			w.srVisit("the visit after the end")
			w.now = w.now.Add(time.Hour)
			if !w.srYear("the renewal after the end") {
				t.Error("the main key was not extended")
			}
		})
	}
}

// Before the window nothing is due, and a clock before the last signature signs nothing.
func TestASoftwareKeyIsNotRenewedTooEarlyOrWithAWrongClock(t *testing.T) {
	w := srNew(t, 8, true)
	if w.due() {
		t.Error("a renewal is due in month 8")
	}
	w.now = w.bound.AddDate(0, 26, 0)
	p, found := w.plan()
	tree := len(qwSnapshot(t, w.root))
	w.now = w.bound.AddDate(0, -6, 0)
	if _, err := ceremony.MakeRenewalPlan(found, w.env("")); err == nil || !strings.Contains(err.Error(), "check the clock") {
		t.Errorf("a clock before the key: %v", err)
	}
	if _, err := w.renew(p, found); err == nil || w.rootSigns != 0 {
		t.Errorf("the run with that clock: %v, %d signatures", err, w.rootSigns)
	}
	if n := len(qwSnapshot(t, w.root)); n != tree {
		t.Errorf("a refusal wrote: %d files, there were %d", n, tree)
	}
}

// The visit of the standby's card is refused for every other card, and a reason has no place.
func TestTheVisitOfASoftwareKeyRefusesAnotherCard(t *testing.T) {
	w := &svW{rnW: srNew(t, 24, true)}
	for _, name := range []string{"root-a", "day-rel", "nobody"} {
		_, err := w.findWith(name, "")
		var usage *ceremony.UsageError
		if !errors.As(err, &usage) || !strings.Contains(usage.Msg, "the card of your standby key is root-b") {
			t.Errorf("%s: %v", name, err)
		}
	}
	var usage *ceremony.UsageError
	if _, err := w.findWith("root-b", "why"); !errors.As(err, &usage) || !strings.Contains(usage.Msg, "leave it out") {
		t.Errorf("a reason: %v", err)
	}
	early := sbCards(t)
	_, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: early.fs(), Now: func() time.Time { return early.now }, With: "root-b"})
	if !errors.As(err, &usage) || !strings.Contains(usage.Msg, "no standby key yet") {
		t.Errorf("before the birth: %v", err)
	}
}

// A stop at every touch of a renewal that extends the main key: closed, and run again.
func TestARenewalOfASoftwareKeyStopsAtEveryTouch(t *testing.T) {
	w := srNew(t, 26, true)
	now := w.now
	p, _ := w.plan()
	if p.Plan.Touches != 3 {
		t.Fatalf("%d touches", p.Plan.Touches)
	}
	for n := 1; n <= int(p.Plan.Touches); n++ {
		w.restore()
		w.now = now
		p, found := w.plan()
		w.onSign = func(i int) {
			if i == n {
				w.cards[0].NoTouch()
			}
		}
		_, err := w.renew(p, found)
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepChangeSign {
			t.Fatalf("touch %d: %v\n%s", n, err, w.console)
		}
		sbWords(t, "the stop", err.Error())
		w.stopAndRunAgain(p, err)
		w.sbKeyring()
	}
}

const srSweepParts = 4

func TestARenewalOfASoftwareKeyStopsAtEveryWrite0(t *testing.T) { srSweep(t, 0) }
func TestARenewalOfASoftwareKeyStopsAtEveryWrite1(t *testing.T) { srSweep(t, 1) }
func TestARenewalOfASoftwareKeyStopsAtEveryWrite2(t *testing.T) { srSweep(t, 2) }
func TestARenewalOfASoftwareKeyStopsAtEveryWrite3(t *testing.T) { srSweep(t, 3) }

func srSweep(t *testing.T, part int) {
	t.Helper()
	w := srNew(t, 26, true)
	now := w.now
	p, found := w.plan()
	if _, err := w.renew(p, found); err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	writes := w.fsst.writes
	if writes < 10 {
		t.Fatalf("%d writes", writes)
	}
	full := errors.New("the disk is full")
	for _, kill := range []bool{false, true} {
		for at := 1 + part; at <= writes; at += srSweepParts {
			w.restore()
			w.now = now
			p, found := w.plan()
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, full
			if kill {
				w.fsst.onOp = func(kind, _ string, n int) {
					if kind == "write" && n >= at {
						w.fsst.mu.Lock()
						w.fsst.at, w.fsst.fired = n+1, ""
						w.fsst.mu.Unlock()
					}
				}
			}
			_, err := w.renew(p, found)
			if t.Failed() {
				t.FailNow()
			}
			if err == nil {
				w.fsst.onOp, w.fsst.at = nil, 0
				w.clean(fmt.Sprintf("write %d of %d failed and the run went on", at, writes))
				continue
			}
			w.stopAndRunAgain(p, fmt.Errorf("write %d of %d, kill %v: %w", at, writes, kill, err))
		}
	}
}

// A visit of the standby's card that stops at its touch is closed and run again.
func TestTheVisitOfASoftwareKeyStopsAtItsTouch(t *testing.T) {
	w := srNew(t, 24, false)
	v := &svW{rnW: w, card: "root-b", label: "C"}
	w.rootAt, w.rootPIN = 1, bytes.Clone(mmkPINs[1])
	held := v.trustFiles(v.newestSet())
	p, found := v.visit()
	w.onSign = func(int) { w.cards[1].NoTouch() }
	_, err := w.renew(p, found)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		t.Fatalf("no stop: %v", err)
	}
	w.onSign, w.fsst.at = nil, 0
	w.cards[1].Touch()
	if out := w.close(p.Name); out.code != 0 {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	w.clean("after the close")
	if len(held) != len(v.trustFiles(v.newestSet())) {
		t.Error("the closed visit changed the set")
	}
	w.now = w.now.Add(time.Hour)
	w.srVisit("the visit again")
}

// A second signing key that would outlive the main key: the ceremony that binds it extends the main key first.
func TestANewSigningKeyExtendsTheMainKeyOfASoftwareKey(t *testing.T) {
	w := srNew(t, 10, true)
	w.srYear("the first renewal")
	w.now = w.bound.AddDate(0, 20, 0)
	w.srYear("the second renewal")
	w.now = w.bound.AddDate(0, 24, 0)
	w.day.maker = attesttest.NewMaker(t, attesttest.MakerOptions{Now: w.now, TokenECDSA: true})
	if w.due() {
		t.Fatal("a renewal goes first, so this test shows nothing")
	}
	w.reset()
	w.sbSign("day-two", "23456789", "release-two")
	if end := w.state().Published().End; !end.After(w.now.AddDate(0, 35, 0)) {
		t.Errorf("the main key ends %s", end)
	}
	if n := w.sbKeyring(); n != 2 {
		t.Errorf("%d subkeys", n)
	}
	sbWords(t, "the binding", w.console.String())
}
