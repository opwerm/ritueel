package ceremony_test

// The yearly renewal below a main key that was brought along and that is a key file: the key file signs, no card is
// opened, and the key itself gets a later end when a new binding needs one. The helpers start with kf.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
)

// kfNew is an adopted key with a signing and an SSH key that a card made, and the clock at their ceremony.
func kfNew(t *testing.T) (*cgW, *cdCard) {
	t.Helper()
	w, k := cdTwo(t)
	p, found := w.mustPlan()
	if _, err := w.run(p, found); err != nil {
		t.Fatalf("the keys of the card: %v\n%s", err, w.console)
	}
	return w, k
}

func (w *cgW) kfDue() bool {
	w.t.Helper()
	found, err := w.find()
	if err != nil {
		w.t.Fatalf("find at %s: %v", w.now, err)
	}
	return found.Renews()
}

func (w *cgW) kfPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found, err := w.find()
	if err != nil {
		w.t.Fatalf("find: %v", err)
	}
	if !found.Renews() {
		w.t.Fatalf("no renewal is what is next at %s: %v, %q", w.now, found.Applies, found.Notes)
	}
	p, err := ceremony.MakeRenewalPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v", err)
	}
	return p, found
}

func (w *cgW) kfRun(p *ceremony.PlanOut, found *ceremony.Found) (*ceremony.Done, error) {
	w.t.Helper()
	was := w.ride
	defer func() { w.ride = was }()
	w.ride = func(in *ceremony.RunIn) {
		if found != nil {
			in.Wanted = found.RenewalWanted()
		}
	}
	w.asks, w.opens = 0, 0
	w.console.Reset()
	return w.run(p, found)
}

// kfMade are the subkeys that a ceremony of the bundle made and that are not revoked, by their end.
func (w *cgW) kfMade(st *personalstate.State) (out []personalstate.Subkey) {
	w.t.Helper()
	old := map[string]bool{}
	for _, e := range cgKept.tree {
		if strings.HasPrefix(e.rel, "ca/trust/1-") && strings.HasSuffix(e.rel, ".pgp") {
			for _, s := range cgSubkeysOf(w.t, e.data) {
				old[s.Fingerprint] = true
			}
		}
	}
	for _, s := range st.Subkeys {
		if !old[s.Fingerprint] {
			out = append(out, s)
		}
	}
	return out
}

// kfYear plans and runs the renewal that is due, holds its result, and says whether the key itself was extended.
func (w *cgW) kfYear(what string, subkeys int) (extended bool) {
	t := w.t
	t.Helper()
	before := w.state()
	p, found := w.kfPlan()
	at := w.now
	words := strings.Join(p.Words(), "\n")
	for _, not := range []string{"root card", "published key", "touches: "} {
		if strings.Contains(words, not) {
			t.Errorf("%s: the plan says %q:\n%s", what, not, words)
		}
	}
	for _, want := range []string{"renews what ends soon under your adopted key", "you need: the key directory", "limit: "} {
		if !strings.Contains(words, want) {
			t.Errorf("%s: the plan does not say %q:\n%s", what, want, words)
		}
	}
	if p.Plan.Root.Store != "software" || !p.Plan.Root.Copyable || p.SignsOnRootCard() || p.Plan.Version != 1 {
		t.Errorf("%s: the root of the plan %+v, version %d", what, p.Plan.Root, p.Plan.Version)
	}
	done, err := w.kfRun(p, found)
	if err != nil {
		for e := err; e != nil; e = errors.Unwrap(e) {
			t.Logf("%T %.300v", e, e)
		}
		t.Fatalf("%s: %v\n%s", what, err, w.console)
	}
	w.clean(what)
	if w.opens != 1 || w.asks != 1 {
		t.Errorf("%s: the key store was opened %d times and the passphrase asked %d times", what, w.opens, w.asks)
	}
	if said := w.console.String(); strings.Contains(said, "root card") || strings.Contains(said, "published key") {
		t.Errorf("%s: the run speaks of a root card:\n%s", what, said)
	}
	extended = slices.ContainsFunc(p.Plan.Renewal.Items, func(i files.RenewalItem) bool { return strings.HasPrefix(i.Object, "roots/") })
	st := w.state()
	ends := at.AddDate(0, 13, 0).Truncate(time.Second)
	made := w.kfMade(st)
	if len(made) != subkeys {
		t.Fatalf("%s: %d subkeys", what, len(made))
	}
	for _, s := range made {
		if !s.End.Equal(ends) || s.Revoked {
			t.Errorf("%s: the subkey %s ends %s, want %s", what, s.Fingerprint, s.End, ends)
		}
	}
	if extended == st.End.Equal(before.End) || st.End.Before(ends) {
		t.Errorf("%s: extended %v, the key ended %s and ends %s", what, extended, before.End, st.End)
	}
	if !slices.Equal(st.UserIDs, before.UserIDs) || st.PrimaryUserID != before.PrimaryUserID || len(st.Subkeys) != len(before.Subkeys) {
		t.Errorf("%s: the user IDs %q, %d subkeys", what, st.UserIDs, len(st.Subkeys))
	}
	if r := done.Roots[0]; r.Store != "software" || r.NotAfter != st.End.UTC().Format(time.RFC3339) {
		t.Errorf("%s: the result says %+v", what, r)
	}
	w.now = w.now.Add(time.Minute)
	if w.kfDue() {
		t.Errorf("%s: still due after it", what)
	}
	if out := w.cli("", "check", "history"); out.code != 0 {
		t.Errorf("%s, check history: %d %s %s", what, out.code, out.stdout, out.stderr)
	}
	if out := w.cli("", "status"); strings.Contains(out.stdout, "ritueel apply renews now") {
		t.Errorf("%s, status: %d %s", what, out.code, out.stdout)
	}
	return extended
}

// Six years below a key file: a renewal every ten months. The day in the root file stays what it was, and the key gets a later end when it needs one.
func TestTheSubkeysOfAKeyFileAreRenewedEveryYear(t *testing.T) {
	w, k := kfNew(t)
	opens := k.opens
	var extended []int
	for n := 1; n <= 7; n++ {
		w.now = w.now.AddDate(0, 10, 0)
		if out := w.cli("", "status"); !strings.Contains(out.stdout, "renew") {
			t.Errorf("status before run %d: %d %s", n, out.code, out.stdout)
		}
		if w.kfYear(fmt.Sprintf("run %d", n), 2) {
			extended = append(extended, n)
		}
	}
	// the key ends three years after its adoption, and from then on it lasts as long as the subkeys
	if !slices.Equal(extended, []int{3, 4, 5, 6, 7}) {
		t.Errorf("the key was extended in the runs %v", extended)
	}
	if k.opens != opens {
		t.Errorf("a renewal opened the day-to-day card")
	}
}

// A later day in the root file is what the key gets, once the renewal needs it.
func TestARenewalBelowAKeyFileTakesTheDayOfTheRootFile(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 10, 0)
	w.kfYear("the first year", 2)
	w.now = w.now.AddDate(0, 10, 0)
	w.kfYear("the second year", 2)
	w.now = w.now.AddDate(0, 10, 0)
	w.validUntil("2031-06-01")
	if !w.kfYear("the third year", 2) {
		t.Error("the key was not extended")
	}
	if end := w.state().End; !end.Equal(time.Date(2031, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("the key ends %s", end)
	}
}

func TestTheEncryptionKeyOfAKeyFileIsRenewed(t *testing.T) {
	w := mkNew(t)
	_, done, err := w.mkRun(mkPerson())
	if err != nil {
		t.Fatal(err)
	}
	path := w.mkMade("the encryption key", done)
	for _, months := range []int{10, 15} { // the second one after its end
		w.now = w.now.AddDate(0, months, 0)
		w.kfYear(fmt.Sprintf("after %d months more", months), 1)
	}
	if again := w.state().Facts.Encryption.Current.Path; again != path {
		t.Errorf("the backup is now %s, it was %s", again, path)
	}
}

// Everything has ended, the key too.
func TestTheSubkeysOfAKeyFileAreRenewedAfterTheEnd(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 40, 0)
	if out := w.cli("", "status"); out.code != 12 {
		t.Errorf("status: %d %s", out.code, out.stdout)
	}
	if !w.kfYear("after the end", 2) {
		t.Error("the key was not extended")
	}
}

func TestARenewalBelowAKeyFileIsRefused(t *testing.T) {
	w, _ := kfNew(t)
	bound := w.now
	w.now = bound.AddDate(0, 8, 0)
	if w.kfDue() {
		t.Error("a renewal is due in month 8")
	}
	w.now = bound.AddDate(0, 10, 0)
	p, found := w.kfPlan()

	w.now = bound.Add(-time.Hour)
	if _, err := ceremony.MakeRenewalPlan(found, w.env("")); err == nil || !strings.Contains(err.Error(), "check the clock") {
		t.Errorf("a clock before the newest signature: %v", err)
	}
	if _, err := w.kfRun(p, found); err == nil || w.asks != 0 {
		t.Errorf("the run with that clock: %v, %d questions", err, w.asks)
	}

	w.now = bound.AddDate(0, 10, 0)
	w.pass, w.again = []string{"another phrase that opens nothing"}, false
	_, err := w.kfRun(p, found)
	cgRefused(t, "a wrong passphrase", err, ceremony.ReasonWrongPassphrase)
	if w.exists("history/" + p.Name) {
		t.Error("a wrong passphrase left the folder of the ceremony")
	}
	w.pass = []string{mgNewPass}

	if out := w.cli("", "apply"); out.code != 2 || !strings.Contains(out.stderr, "--key-dir") {
		t.Errorf("apply with no key directory: %d %s", out.code, out.stderr)
	}
	// a plan that was saved runs too
	found.Wanted = found.RenewalWanted()
	w.save(p, found)
	if _, err := w.kfRun(p, nil); err != nil || w.asks != 1 {
		t.Errorf("the saved plan: %v, %d questions\n%s", err, w.asks, w.console)
	}
}

// A key that was made elsewhere needs a new request, as under a key on a root card.
func TestARequestedSubkeyOfAKeyFileIsNotRenewed(t *testing.T) {
	w := cgNew(t)
	w.request("daily", "sign")
	w.mustRun()
	w.now = w.now.AddDate(0, 10, 0)
	found, err := w.find()
	if err != nil {
		t.Fatal(err)
	}
	if found.Renews() || !strings.Contains(strings.Join(found.Notes, "\n"), "delegations/daily is not renewed ("+ceremony.ReasonRenewalRequestNeeded+")") {
		t.Errorf("renews %v, notes %q", found.Renews(), found.Notes)
	}
}

const kfSweepParts = 4

func TestARenewalBelowAKeyFileStopsAtEveryWrite0(t *testing.T) { kfSweep(t, 0) }
func TestARenewalBelowAKeyFileStopsAtEveryWrite1(t *testing.T) { kfSweep(t, 1) }
func TestARenewalBelowAKeyFileStopsAtEveryWrite2(t *testing.T) { kfSweep(t, 2) }
func TestARenewalBelowAKeyFileStopsAtEveryWrite3(t *testing.T) { kfSweep(t, 3) }

// kfSweep stops a renewal that extends the key at every write, alone and with every write after it, closes it and runs again.
func kfSweep(t *testing.T, part int) {
	t.Helper()
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 26, 0)
	now, tree := w.now, qwSnapshot(t, w.root)
	p, found := w.kfPlan()
	if len(p.BindSignatures) < 3 {
		t.Fatalf("%d signatures", len(p.BindSignatures))
	}
	if _, err := w.kfRun(p, found); err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	writes := w.fsst.writes
	if writes < 10 {
		t.Fatalf("%d writes", writes)
	}
	full := errors.New("the disk is full")
	for _, kill := range []bool{false, true} {
		for at := 1 + part; at <= writes; at += kfSweepParts {
			what := fmt.Sprintf("write %d of %d, kill %v", at, writes, kill)
			w.root, w.now = qwRestore(t, tree), now
			p, found := w.kfPlan()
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
			_, err := w.kfRun(p, found)
			w.fsst.onOp, w.fsst.at = nil, 0
			if err != nil {
				if strings.Contains(err.Error(), "root card") || strings.Contains(err.Error(), "published key") {
					t.Errorf("%s: the stop speaks of a root card: %v", what, err)
				}
				if h := "history/" + p.Name + "/"; w.exists(h+"attempt.json") && !w.exists(h+"record.json") {
					out := w.close(p.Name)
					if out.code != 0 || !strings.Contains(out.stderr, "the stopped run was a renewal: it made no key") || strings.Contains(out.stderr, "published key") {
						t.Fatalf("%s: close: %d %s", what, out.code, out.stderr)
					}
					if _, err := w.kfRun(p, nil); err == nil {
						t.Fatalf("%s: the closed plan ran again", what)
					}
				}
				w.clean(what + ", closed")
				w.now = w.now.Add(time.Hour)
				if w.kfDue() {
					w.kfYear(what+", again", 2)
				}
			}
			w.clean(what)
			if t.Failed() {
				t.FailNow()
			}
		}
	}
}

// A stop between two signatures: the context ends after the first one.
func TestARenewalBelowAKeyFileStopsBetweenItsSignatures(t *testing.T) {
	w, _ := kfNew(t)
	w.now = w.now.AddDate(0, 26, 0)
	now, tree := w.now, qwSnapshot(t, w.root)
	p, _ := w.kfPlan()
	for n := 1; n < len(p.BindSignatures); n++ {
		w.root, w.now = qwRestore(t, tree), now
		w.ctx, w.cancel = context.WithCancel(context.Background())
		p, found := w.kfPlan()
		journal := "history/" + p.Name + "/" + files.SignaturesFile
		w.fsst.onOp = func(string, string, int) {
			if w.exists(journal) && strings.Count(string(w.read(journal)), "\n") == n {
				w.cancel()
			}
		}
		_, err := w.kfRun(p, found)
		w.fsst.onOp = nil
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepChangeSign || !strings.Contains(err.Error(), "of the adopted key") {
			t.Fatalf("signature %d: %v", n, err)
		}
		w.ctx, w.cancel = context.WithCancel(context.Background())
		if out := w.close(p.Name); out.code != 0 {
			t.Fatalf("close: %d %s", out.code, out.stderr)
		}
		w.now = w.now.Add(time.Hour)
		w.kfYear("again", 2)
	}
}
