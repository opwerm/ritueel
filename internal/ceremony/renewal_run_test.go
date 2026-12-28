package ceremony_test

// The run of a renewal on simulated cards: the published key on its root card signs what the plan says, no day card is
// opened, and a stop at any touch or write is closed and run again. The names start with rn.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/rootcard"
)

type rnW struct {
	*rkW
	// bound is the time of the run that bound the two subkeys.
	bound time.Time
	tree0 []qwEntry
	// opens0 and asks0 are what the day card had done before the renewal.
	opens0, asks0 int
}

// rnNew is a bundle in which the published key bound two subkeys on the day card, the given months ago.
func rnNew(t *testing.T, months int) *rnW {
	t.Helper()
	k := rkNew(t)
	if _, _, err := k.planRun(); err != nil {
		t.Fatalf("the binding: %v\n%s", err, k.console)
	}
	w := &rnW{rkW: k, bound: k.now}
	w.now = w.bound.AddDate(0, months, 1)
	w.tree0 = qwSnapshot(t, w.root)
	w.opens0, w.asks0 = w.day.opens, w.day.asks
	w.reset()
	return w
}

func (w *rnW) reset() {
	w.onSign, w.rootOpenErr, w.fsst.onOp, w.fsst.at = nil, nil, nil, 0
	w.cards[0].Touch()
	w.rootSigns, w.pinSends, w.rootOpens, w.asked, w.rootOpen = 0, 0, 0, nil, false
	w.console.Reset()
	w.out.Reset()
}

// restore puts the bundle back as it was before the renewal.
func (w *rnW) restore() {
	w.t.Helper()
	w.root = qwRestore(w.t, w.tree0)
	w.now = w.bound.AddDate(0, 0, 0)
	w.reset()
}

func (w *rnW) plan() (*ceremony.PlanOut, *ceremony.Found) {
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

func (w *rnW) renew(p *ceremony.PlanOut, found *ceremony.Found) (*ceremony.Done, error) {
	w.t.Helper()
	was := w.ride
	defer func() { w.ride = was }()
	w.ride = func(in *ceremony.RunIn) {
		w.inputs(in)
		if found != nil {
			in.Wanted = found.RenewalWanted()
		}
	}
	return w.run(p, found)
}

func (w *rnW) due() bool {
	w.t.Helper()
	found, err := w.find()
	if err != nil {
		w.t.Fatalf("find: %v", err)
	}
	return found.Renews()
}

// dayUntouched holds that no command since the binding went to the day card.
func (w *rnW) dayUntouched() {
	w.t.Helper()
	if w.day.opens != w.opens0 || w.day.asks != w.asks0 {
		w.t.Errorf("the day card was opened %d times and asked for its PIN %d times", w.day.opens-w.opens0, w.day.asks-w.asks0)
	}
}

func rnDigests(t *testing.T, list []any) (out []string) {
	t.Helper()
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			t.Fatalf("a signature is no object: %T", e)
		}
		d, _ := m["tbs_sha256"].(string)
		out = append(out, d)
	}
	return out
}

func TestARenewalRunsAtMonthsNineElevenAndFourteen(t *testing.T) {
	for _, months := range []int{9, 11, 14} {
		t.Run(fmt.Sprintf("month %d", months), func(t *testing.T) {
			w := rnNew(t, months)
			certs, sets := w.mainCerts(), w.sets()
			p, found := w.plan()
			done, err := w.renew(p, found)
			if err != nil {
				for e := err; e != nil; e = errors.Unwrap(e) {
					t.Logf("%T %v", e, e)
				}
				t.Fatalf("the run: %v\n%s", err, w.console)
			}
			n := p.Plan.Touches
			if n < 2 || w.rootSigns != int(n) || !slices.Equal(w.asked, []string{"pin root-a"}) || w.pinSends != 2 {
				t.Errorf("%d touches planned, %d signatures, asked %v, %d unlocks", n, w.rootSigns, w.asked, w.pinSends)
			}
			w.dayUntouched()
			out := w.console.String()
			for i := 1; i <= int(n); i++ {
				w.says(out, fmt.Sprintf("touch %d of %d: touch the root card root-a", i, n))
			}
			w.says(out, "the renewal of ", "the bytes of digest ", " of the plan", "is recorded")
			w.clean("after the renewal")
			rec := w.record(p.Name)
			plan, err := files.ReadPlan(w.read("history/" + p.Name + "/plan.json"))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := rnDigests(t, rec.Signatures), rnDigests(t, plan.Signatures); !slices.Equal(got, want) || len(got) != int(n) {
				t.Errorf("the record signed %v, the plan %v", got, want)
			}
			if string(w.read("history/"+p.Name+"/plan.json")) != string(p.JSON) {
				t.Error("plan.json is not the plan that was confirmed")
			}
			if h := "history/" + p.Name + "/births.jsonl"; w.exists(h) && len(w.read(h)) != 0 {
				t.Errorf("a renewal made a key: %s", w.read(h))
			}
			if len(w.sets()) != len(sets)+1 {
				t.Errorf("sets %v, before %v", w.sets(), sets)
			}
			after := w.mainCerts()
			if done.TrustSet == "" || maps.EqualFunc(certs, after, func(a, b []byte) bool { return string(a) == string(b) }) {
				t.Errorf("no certificate changed in %q", done.TrustSet)
			}
			if string(certs["A"]) != string(after["A"]) {
				t.Error("the certificate of the adopted key changed")
			}
			w.now = w.now.Add(time.Minute)
			if w.due() {
				t.Error("the renewal is still due after it")
			}
			// the same plan again is refused, and no card is asked
			signs := w.rootSigns
			if _, err := w.renew(p, nil); err == nil || w.rootSigns != signs {
				t.Errorf("the plan ran a second time: %v", err)
			}
		})
	}
}

// The second and the third year: by the third one a new binding would outlive the published key, so the key is
// extended first, with the same card.
func TestARenewalRunsThreeYearsInARow(t *testing.T) {
	w := rnNew(t, 0)
	extended := 0
	for year := 1; year <= 3; year++ {
		w.now = w.now.AddDate(0, 10, 0)
		w.reset()
		p, found := w.plan()
		if strings.HasPrefix(p.Plan.Renewal.Items[0].Object, "roots/") {
			extended++
		}
		if _, err := w.renew(p, found); err != nil {
			t.Fatalf("year %d: %v\n%s", year, err, w.console)
		}
		w.clean(fmt.Sprintf("after year %d", year))
		w.now = w.now.Add(time.Minute)
		if w.due() {
			t.Fatalf("year %d: still due", year)
		}
	}
	if extended != 1 {
		t.Errorf("the key was extended %d times in three years", extended)
	}
	w.dayUntouched()
}

// stopAndRunAgain closes the attempt of a stopped renewal, if one is open, and runs the renewal that is due.
func (w *rnW) stopAndRunAgain(p *ceremony.PlanOut, runErr error) {
	t := w.t
	t.Helper()
	w.onSign, w.rootOpenErr, w.fsst.onOp, w.fsst.at = nil, nil, nil, 0
	w.cards[0].Touch()
	h := "history/" + p.Name + "/"
	closed := false
	if w.exists(h+"attempt.json") && !w.exists(h+"record.json") {
		out := w.close(p.Name)
		if out.code != 0 {
			t.Fatalf("after %v: close: %d %s", runErr, out.code, out.stderr)
		}
		w.says(out.stderr, "the stopped run was a renewal: it made no key, and nothing on a card changed")
		closed = true
		// a second run of the stopped plan after the close is refused
		signs := w.rootSigns
		if _, err := w.renew(p, nil); err == nil || w.rootSigns != signs {
			t.Fatalf("the closed plan ran again: %v", err)
		}
	}
	w.clean("after the stop and the close")
	w.now = w.now.Add(time.Hour)
	if closed && !w.due() {
		t.Fatalf("after %v: the closed renewal is not due any more", runErr)
	}
	if w.due() {
		next, found := w.plan()
		if _, err := w.renew(next, found); err != nil {
			t.Fatalf("after %v: the second run: %v\n%s", runErr, err, w.console)
		}
	}
	w.clean("after the second run")
	w.now = w.now.Add(time.Minute)
	if w.due() {
		t.Fatalf("after %v: still due", runErr)
	}
	w.dayUntouched()
}

func TestARenewalStopsAtEveryTouch(t *testing.T) {
	w := rnNew(t, 10)
	now := w.now
	p, _ := w.plan()
	for n := 1; n <= int(p.Plan.Touches); n++ {
		w.restore()
		w.now = now
		certs, sets := w.mainCerts(), w.sets()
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
		w.says(err.Error(), "the root card gave no signature", "a renewal makes no key, and nothing on the root card changed", "close", "apply")
		if w.rootSigns != n {
			t.Errorf("touch %d: %d signatures were asked for: a missed touch is not retried", n, w.rootSigns)
		}
		if after := w.mainCerts(); string(after["B"]) != string(certs["B"]) || !slices.Equal(w.sets(), sets) {
			t.Errorf("touch %d: the stopped run changed the trust", n)
		}
		t.Logf("touch %d: %v", n, err)
		w.stopAndRunAgain(p, err)
	}
}

func TestARenewalStopsWithoutItsCard(t *testing.T) {
	w := rnNew(t, 10)
	tree := len(qwSnapshot(t, w.root))
	p, found := w.plan()
	for _, e := range []error{rootcard.ErrNoCard, rootcard.ErrWrongCard} {
		w.rootOpenErr = e
		if _, err := w.renew(p, found); err == nil || w.rootSigns != 0 {
			t.Fatalf("%v: %v", e, err)
		}
	}
	w.rootOpenErr = nil
	if got := len(qwSnapshot(t, w.root)); got != tree {
		t.Errorf("a refusal wrote: %d files, there were %d", got, tree)
	}
	// the card is pulled out after it was proven
	opens := 0
	ride := w.ride
	w.ride = func(in *ceremony.RunIn) {
		ride(in)
		in.Wanted = found.RenewalWanted()
		open := in.RootSign.Open
		in.RootSign.Open = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
			if opens++; opens == 3 { // after the card was proven and the attempt written
				return nil, rootcard.ErrNoCard
			}
			return open(ctx, serial, row)
		}
	}
	_, err := w.run(p, found)
	w.ride = ride
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || w.rootSigns != 0 {
		t.Fatalf("a card pulled out: %v\n%s", err, w.console)
	}
	w.stopAndRunAgain(p, err)

	// a wrong PIN costs one try, writes nothing and leaves no attempt; it comes last, because the card then has two tries
	now := w.bound.AddDate(0, 10, 1)
	w.restore()
	w.now = now
	p, found = w.plan()
	w.rootPIN = []byte("000000")
	if _, err := w.renew(p, found); err == nil || !strings.Contains(err.Error(), "root card root-a") || w.pinSends != 1 || w.rootSigns != 0 {
		t.Fatalf("a wrong PIN: %v, %d sends", err, w.pinSends)
	}
	if got := len(qwSnapshot(t, w.root)); got != tree {
		t.Errorf("a wrong PIN wrote: %d files, there were %d", got, tree)
	}
}

const rnSweepParts = 8

// The run stops at each write in turn: once with one write that fails, and once with every write from there on
// failing, which is what a kill leaves. The writes are shared out over tests, so that they can run at the same time.
func TestARenewalStopsAtEveryWrite0(t *testing.T) { rnSweep(t, 0) }
func TestARenewalStopsAtEveryWrite1(t *testing.T) { rnSweep(t, 1) }
func TestARenewalStopsAtEveryWrite2(t *testing.T) { rnSweep(t, 2) }
func TestARenewalStopsAtEveryWrite3(t *testing.T) { rnSweep(t, 3) }
func TestARenewalStopsAtEveryWrite4(t *testing.T) { rnSweep(t, 4) }
func TestARenewalStopsAtEveryWrite5(t *testing.T) { rnSweep(t, 5) }
func TestARenewalStopsAtEveryWrite6(t *testing.T) { rnSweep(t, 6) }
func TestARenewalStopsAtEveryWrite7(t *testing.T) { rnSweep(t, 7) }

func rnSweep(t *testing.T, part int) {
	t.Helper()
	w := rnNew(t, 10)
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
		for at := 1 + part; at <= writes; at += rnSweepParts {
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

// A second program that starts the same plan while the first one is between its touches opens no card.
func TestTwoRunsOfOneRenewalAtATime(t *testing.T) {
	w := rnNew(t, 10)
	p, found := w.plan()
	var second error
	w.onSign = func(n int) {
		if n != 1 {
			return
		}
		wr, err := fsx.Open(w.dir())
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = wr.Close() }()
		_, second = ceremony.Run(w.ctx, ceremony.RunIn{Writer: wr, Env: w.env(p.Prefix), Plan: p, Saved: true,
			RootSign: ceremony.RootSignIn{Prompts: w, Open: func(context.Context, uint32, int) (ceremony.RootSignCard, error) {
				t.Error("the second run opened the root card")
				return nil, rootcard.ErrNoCard
			}}})
	}
	if _, err := w.renew(p, found); err != nil {
		t.Fatalf("the first run: %v\n%s", err, w.console)
	}
	if second == nil {
		t.Error("the second run went through")
	}
	t.Logf("the second run: %v", second)
	w.clean("after two runs at a time")
}
