package ceremony_test

// The visit of the standby's card (record 0008, rule 39) on simulated cards: its own card signs a new self-signature
// over the same key, and nothing else changes. A stop at any touch or write is closed and run again. The names start
// with sv.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
)

// svW is a renewal world whose root card in the reader is that of the standby.
type svW struct {
	*rnW
	// card is the card file of the standby and label its key.
	card, label string
}

// svNew is rnNew with the standby's card in the reader, the given months after the birth of the two keys.
func svNew(t *testing.T, months int) *svW {
	t.Helper()
	w := &svW{rnW: rnNew(t, months)}
	found, err := w.find()
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	card, _, ok := found.StandbyVisit()
	if !ok {
		t.Fatal("no standby card")
	}
	w.card, w.label = card, w.standby().Label
	w.rootAt, w.rootPIN = 1, bytes.Clone(mmkPINs[1])
	return w
}

func (w *svW) standby() personalstate.MainKey {
	w.t.Helper()
	for _, k := range w.state().MainKeys {
		if k.Role == personalstate.RoleStandby && !k.Revoked {
			return k
		}
	}
	w.t.Fatal("no standby")
	return personalstate.MainKey{}
}

func (w *svW) findWith(card, reason string) (*ceremony.Found, error) {
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: w.fs(), Now: func() time.Time { return w.now }, With: card, Reason: reason})
}

func (w *svW) visit() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found, err := w.findWith(w.card, "")
	if err != nil {
		w.t.Fatalf("find: %v", err)
	}
	if !found.Renews() {
		w.t.Fatal("the visit is not what is planned")
	}
	p, err := ceremony.MakeRenewalPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v", err)
	}
	return p, found
}

// trustFiles are the files of a trust set by their names below it.
func (w *svW) trustFiles(set string) map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	for _, e := range qwSnapshot(w.t, w.root) {
		if _, name, ok := strings.Cut(filepath.ToSlash(e.rel), "trust/"+set+"/"); ok && !e.dir {
			out[name] = e.data
		}
	}
	return out
}

// newestSet is the folder of the trust set with the highest number.
func (w *svW) newestSet() string {
	w.t.Helper()
	sets := w.state().Sets
	return strings.TrimPrefix(sets[len(sets)-1].Dir, "trust/")
}

// extended holds the outcome of a completed visit: the standby ends 36 months after at, and only its own two files changed.
func (w *svW) extended(what, before string, held map[string][]byte, at time.Time) {
	w.t.Helper()
	w.clean(what)
	s := w.standby()
	if want := at.AddDate(0, 36, 0).Truncate(time.Second); !s.End.Equal(want) {
		w.t.Errorf("%s: the standby ends %s, want %s", what, s.End, want)
	}
	after := w.trustFiles(w.newestSet())
	if len(after) != len(held) {
		w.t.Fatalf("%s: %d files, there were %d", what, len(after), len(held))
	}
	for name, data := range held {
		own := name == s.Fingerprint+".pgp" || name == s.Fingerprint+".asc"
		if bytes.Equal(data, after[name]) == own {
			w.t.Errorf("%s: %s changed %v, want %v", what, name, !own, own)
		}
	}
	_, a, _ := strings.Cut(before, "-")
	_, b, _ := strings.Cut(w.newestSet(), "-")
	if a != b {
		w.t.Errorf("%s: the published certificate changed: %s, %s", what, before, w.newestSet())
	}
}

func TestTheStandbyVisitExtendsTheStandby(t *testing.T) {
	// at month 24 the certification of the standby is long past, so a renewal is due too; at month 38 the standby has ended
	for _, months := range []int{1, 24, 38} {
		for _, saved := range []bool{false, true} {
			t.Run(fmt.Sprintf("month %d saved %v", months, saved), func(t *testing.T) {
				w := svNew(t, months)
				before := w.newestSet()
				held := w.trustFiles(before)
				p, found := w.visit()
				at := w.now
				words := strings.Join(p.Words(), "\n")
				w.says(words, "extends your standby key "+w.label, "The card of your published key is not needed", "run ritueel apply --with "+w.card+" again")
				w.says(words, "renews your standby key "+w.label+" itself")
				if got := strings.Contains(words, "has ended and is made valid again"); got != (months > 36) {
					t.Errorf("says ended: %v\n%s", got, words)
				}
				if got := strings.Contains(words, "a renewal under your published key is due too"); got != (months > 1) {
					t.Errorf("says due: %v\n%s", got, words)
				}
				if len(p.Plan.Renewal.Items) != 1 || p.Plan.Renewal.Items[0].Object != "roots/"+w.label || p.Plan.Touches < 1 {
					t.Fatalf("items %+v, %d touches", p.Plan.Renewal.Items, p.Plan.Touches)
				}
				run := found
				if saved {
					wr, err := fsx.Open(w.dir())
					if err != nil {
						t.Fatal(err)
					}
					fol, err := ceremony.NewFolder(wr, p.Name)
					if err != nil {
						t.Fatal(err)
					}
					if err := fol.WritePlan(p.JSON, found.RenewalWanted()); err != nil {
						t.Fatal(err)
					}
					_ = wr.Close()
					run = nil
				}
				done, err := w.renew(p, run)
				if err != nil {
					t.Fatalf("the run: %v\n%s", err, w.console)
				}
				if w.rootSigns != int(p.Plan.Touches) || !slices.Equal(w.asked, []string{"pin " + w.card}) {
					t.Errorf("%d signatures, asked %v", w.rootSigns, w.asked)
				}
				w.dayUntouched()
				w.says(w.console.String(), "your standby key itself", "only that of the standby key "+w.label+" has new signatures",
					"Others do not need the standby key before it takes over, and ritueel keys publish does not send it", "ritueel keys publish --key "+w.label+" sends it", "Take the card of the standby key back to its place.")
				if last := done.NextSteps[len(done.NextSteps)-1].Code; last != ceremony.NextReturnCard {
					t.Errorf("the last step is %q", last)
				}
				w.extended("after the visit", before, held, at)

				// the renewal by the published key goes on as before, and certifies the standby again
				w.rootAt, w.rootPIN = 0, bytes.Clone(mmkPINs[0])
				w.now = w.now.AddDate(0, 10, 0)
				w.reset()
				next, nf := w.plan()
				if _, err := w.renew(next, nf); err != nil {
					for e := err; e != nil; e = errors.Unwrap(e) {
						t.Logf("%T %.300v", e, e)
					}
					t.Fatalf("the renewal after the visit: %v", err)
				}
				w.clean("after the renewal")
				if months < 26 && !slices.ContainsFunc(next.Plan.Renewal.Items, func(i files.RenewalItem) bool { return strings.HasPrefix(i.Object, "vouches/") }) {
					t.Errorf("the standby is not certified again: %+v", next.Plan.Renewal.Items)
				}
			})
		}
	}
}

func TestTheStandbyVisitRefusesAnotherCard(t *testing.T) {
	w := svNew(t, 24)
	tree := len(qwSnapshot(t, w.root))
	for _, name := range []string{"root-a", rkDayCard, "nobody"} {
		_, err := w.findWith(name, "")
		var usage *ceremony.UsageError
		if !errors.As(err, &usage) {
			t.Fatalf("%s: %v", name, err)
		}
		w.says(usage.Msg, "ritueel apply --with CARD extends the standby key", "the card of your standby key is "+w.card)
	}
	var usage *ceremony.UsageError
	if _, err := w.findWith(w.card, "why"); !errors.As(err, &usage) || !strings.Contains(usage.Msg, "leave it out") {
		t.Errorf("a reason: %v", err)
	}
	if _, err := w.findWith("", "why"); !errors.As(err, &usage) {
		t.Errorf("a reason alone: %v", err)
	}
	// a plain apply never plans the visit
	found, err := w.find()
	if err != nil {
		t.Fatal(err)
	}
	p, err := ceremony.MakeRenewalPlan(found, w.env(""))
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range p.Plan.Renewal.Items {
		if i.Object == "roots/"+w.label {
			t.Errorf("a plain apply extends the standby: %+v", p.Plan.Renewal.Items)
		}
	}
	if len(qwSnapshot(t, w.root)) != tree {
		t.Error("a refusal wrote")
	}
}

// The card of the published key in the reader in place of the standby's gets no PIN.
func TestTheStandbyVisitRefusesThePublishedCardInPlace(t *testing.T) {
	w := svNew(t, 24)
	w.rootAt = 0
	p, found := w.visit()
	_, err := w.renew(p, found)
	if err == nil || !strings.Contains(err.Error(), "is not the card of the plan") || w.pinSends != 0 || w.rootSigns != 0 {
		t.Fatalf("%v, %d unlocks", err, w.pinSends)
	}
	if _, err := os.Stat(filepath.Join(w.dir(), "history", p.Name, "attempt.json")); err == nil {
		t.Error("an attempt was written")
	}
}

// again closes the attempt of a stopped visit, if one is open, and runs the visit again unless it is recorded.
func (w *svW) again(p *ceremony.PlanOut, held map[string][]byte, runErr error) {
	t := w.t
	t.Helper()
	w.onSign, w.rootOpenErr, w.fsst.onOp, w.fsst.at = nil, nil, nil, 0
	w.cards[1].Touch()
	h := "history/" + p.Name + "/"
	recorded := w.exists(h + "record.json")
	if w.exists(h+"attempt.json") && !recorded {
		out := w.close(p.Name)
		if out.code != 0 {
			t.Fatalf("after %v: close: %d %s", runErr, out.code, out.stderr)
		}
		w.says(out.stderr, "the stopped run was a renewal: it made no key, and nothing on a card changed", "run ritueel apply --with "+w.card+" again")
		signs := w.rootSigns
		if _, err := w.renew(p, nil); err == nil || w.rootSigns != signs {
			t.Fatalf("the closed plan ran again: %v", err)
		}
	}
	w.clean("after the stop and the close")
	if recorded {
		return
	}
	w.now = w.now.Add(time.Hour)
	before := w.newestSet() // a closed set keeps its number, and the newest completed one stays the trust
	next, found := w.visit()
	at := w.now
	if _, err := w.renew(next, found); err != nil {
		t.Fatalf("after %v: the second run: %v\n%s", runErr, err, w.console)
	}
	w.extended("after the second run", before, held, at)
}

func TestTheStandbyVisitStopsAtEveryTouch(t *testing.T) {
	w := svNew(t, 24)
	now := w.now
	p, _ := w.visit()
	for n := 1; n <= int(p.Plan.Touches); n++ {
		w.restore()
		w.now = now
		before := w.newestSet()
		held := w.trustFiles(before)
		p, found := w.visit()
		w.onSign = func(i int) {
			if i == n {
				w.cards[1].NoTouch()
			}
		}
		_, err := w.renew(p, found)
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepChangeSign {
			t.Fatalf("touch %d: %v\n%s", n, err, w.console)
		}
		w.says(err.Error(), "the root card gave no signature", "of the standby key", "run ritueel apply --with "+w.card+" again")
		t.Logf("touch %d: %v", n, err)
		w.again(p, held, err)
	}
}

const svSweepParts = 4

func TestTheStandbyVisitStopsAtEveryWrite0(t *testing.T) { svSweep(t, 0) }
func TestTheStandbyVisitStopsAtEveryWrite1(t *testing.T) { svSweep(t, 1) }
func TestTheStandbyVisitStopsAtEveryWrite2(t *testing.T) { svSweep(t, 2) }
func TestTheStandbyVisitStopsAtEveryWrite3(t *testing.T) { svSweep(t, 3) }

func svSweep(t *testing.T, part int) {
	t.Helper()
	w := svNew(t, 24)
	now := w.now
	p, found := w.visit()
	if _, err := w.renew(p, found); err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	writes := w.fsst.writes
	if writes < 10 {
		t.Fatalf("%d writes", writes)
	}
	full := errors.New("the disk is full")
	for _, kill := range []bool{false, true} {
		for at := 1 + part; at <= writes; at += svSweepParts {
			w.restore()
			w.now = now
			before := w.newestSet()
			held := w.trustFiles(before)
			p, found := w.visit()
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
			w.again(p, held, fmt.Errorf("write %d of %d, kill %v: %w", at, writes, kill, err))
		}
	}
}
