package ceremony_test

// New subkeys under a published key that they would outlive, on simulated cards: the same ceremony extends the key
// first, to 36 months after it, with one more touch of the root card (record 0008 rule 30). The names start with ex.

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
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
)

const exTouch = "the extension of your key itself"

type exW struct {
	*rnW
	// end is the end of the published key, as its birth set it.
	end time.Time
}

// exNew is a bundle in which the published key has no subkey yet and two requests stand, the given months after the
// birth. A renewal that is due by then is run first.
func exNew(t *testing.T, months int) *exW {
	t.Helper()
	w := &exW{rnW: &rnW{rkW: rkNew(t)}}
	w.end = w.state().Published().End
	w.at(w.now.AddDate(0, months, 0))
	return w
}

// at sets the clock, runs a renewal that is due and gives the day card an attestation of that time.
func (w *exW) at(now time.Time) {
	w.t.Helper()
	w.now = now
	found, err := w.find()
	if err != nil {
		w.t.Fatalf("find: %v", err)
	}
	if found.Renews() {
		p, found := w.plan()
		if _, err := w.renew(p, found); err != nil {
			w.t.Fatalf("the renewal that is due: %v\n%s", err, w.console)
		}
		w.now = w.now.Add(time.Second)
	}
	w.day.maker = attesttest.NewMaker(w.t, attesttest.MakerOptions{Now: w.now, TokenECDSA: true})
	w.reset()
}

// extendedTo holds that the published key ends on the whole day 36 months after the time of the plan.
func (w *exW) extendedTo(p *ceremony.PlanOut) {
	w.t.Helper()
	want := p.Time.AddDate(0, 36, 0).Truncate(24 * time.Hour)
	if got := w.state().Published().End; !got.Equal(want) {
		w.t.Errorf("the key ends %s, want %s", got, want)
	}
}

func exSelfSignatures(p *ceremony.PlanOut) (n int) {
	for _, s := range p.BindSignatures {
		if s.Kind == files.KindPrimarySelfSignature {
			n++
		}
	}
	return n
}

// The edge, to the second: a subkey of 13 months that ends with the key needs no extension, and one that ends a second
// later does.
func TestAnExtensionIsPlannedOnlyForASubkeyThatWouldOutliveTheKey(t *testing.T) {
	w := exNew(t, 22)
	edge := w.end.AddDate(0, -13, 0)
	w.at(edge)
	p, _ := w.mustPlan()
	if p.Bindings.Extension != nil || exSelfSignatures(p) != 0 || bytes.Contains(p.JSON, []byte(`"extension"`)) {
		t.Errorf("at the edge: %+v", p.Bindings.Extension)
	}
	w.says(strings.Join(p.Words(), "\n"), "and this ceremony does not change that", "2 touches on root card root-a")
	w.now = edge.Add(time.Second)
	p, _ = w.mustPlan()
	want := w.now.AddDate(0, 36, 0).Truncate(24 * time.Hour).Format(time.RFC3339)
	if p.Bindings.Extension == nil || p.Bindings.Extension.End != want || exSelfSignatures(p) != 1 {
		t.Fatalf("a second later: %+v, want the end %s", p.Bindings.Extension, want)
	}
	w.says(strings.Join(p.Words(), "\n"), "the key ends "+w.end.Format(time.RFC3339)+", which is before its new subkeys end", "it then ends "+want,
		"the first touch on the root card signs the key itself again", "3 touches on root card root-a")
}

func TestTwoNewKeysInMonth22(t *testing.T) { exRuns(t, 22, false) }
func TestTwoNewKeysInMonth23(t *testing.T) { exRuns(t, 23, true) }
func TestTwoNewKeysInMonth24(t *testing.T) { exRuns(t, 24, true) }
func TestTwoNewKeysInMonth35(t *testing.T) { exRuns(t, 35, true) }

// In month 37 the key has ended: the extension comes first, then the subkeys, and no renewal is asked for.
func TestTwoNewKeysUnderAKeyThatHasEnded(t *testing.T) { exRuns(t, 37, true) }

func exRuns(t *testing.T, months int, extends bool) {
	t.Helper()
	w := exNew(t, months)
	sets := len(w.sets())
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("month %d: %v\n%s", months, err, w.console)
	}
	touches, self := 2, 0
	if extends {
		touches, self = 3, 1
	}
	out := w.console.String()
	if exSelfSignatures(p) != self || w.rootSigns != touches || strings.Contains(out, exTouch) != extends || len(w.sets()) != sets+1 {
		t.Errorf("%d self-signatures, %d signatures of the root card:\n%s", exSelfSignatures(p), w.rootSigns, out)
	}
	if extends {
		w.extendedTo(p)
		w.says(out, fmt.Sprintf("touch 1 of %d", touches), exTouch+" (B/user-id-1), new end "+p.Bindings.Extension.End)
		if strings.Index(out, exTouch) > strings.Index(out, "to sign the subkey ") {
			t.Error("the extension is not the first")
		}
	} else if got := w.state().Published().End; !got.Equal(w.end) {
		t.Errorf("the key ends %s", got)
	}
	if n := len(w.state().Published().Subkeys); n != 2 {
		t.Errorf("%d subkeys", n)
	}
	// the record lists what the plan listed, the self-signature first
	recorded := rnDigests(t, w.record(p.Name).Signatures)
	if len(recorded) != len(p.BindSignatures) || self == 1 && !slices.Contains(recorded[:touches], p.BindSignatures[len(p.CardBirths)].TBSSHA256) {
		t.Errorf("the record: %v", recorded)
	}
	w.clean("after the run")
}

// A stop at each touch, the new one among them: close, and apply again, which extends the key.
func TestAnExtendingRunStopsAtTheTouchOfTheExtension(t *testing.T)    { exStopsAtTouch(t, 1) }
func TestAnExtendingRunStopsAtTheTouchOfTheFirstBinding(t *testing.T) { exStopsAtTouch(t, 2) }
func TestAnExtendingRunStopsAtTheLastTouch(t *testing.T)              { exStopsAtTouch(t, 3) }

func exStopsAtTouch(t *testing.T, touch int) {
	t.Helper()
	w := exNew(t, 24)
	before := w.mainCerts()
	w.onSign = func(n int) {
		if n == touch {
			w.cards[0].NoTouch()
		}
	}
	p, _ := w.stopped(ceremony.StepChangeSign, "the root card gave no signature", "close the attempt")
	if w.rootSigns != touch || !bytes.Equal(before["B"], w.mainCerts()["B"]) {
		t.Errorf("%d signatures were asked for, or the certificate changed", w.rootSigns)
	}
	w.again(p, "requests/ssh/ stands")
	if got := w.state().Published().End; !got.After(w.end) || len(w.state().Published().Subkeys) != 2 {
		t.Errorf("after apply again: the key ends %s", got)
	}
}

// A run that stops after it wrote the new set: close lists the set, which is no trust, so the key ends as before; apply
// again extends it.
func TestAnExtendingRunThatStopsAfterItsSetIsClosed(t *testing.T) {
	w := exNew(t, 24)
	w.failAfterSet()
	p, _ := w.stopped(ceremony.StepArtifacts, "close the attempt")
	w.fsst.at, w.fsst.onOp = 0, nil
	out := w.close(p.Name)
	if out.code != 0 {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	w.says(out.stderr, "the stopped run left the trust set", "stays the certificate of the key")
	w.clean("after the close")
	if got := w.state().Published().End; !got.Equal(w.end) {
		t.Errorf("after the close the key ends %s", got)
	}
	w.now = w.now.Add(time.Second)
	next, _, err := w.planRun()
	if err != nil {
		t.Fatalf("apply again: %v\n%s", err, w.console)
	}
	w.clean("after apply again")
	w.extendedTo(next)
}

// The next trust set takes an extension only with new subkeys of the published key.
func TestTheMainSetTakesNoExtensionAlone(t *testing.T) {
	w := msNew(t, 1)
	in := w.in
	in.Change = ceremony.MainKeyChange{Extension: &openpgp.Extension{}}
	if out, err := ceremony.NextMainSet(in); out != nil || !errors.Is(err, ceremony.ErrMainSet) || !strings.Contains(err.Error(), "only together with new subkeys") {
		t.Errorf("%v", err)
	}
}

// A certificate of the set that lacks the new self-signature, or holds a changed one, is refused by check history.
func TestCheckHistoryRefusesAForgedOrAMissingExtension(t *testing.T) {
	w := exNew(t, 24)
	old := w.mainCerts()["B"]
	p, done, err := w.planRun()
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	rel := done.TrustSet + "/" + p.Bindings.Fingerprint + ".pgp"
	made := w.read(rel)
	// the new self-signature is the first packet that the new certificate has and the old one lacks
	at := 0
	for at < len(old) && old[at] == made[at] {
		at++
	}
	if at == len(old) {
		t.Fatal("the certificate only got longer: no self-signature was put among its packets")
	}
	forged := bytes.Clone(made)
	forged[at+20] ^= 1
	for name, data := range map[string][]byte{"missing": old, "forged": forged} {
		w.write(rel, string(data))
		rep, err := history.Check(context.Background(), w.fs())
		if err == nil && rep.Clean() {
			t.Errorf("a %s extension passes check history", name)
		}
	}
	w.write(rel, string(made))
	w.clean("put back")
}
