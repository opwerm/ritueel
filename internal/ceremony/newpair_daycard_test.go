package ceremony_test

// During the overlap of a new pair of main keys (record 0035) the key that the pair replaces still ends its own day-to-day keys: B signs on its root
// card, and D stays the published key. The names start with np.

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// npDayCard is a bundle in which B bound two keys on a day-to-day card, and the new pair D and E stands.
func npDayCard(t *testing.T) *rkW {
	t.Helper()
	w := rkBorn(t, fbCards(t))
	if _, _, err := w.planRun(); err != nil {
		t.Fatalf("the binding: %v\n%s", err, w.console)
	}
	w.now = w.now.Add(time.Hour)
	p := npOf(w.mrW)
	if _, _, err := p.birth(); err != nil {
		t.Fatalf("the birth of the pair: %v\n%s", err, w.console)
	}
	w.lineHook, w.ride = nil, w.inputs
	w.now = w.now.Add(time.Hour)
	w.npQuiet()
	return w
}

// npQuiet forgets what the runs before did.
func (w *rkW) npQuiet() {
	w.asked, w.pinSends, w.rootSigns = nil, 0, 0
	w.console.Reset()
	w.fsst.reset()
}

// A day-to-day key of B that ends during the overlap is renewed before the pair is born, also when no renewal is due yet (record 0035, rule 6).
func TestANewPairWaitsForTheRenewalOfADayKey(t *testing.T) {
	w := rkBorn(t, fbCards(t))
	if _, _, err := w.planRun(); err != nil {
		t.Fatalf("the binding: %v\n%s", err, w.console)
	}
	bound := w.now
	p := npOf(w.mrW)
	ride, hook := w.ride, w.lineHook
	w.now = bound.AddDate(0, 3, 0)
	asks := func(months int) string {
		day := bound.AddDate(0, months, 0).Format(time.DateOnly)
		w.write("want/roots/openpgp.yaml", npRoot("D", "E", day, ""))
		return day
	}
	asks(12) // the keys on the card end after 13 months
	if found, err := w.find(); err != nil || !found.BearsMainKeys() || found.Renews() {
		t.Fatalf("an overlap that ends before the keys: %v, %+v", err, found)
	}
	day := asks(14)
	found, err := w.find()
	if err != nil || found.BearsMainKeys() || !found.Renews() || !strings.Contains(strings.Join(found.Notes, "\n"), "so ritueel apply renews them first") {
		t.Fatalf("an overlap that ends after the keys: %v, %+v", err, found)
	}
	w.lineHook, w.ride = nil, w.inputs
	r := &rnW{rkW: w, bound: bound}
	r.reset()
	plan, due := r.plan()
	if _, err := r.renew(plan, due); err != nil {
		t.Fatalf("the renewal: %v\n%s", err, w.console)
	}
	w.clean("after the renewal")
	w.now = w.now.Add(time.Hour)
	w.lineHook, w.ride = hook, ride
	w.npQuiet()
	if _, _, err := p.birth(); err != nil {
		t.Fatalf("the birth after the renewal: %v\n%s", err, w.console)
	}
	w.clean("after the birth")
	st := w.state()
	if pub, old := st.Published(), st.Replaced(); pub == nil || pub.Label != "D" || old == nil || old.Label != "B" || pub.OverlapUntil.Format(time.DateOnly) != day {
		t.Errorf("the keys are %s", fbKeys(st))
	}
}

func TestTheLostDayCardOfAReplacedKey(t *testing.T) {
	w := npDayCard(t)
	before := w.mainCerts()
	done, err := w.lose()
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after the revocation")
	rvNothingLeft(w.cgW, suSerial)
	after := w.mainCerts()
	for label, was := range before {
		if same := bytes.Equal(was, after[label]); same == (label == "B") {
			t.Errorf("the certificate of %s changed: %t", label, !same)
		}
	}
	if st := w.state(); st.Published().Label != "D" || st.Replaced() == nil || st.Replaced().Label != "B" {
		t.Errorf("the keys are %s", fbKeys(st))
	}
	if len(w.asked) != 1 || w.asked[0] != "pin root-a" || w.rootSigns != 2 {
		t.Errorf("asked %v, %d signatures", w.asked, w.rootSigns)
	}
	p, err := files.ReadPlan(w.read("history/" + done.Ceremony + "/" + files.PlanFile))
	if err != nil || p.Version != 2 || p.CardRevocation.RootCard == nil || p.CardRevocation.Fingerprint == p.CardRevocation.Published || p.Root.Store != files.StorePIV {
		t.Errorf("the plan: %+v, %v", p, err)
	}
	if rec := w.record(done.Ceremony); rec.Version != 1 || rec.Root.Store != files.StorePIV || rec.Root.Label != "B" {
		t.Errorf("the record: version %d, root %+v", rec.Version, rec.Root)
	}
	if len(done.Roots) != 1 || done.Roots[0].Label != "B" || done.Roots[0].Store != files.StorePIV {
		t.Errorf("the result names %+v", done.Roots)
	}
	out := w.console.String()
	w.says(out, "the key that your new main keys replace, key B signs on the root card root-a", "touch 2 of 2", "stop being valid")
	for _, s := range []string{"the published key B", "key file", "key directory"} {
		if strings.Contains(out, s) {
			t.Errorf("the run says %q:\n%s", s, out)
		}
	}
	rvNoSecret(w.cgW, done.Ceremony, string(w.rootPIN))
}

func TestTheLostDayCardOfAReplacedKeyStopsAtEveryWrite(t *testing.T) {
	w := npDayCard(t)
	tree, now := qwSnapshot(t, w.root), w.now
	if _, err := w.lose(); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, o := range w.fsst.ops() {
		if desc, ok := strings.CutPrefix(o, "write "); ok {
			writes = append(writes, desc)
		}
	}
	if len(writes) < 20 {
		t.Fatalf("the run has %d changing calls: %v", len(writes), writes)
	}
	outer := w.t
	for at, desc := range writes {
		// Only the calls that change what stands in the bundle are cut, and each call on the journal.
		if verb, _, _ := strings.Cut(desc, " "); verb != "mkdir" && verb != "rename" && verb != "sync-dir" && !strings.Contains(desc, files.SignaturesFile) {
			continue
		}
		t.Run(fmt.Sprintf("%02d", at+1), func(t *testing.T) {
			w.t, w.ctx = t, t.Context() // rvSettle leaves the context of its own test, which ends with it
			defer func() { w.t = outer }()
			w.root, w.now = qwRestore(t, tree), now
			w.npQuiet()
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at+1, errors.New("test: the write was cut")
			_, err := w.lose()
			if w.fsst.fired == "" || err == nil {
				t.Fatalf("the cut at %s did not happen, or a failed write was taken for a good one: %v", desc, err)
			}
			for _, s := range []string{"key directory", "the published key B"} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("the stop says %q: %v", s, err)
				}
			}
			rvSettle(w.cgW, err, w.lose)
			rvNothingLeft(w.cgW, suSerial)
		})
	}
}
