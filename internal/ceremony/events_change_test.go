package ceremony_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The events of the ceremonies that change a key: day-to-day keys, the encryption key, a renewal and a lost card.

// evMissOn has nobody touch the card: the day card, or the root card of the run.
func evMissOn(w *rkW) func(card string) {
	return func(card string) {
		if card == rkDayCard {
			w.day.missed = w.day.touched + 1
			return
		}
		w.cards[w.rootAt].NoTouch()
	}
}

// evRootSignatures holds the touches of the day card to those that the plan counts, and has one touch of a root card for each other signature:
// the plan of a binding counts the first only.
func evRootSignatures(t *testing.T, p *ceremony.PlanOut) {
	t.Helper()
	day := evTouches(p.Lines(), func(l ceremony.Line) bool { return l.Code == ceremony.LineConfirmSubkey })
	if day != p.Plan.Touches {
		t.Errorf("the day card has %d touches in the list, the plan counts %d", day, p.Plan.Touches)
	}
	signatures := int64(0)
	for _, s := range p.BindSignatures {
		if s.Kind != files.KindSubkeyBackSignature {
			signatures++
		}
	}
	if root := evTouches(p.Lines(), evAny) - day; root != signatures {
		t.Errorf("the root card has %d touches in the list for %d signatures", root, signatures)
	}
}

func evDayKeys(t *testing.T) evWorld {
	w := rkNew(t)
	return evWorld{w: w.cgW, run: func() (*ceremony.PlanOut, error) { p, _, err := w.planRun(); return p, err }, miss: evMissOn(w)}
}

func TestTheEventsOfNewDayKeysUnderARootCard(t *testing.T) {
	x := evDayKeys(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	evIs(t, p, 4, "make-subkey|day-new|B|ssh|0-0|0", "make-subkey|day-new|B|work|0-0|0",
		"confirm-subkey|day-new|B|ssh|1-1|1", "confirm-subkey|day-new|B|work|2-2|1",
		"bind-subkey|root-a|B|ssh|3-3|1", "bind-subkey|root-a|B|work|4-4|1")
	evRootSignatures(t, p)
	e.are("a whole run", evWant(p.Lines()))
}

func TestTheEventsOfNewDayKeysUnderARootCardThatStopAtEachTouch(t *testing.T) {
	evStopsAtEachTouch(t, 4, evDayKeys)
}

// A key that ends too early is extended before the new subkeys are bound.
func TestTheEventsOfAnExtensionUnderARootCard(t *testing.T) {
	w := exNew(t, 24)
	e := evOn(t, w.cgW)
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	evIs(t, p, 5, "make-subkey|day-new|B|ssh|0-0|0", "make-subkey|day-new|B|work|0-0|0",
		"confirm-subkey|day-new|B|ssh|1-1|1", "confirm-subkey|day-new|B|work|2-2|1", "extend-key|root-a|B||3-3|1",
		"bind-subkey|root-a|B|ssh|4-4|1", "bind-subkey|root-a|B|work|5-5|1")
	evRootSignatures(t, p)
	e.are("a whole run", evWant(p.Lines()))
	evStopsAtEachTouch(t, 5, func(t *testing.T) evWorld {
		w := exNew(t, 24)
		return evWorld{w: w.cgW, run: func() (*ceremony.PlanOut, error) { p, _, err := w.planRun(); return p, err }, miss: evMissOn(w.rkW)}
	}, 3)
}

func evDayKeysOfAKeyFile(t *testing.T) evWorld {
	w, k := cdTwo(t)
	return evWorld{w: w, run: func() (*ceremony.PlanOut, error) { p, found := w.mustPlan(); _, err := w.run(p, found); return p, err },
		miss: func(string) { k.missed = k.touched + 1 }}
}

// Under a key file, only the day card asks for a touch, and only for a key that wants one.
func TestTheEventsOfNewDayKeysUnderAKeyFile(t *testing.T) {
	x := evDayKeysOfAKeyFile(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	evIs(t, p, p.Plan.Touches, "make-subkey|day|A|daily|0-0|0", "make-subkey|day|A|ssh|0-0|0",
		"confirm-subkey|day|A|daily|1-1|0", "confirm-subkey|day|A|ssh|2-2|1", "bind-subkey||A|daily|3-3|0", "bind-subkey||A|ssh|4-4|0")
	e.are("a whole run", evWant(p.Lines()))
	evStopsAtEachTouch(t, 1, evDayKeysOfAKeyFile)
}

func evEncryption(t *testing.T) evWorld {
	w := ekNew(t, nil)
	return evWorld{w: w.cgW, run: func() (*ceremony.PlanOut, error) { p, _, err := w.ekMake(mkPerson()); return p, err }, miss: evMissOn(w)}
}

func TestTheEventsOfANewEncryptionKeyUnderARootCard(t *testing.T) {
	x := evEncryption(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	evIs(t, p, 1, "make-encryption-key||B||0-0|0", "bind-encryption-key|root-a|B||1-1|1", "seal-backup||B||0-0|0")
	evRootSignatures(t, p)
	e.are("a whole run", evWant(p.Lines()))
	evStopsAtEachTouch(t, 1, evEncryption)
}

// Under a key file no card has a part. A key that ends too early is extended first.
func TestTheEventsOfANewEncryptionKeyUnderAKeyFile(t *testing.T) {
	w := mkNew(t)
	w.now = cxBefore
	e := evOn(t, w)
	p, _, err := w.mkRun(mkPerson())
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	lines := p.Lines()
	if len(lines) != 4 || lines[1].Code != ceremony.LineExtendKey || lines[1].Last != int64(len(p.BindSignatures))-1 || evTouches(lines, evAny) != 0 {
		t.Errorf("the list is %v for %d signatures", evLines(lines), len(p.BindSignatures))
	}
	e.are("a whole run", evWant(lines))
}

// A make that finishes a stopped one makes no key and seals no backup.
func TestTheEventsOfAnEncryptionKeyThatFinishesAStoppedMake(t *testing.T) {
	w := mkNew(t)
	e := evOn(t, w)
	w.lineHook = func() error {
		if strings.Contains(w.console.String(), "the backup of the new key is") {
			w.cancel()
		}
		return nil
	}
	p, _, err := w.mkRun(mkPerson())
	if err == nil || p.EncryptionKey.Finishes != nil {
		t.Fatalf("the run went on: %v", err)
	}
	if last := e.events[len(e.events)-1]; last.Kind != ceremony.EventStopped {
		t.Errorf("the events:\n%s", evTexts(e.events))
	}
	w.lineHook = nil
	w.ctx = t.Context()
	w.suCloseStopped(p.Name)
	e = evOn(t, w)
	if p, _, err = w.mkRun(mkPerson()); err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	if p.EncryptionKey.Finishes == nil {
		t.Fatal("the stopped make is not finished")
	}
	evIs(t, p, 0, "bind-encryption-key||A||1-1|0")
	e.are("a whole run", evWant(p.Lines()))
}

func evRenewal(t *testing.T) evWorld {
	w := rnNew(t, 14)
	return evWorld{w: w.cgW, run: func() (*ceremony.PlanOut, error) { p, found := w.plan(); _, err := w.renew(p, found); return p, err }, miss: evMissOn(w.rkW)}
}

func TestTheEventsOfARenewal(t *testing.T) {
	x := evRenewal(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	if n := evTouches(p.Lines(), evAny); n != p.Plan.Touches || n < 2 {
		t.Errorf("the list has %d touches, the plan counts %d", n, p.Plan.Touches)
	}
	for i, l := range p.Lines() {
		if l.Card != "root-a" || l.Key != "B" {
			t.Errorf("line %d: %v", i+1, evLines(p.Lines()))
		}
	}
	for _, want := range []string{"renew-subkey|root-a|B|ssh|", "renew-subkey|root-a|B|work|"} {
		if !slices.ContainsFunc(evLines(p.Lines()), func(l string) bool { return strings.HasPrefix(l, want) }) {
			t.Errorf("the list misses %q: %v", want, evLines(p.Lines()))
		}
	}
	e.are("a whole run", evWant(p.Lines()))
	evStopsAtEachTouch(t, int(p.Plan.Touches), evRenewal)
}

// The visit of the standby's card: the standby signs its own names again.
func TestTheEventsOfARenewalOfTheStandby(t *testing.T) {
	w := svNew(t, 24)
	e := evOn(t, w.cgW)
	p, found := w.visit()
	if _, err := w.renew(p, found); err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	evIs(t, p, p.Plan.Touches, "extend-key|root-b|C||1-1|1")
	e.are("a whole run", evWant(p.Lines()))
}

// evNewPlan is the one plan of the bundle that was not there before.
func evNewPlan(t *testing.T, w *cgW, before []string) *ceremony.PlanOut {
	t.Helper()
	for _, name := range evFolders(t, w) {
		if !slices.Contains(before, name) {
			p, err := ceremony.ReadPlanOut(w.read("history/" + name + "/" + files.PlanFile))
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
	}
	t.Fatal("no new plan")
	return nil
}

func evFolders(t *testing.T, w *cgW) (out []string) {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(w.dir(), "history"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		out = append(out, ent.Name())
	}
	return out
}

func evLostCard(t *testing.T) evWorld {
	w := rvPublished(t)
	before := evFolders(t, w.cgW)
	return evWorld{w: w.cgW, run: func() (*ceremony.PlanOut, error) { _, err := w.lose(); return evNewPlan(t, w.cgW, before), err }, miss: evMissOn(w)}
}

func TestTheEventsOfALostDayCard(t *testing.T) {
	x := evLostCard(t)
	e := evOn(t, x.w)
	p, err := x.run()
	if err != nil {
		t.Fatalf("%v\n%s", err, x.w.console)
	}
	evIs(t, p, p.Plan.Touches, "revoke-subkey|root-a|B|ssh|1-1|1", "revoke-subkey|root-a|B|work|2-2|1")
	e.are("a whole run", evWant(p.Lines()))
	evStopsAtEachTouch(t, 2, evLostCard)
}

// The adopted key revokes with its key file.
func TestTheEventsOfALostCardOfTheOldKey(t *testing.T) {
	m := rvAdopted(t)
	before := evFolders(t, m.cgW)
	e := evOn(t, m.cgW)
	if _, err := m.loseOld(); err != nil {
		t.Fatalf("%v\n%s", err, m.console)
	}
	p := evNewPlan(t, m.cgW, before)
	evIs(t, p, p.Plan.Touches, "revoke-subkey||A|old|1-1|0")
	e.are("a whole run", evWant(p.Lines()))
}
