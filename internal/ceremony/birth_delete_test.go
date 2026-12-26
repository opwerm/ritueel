package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The delete of the keys of a stopped birth by the next one. The names have MainKeyDelete.

// mdMend puts back what a stop was made with, and lets time pass.
func (m *mrW) mdMend() {
	m.mbClear()
	m.answer, m.onSigns, m.asked, m.deletes = "yes", nil, nil, nil
	for _, c := range m.cards {
		c.Insert()
		c.Touch()
	}
	m.now = m.now.Add(time.Minute)
	// the revocation files of the stopped birth are kept apart: a birth takes an empty folder
	m.revDir = m.t.TempDir()
}

// mdStopped stops a birth, closes it and mends.
func (m *mrW) mdStopped(arm func(m *mrW)) *ceremony.PlanOut {
	m.t.Helper()
	arm(m)
	p := m.mbStop()
	if words, err := m.suCloseRun(p.Name); err != nil {
		m.t.Fatalf("close: %v\n%s", err, words)
	}
	m.mdMend()
	return p
}

func (m *mrW) mdRelabel(from, to string) {
	m.t.Helper()
	m.mkyRoot("{label: "+from+",", "{label: "+to+",")
}

func (m *mrW) mdDeletes() (n int) {
	return m.cards[0].Received(rootcardtest.DeleteKey) + m.cards[1].Received(rootcardtest.DeleteKey)
}

// mdDue says whether status says that a key of a stopped birth is due.
func (m *mrW) mdDue() bool {
	m.t.Helper()
	out := m.cli("", "status")
	if out.code != 0 {
		m.t.Fatalf("status: %d %s", out.code, out.stderr)
	}
	return strings.Contains(out.stdout, "may hold a key of a stopped birth")
}

// mdPasses runs the next birth, which deletes the number of keys, and holds the bundle to what follows.
func (m *mrW) mdPasses(deleted int) *ceremony.PlanOut {
	m.t.Helper()
	if !m.mdDue() {
		m.t.Error("status says of no key of the stopped birth")
	}
	before := m.mdDeletes()
	p, _, err := m.birth()
	if err != nil {
		m.t.Fatalf("the next birth: %v\n%s", err, m.console)
	}
	if got := m.mdDeletes() - before; got != deleted || len(m.deletes) != deleted {
		m.t.Errorf("%d keys deleted and %d shown, want %d\n%s", got, len(m.deletes), deleted, m.console)
	}
	m.clean("after the next birth")
	if m.mdDue() {
		m.t.Error("status still says that a key of a stopped birth is due")
	}
	words := strings.Join(p.Words(), "\n")
	for _, k := range p.MainKeyBirth.Keys {
		if k.HalfBorn == nil || !slices.Contains(k.CardSteps, files.StepDeleteHalfBorn) || k.CardSteps[1] != files.StepDeleteHalfBorn {
			m.t.Errorf("the plan has no delete on the card %s: %v", k.Card, k.CardSteps)
		}
	}
	if !strings.Contains(words, "that key is lost for good") {
		m.t.Errorf("the plan does not say that the key is lost:\n%s", words)
	}
	return p
}

// A stop before the first key: the labels stay, the slots are empty, and nothing is asked.
func TestTheMainKeyDeleteAfterAStopWithNoKey(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey}) })
	m.mdPasses(0)
	if !strings.Contains(m.console.String(), "holds no key: there is nothing to delete there") {
		t.Errorf("an empty slot is not said:\n%s", m.console)
	}
}

// Both keys were made, the second was not read: one is shown as recorded and one as not read.
func TestTheMainKeyDeleteOfAReadAndAnUnreadKey(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey}) })
	p := m.mdPasses(2)
	k := p.MainKeyBirth.Keys
	if k[0].HalfBorn.PublicKeySHA256 == "" || k[1].HalfBorn.PublicKeySHA256 != "" {
		t.Errorf("the plan names %+v and %+v", k[0].HalfBorn, k[1].HalfBorn)
	}
	if len(m.deletes) != 2 || !m.deletes[0].Recorded || m.deletes[1].Recorded || m.deletes[1].PublicKeySHA256 == "" ||
		m.deletes[0].Card != "root-a" || m.deletes[0].Slot != "83" || m.deletes[0].Serial != "101" || m.deletes[0].Label != "B" {
		t.Errorf("shown %+v", m.deletes)
	}
	if !slices.Equal(m.asked, []string{"sealed", "sealed", "pin root-a", "pin root-b", "delete", "yes"}) {
		t.Errorf("asked %v", m.asked)
	}
	// the new keys are named by the completed ceremony, so no later delete takes them
	insp, err := history.Inspect(context.Background(), m.fs())
	if err != nil {
		t.Fatal(err)
	}
	named, digests, err := personalstate.NamedKeys(m.fs(), insp.State)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range m.cards {
		card := c.Open(rootcard.JobBirth)
		s, err := card.Look(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_ = card.Close()
		for _, slot := range s.Slots {
			if slot.Slot == "83" && !slices.ContainsFunc(named, func(k []byte) bool { return string(k) == string(slot.SPKI) }) {
				t.Errorf("a key of the finished birth is not named (%d keys, %d digests)", len(named), len(digests))
			}
		}
	}
}

// Files stand under roots/: the plan asks for new labels, and nothing is replaced.
func TestTheMainKeyDeleteAsksForNewLabels(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.mbFull("trust/") })
	before := m.tree()
	var r *ceremony.RefusedError
	_, err := m.find()
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBirthStopped}) ||
		!strings.Contains(err.Error(), "under the label B and C") || !strings.Contains(err.Error(), "give both new keys new labels in the root file, then run apply again") {
		t.Fatalf("Find with the old labels: %v", err)
	}
	m.mdRelabel("B", "D")
	m.mdRelabel("C", "E")
	m.mdPasses(2)
	after := m.tree()
	for path, data := range before {
		if strings.HasPrefix(path, filepath.Join(m.dir(), "roots")) && after[path] != data {
			t.Errorf("%s was changed", path)
		}
	}
}

// The person says no: nothing is deleted, and no attempt is made.
func TestTheMainKeyDeleteNeedsItsOwnConfirmation(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.answer = "no" })
	m.deleteAnswer = "yes"
	p, found := m.mkyPlan()
	m.refused(p, found, "was not confirmed with the word delete", "its key is lost for good")
	if m.mdDeletes() != 0 {
		t.Error("a key was deleted")
	}
}

// Another key in the slot than the one that the stopped birth recorded: nothing is deleted on either card.
func TestTheMainKeyDeleteRefusesAForeignKey(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.answer = "no" })
	card := m.cards[1].Open(rootcard.JobBirth)
	s, err := card.Look(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(s.Slots, func(x rootcard.SlotState) bool { return x.Slot == "83" })
	if _, err := card.DeleteHalfBorn(context.Background(), "83", s.Slots[at].SPKI, [][]byte{}, mmkKeys[1]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := card.MakeKey(context.Background(), mmkKeys[1]); err != nil {
		t.Fatal(err)
	}
	_ = card.Close()
	before := m.mdDeletes()
	p, found := m.mkyPlan()
	m.refused(p, found, "another key than the one that the stopped birth made", "nothing is deleted on either card")
	if m.mdDeletes() != before {
		t.Error("a key was deleted")
	}
}

// A second birth stops between the two deletes, and the third after a delete and before the new key: each closes, and
// the next plan is right. A plan of before is stale.
func TestTheMainKeyDeleteAfterStopsOfLaterBirths(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.answer = "no" })
	first, found := m.mkyPlan()
	second := m.mdStopped(func(m *mrW) { m.cards[1].PullBefore(rootcardtest.Point{Command: rootcardtest.DeleteKey}) })
	lines := string(m.read("history/" + second.Name + "/births.jsonl"))
	if strings.Count(lines, files.PurposeHalfBornDeleted) != 1 {
		t.Fatalf("the journal of the second birth: %s", lines)
	}
	if _, err := m.run(first, found); err == nil {
		t.Error("a plan of before ran")
	}
	third, _ := m.mkyPlan()
	k := third.MainKeyBirth.Keys
	if k[0].HalfBorn.PublicKeySHA256 != "" || k[0].HalfBorn.Ceremony != second.Name ||
		k[1].HalfBorn.PublicKeySHA256 == "" || k[1].HalfBorn.Ceremony == second.Name {
		t.Fatalf("after a stop between the deletes: %+v %+v", k[0].HalfBorn, k[1].HalfBorn)
	}
	// the third deletes the key of the second card and stops before the first new key
	m.mdStopped(func(m *mrW) { m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey}) })
	m.mdPasses(0)
}

// The make step takes no key to delete that the plan does not list.
func TestTheMainKeyDeleteOnlyOfTheKeysOfThePlan(t *testing.T) {
	r := mmkNew(t, 1).run(t)
	r.in.Cards[0].Doomed, r.in.Cards[0].Named = []byte("a key"), [][]byte{}
	if _, err := ceremony.MakeMainKeys(context.Background(), r.in); err == nil || !strings.Contains(err.Error(), "that the plan does not list") || len(r.log) != 0 {
		t.Errorf("%v %v", err, r.log)
	}
}

// A closing record that is gone leaves the attempt open, and nothing is planned over it.
func TestTheMainKeyDeleteNeedsTheClosingRecord(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.answer = "no" })
	closes, err := filepath.Glob(filepath.Join(m.dir(), "history", "*-close-*"))
	if err != nil || len(closes) != 1 {
		t.Fatal(closes, err)
	}
	if err := os.RemoveAll(closes[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := m.find(); err == nil {
		t.Error("a birth is planned over an open attempt")
	}
}
