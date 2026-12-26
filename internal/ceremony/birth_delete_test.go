package ceremony_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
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

// mdReplace puts another card in the place of root-b: it is adopted, and the root card file names its serial.
func (m *mrW) mdReplace() *rootcardtest.Card {
	m.t.Helper()
	folder := m.now.Add(time.Hour).UTC().Format("20060102T150405Z") + "-apply"
	data := mrSealed(m.t, "root-b", "303", folder, 2, mmkKeys[1])
	ref := files.FileRef{Path: files.SealedCardPath("root-b", files.Digest(data)), SHA256: files.Digest(data)}
	m.rcCard("root-b", "303", "admin_pin_generation: 2\n")
	m.rcWrite(rcAdoption{card: "root-b", serial: "303", gen: 2, file: &ref, dirty: true})
	m.write(ref.Path, string(data))
	m.clean("the adoption of the card that replaces root-b")
	m.now = m.now.Add(time.Hour)
	lost := m.cards[1]
	m.cards[1] = rootcardtest.New(m.t, rootcardtest.Options{Serial: 303, PIN: string(mmkPINs[1]), PUK: "87654321",
		ManagementKey: mmkKeys[1], ManagementKeyTouch: true})
	return lost
}

// A card with a key of a stopped birth is gone: the next birth goes on without it, and says that the key stays there.
func TestTheMainKeyDeleteLeavesBehindTheKeyOfALostCard(t *testing.T) {
	m := mrNew(t, 1)
	stopped := m.mdStopped(func(m *mrW) { m.answer = "no" })
	lost := m.mdReplace()
	sent := lost.Received(rootcardtest.DeleteKey)
	p, found := m.mkyPlan()
	left := p.MainKeyBirth.LeftBehind
	if len(left) != 1 || left[0].Serial != "202" || left[0].Card != "root-b" || left[0].Slot != "83" || left[0].Label != "C" ||
		left[0].Ceremony != stopped.Name || left[0].PublicKeySHA256 == "" {
		t.Fatalf("left behind: %+v", left)
	}
	const says = "when the card turns up, do not reset it: it may hold other root keys"
	if words := strings.Join(p.Words(), "\n"); !strings.Contains(words, "was not deleted and stays on that card") || !strings.Contains(words, says) {
		t.Errorf("the plan:\n%s", words)
	}
	if again, err := ceremony.ReadPlanOut(p.JSON); err != nil || !slices.Equal(again.MainKeyBirth.LeftBehind, left) {
		t.Errorf("the plan read again: %v", err)
	}
	// a list that does not fit: a card that the plan uses, or none at all where the history has one
	edit := func(f func(birth map[string]any)) []byte {
		var doc map[string]any
		if err := json.Unmarshal(p.JSON, &doc); err != nil {
			t.Fatal(err)
		}
		f(doc["main_key_birth"].(map[string]any))
		b, err := canonjson.Marshal(mkyInts(doc))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	used := edit(func(b map[string]any) { b["left_behind"].([]any)[0].(map[string]any)["serial"] = "101" })
	if _, err := ceremony.ReadPlanOut(used); err == nil || !strings.Contains(err.Error(), "left_behind[1]") {
		t.Errorf("a card of the plan is listed: %v", err)
	}
	silent, err := ceremony.ReadPlanOut(edit(func(b map[string]any) { delete(b, "left_behind") }))
	if err != nil {
		t.Fatal(err)
	}
	var r *ceremony.RefusedError
	if _, err := m.run(silent, found); !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonPlanStale}) {
		t.Errorf("a plan that leaves a key out silently: %v", err)
	}
	m.console.Reset()
	if _, _, err := m.birth(); err != nil {
		t.Fatalf("the next birth: %v\n%s", err, m.console)
	}
	m.clean("after the birth without the lost card")
	if !strings.Contains(m.console.String(), says) || len(m.deletes) != 1 || lost.Received(rootcardtest.DeleteKey) != sent || !m.mdDue() { // the lost card may still hold its key
		t.Errorf("%d shown, due %v:\n%s", len(m.deletes), m.mdDue(), m.console)
	}
}

// The delete of the second birth has an unknown outcome: the third birth holds the card to what it shows.
func TestTheMainKeyDeleteWithAnUnknownOutcome(t *testing.T) {
	for name, c := range map[string]struct {
		pull    func(m *mrW)
		deleted int
	}{
		"not gone": {func(m *mrW) { m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.DeleteKey}) }, 2},
		"gone":     {func(m *mrW) { m.cards[0].PullAfter(rootcardtest.Point{Command: rootcardtest.DeleteKey}) }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.mdStopped(func(m *mrW) { m.answer = "no" })
			c.pull(m)
			second, _, err := m.birth()
			if err == nil || !strings.Contains(err.Error(), "the key in slot 83 of the card root-a may be deleted") {
				t.Fatalf("the unknown delete is not said: %v", err)
			}
			if raw, _, err := fsx.ReadJournal(m.fs(), "history/"+second.Name+"/births.jsonl"); err == nil && len(raw) != 0 {
				t.Errorf("a line of a delete that is not known: %s", raw)
			}
			if words, err := m.suCloseRun(second.Name); err != nil {
				t.Fatalf("close: %v\n%s", err, words)
			}
			m.mdMend()
			m.mdPasses(c.deleted)
		})
	}
}

// A key that the stopped birth did not read cannot be told from a finished one, so the word alone deletes nothing: here
// the slot holds a key that was made after the stop, as a birth of another bundle makes it.
func TestTheMainKeyDeleteOfAnUnreadKeyNeedsItsCharacters(t *testing.T) {
	m := mrNew(t, 1)
	stopped := m.mdStopped(func(m *mrW) { m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey}) })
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
	var shown []ceremony.MainKeyHalfBorn
	for _, answer := range []string{"delete", "delete 00000000", "yes"} {
		m.deleteAnswer = answer
		m.console.Reset()
		p, found := m.mkyPlan()
		if !strings.Contains(strings.Join(p.Words(), "\n"), "cannot tell it from a finished key of another bundle") {
			t.Error("the plan does not warn of the unread key")
		}
		m.refused(p, found, "was not confirmed with the word delete and the characters", "did not record: its key is lost for good")
		if m.mdDeletes() != before {
			t.Fatalf("%q deleted a key", answer)
		}
		if strings.Contains(m.console.String(), ceremony.DeleteAnswer(m.deletes)) {
			t.Errorf("the whole answer is printed:\n%s", m.console)
		}
		shown = m.deletes
		m.mdMend()
	}
	unread := shown[1]
	if unread.Recorded || unread.Ceremony != stopped.Name || !strings.HasPrefix(unread.Since, "2026-") ||
		ceremony.DeleteAnswer(shown) != "delete "+unread.PublicKeySHA256[:8] {
		t.Errorf("shown %+v, answer %q", shown, ceremony.DeleteAnswer(shown))
	}
	m.deleteAnswer = ""
	m.mdPasses(2)
}

// A line that is taken out of the journal of a closed birth makes its key an unread one, and never an easy delete.
func TestTheMainKeyDeleteAfterALineIsRemoved(t *testing.T) {
	m := mrNew(t, 1)
	stopped := m.mdStopped(func(m *mrW) { m.answer = "no" })
	path := "history/" + stopped.Name + "/births.jsonl"
	lines := strings.SplitAfter(string(m.read(path)), "\n")
	m.write(path, lines[0])
	m.cjRefusedByHistory()
	// a closing record from before the journal members holds no digest of the journal
	m.cjOldRecord()
	m.deleteAnswer = "delete"
	p, found := m.mkyPlan()
	if k := p.MainKeyBirth.Keys[1].HalfBorn; k.PublicKeySHA256 != "" {
		t.Fatalf("the key without its line is taken as recorded: %+v", k)
	}
	before := m.mdDeletes()
	m.refused(p, found, "was not confirmed with the word delete and the characters")
	if m.mdDeletes() != before {
		t.Error("a key was deleted")
	}
}

// The line of a delete is not written: the stop says so, and the next birth writes it for the empty slot.
func TestTheMainKeyDeleteWhoseLineIsNotWritten(t *testing.T) {
	m := mrNew(t, 1)
	m.mdStopped(func(m *mrW) { m.answer = "no" })
	m.mbFull("births.jsonl")
	m.fsst.onAny = func(kind, desc string) {
		// the append of the first line, not the create of the journal
		if kind == "write" && m.fsst.at == 0 && m.fsst.armed && strings.HasPrefix(desc, "write ") && strings.HasSuffix(desc, "births.jsonl") {
			m.fsst.at = m.fsst.writes + 1
		}
	}
	p, _, said := m.birth()
	if said == nil || !strings.Contains(said.Error(), "the line of the delete on the card root-a was not written") ||
		!strings.Contains(said.Error(), "the key in slot 83 of the card root-a, public key SHA-256 ") || !strings.Contains(said.Error(), ", is deleted") {
		t.Fatalf("%v\n%s", said, m.console)
	}
	if words, err := m.suCloseRun(p.Name); err != nil {
		t.Fatalf("close: %v\n%s", err, words)
	}
	m.mdMend()
	m.mdPasses(1)
}

// A second birth stops too, at a signature or at its record: each is closed, and the third ends well.
func TestTheMainKeyDeleteAfterASecondStopLate(t *testing.T) {
	for name, arm := range map[string]func(m *mrW){
		"at a signature": func(m *mrW) {
			m.signs = 0
			m.onSigns = func(n int) {
				if n == 3 {
					m.cards[0].NoTouch()
					m.cards[1].NoTouch()
				}
			}
		},
		"at record.json": func(m *mrW) { m.mbFull("/record.json") },
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.mdStopped(func(m *mrW) { m.answer = "no" })
			m.mdStopped(arm)
			if _, err := m.find(); err != nil {
				// files of the second birth stand under roots/
				m.mdRelabel("B", "D")
				m.mdRelabel("C", "E")
			}
			m.mdPasses(2)
		})
	}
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
