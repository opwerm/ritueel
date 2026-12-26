package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the finding and the plan of the adoption of a root card. The names have RootCard.

// rcNew is an adopted bundle whose root file names root-a for the published key and root-b for the standby.
func rcNew(t *testing.T) *cgW {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	w := cgNew(t)
	w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "software]", "software, piv]", 1))
	w.write("want/roots/openpgp.yaml", strings.TrimRight(string(w.read("want/roots/openpgp.yaml")), "\n")+"\n"+
		"  - {label: B, role: published, card: root-a, replaces: A, overlap_until: \"2027-05-26\", user_ids: [quokka@example.org]}\n"+
		"  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org]}\n")
	w.rcCard("root-b", "202", "")
	w.rcCard("root-a", "101", "")
	return w
}

func (w *cgW) rcCard(name, serial, more string) {
	w.write("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\n"+more)
}

// rcRecord writes the history of one adoption of the root card: a completed one, or a stopped one and its closing record. It returns the sealed file.
func (w *cgW) rcRecord(card, serial string, gen int64, stopped bool) files.FileRef {
	w.t.Helper()
	return w.rcWrite(rcAdoption{card: card, serial: serial, gen: gen, stopped: stopped})
}

// rcAdoption is what a case changes of the history that rcWrite writes.
type rcAdoption struct {
	card, serial string
	gen          int64
	// row is 2 when it is 0.
	row     int64
	stopped bool
	// file is the sealed file that the record lists, a new one when it is nil. With finishes the plan names it as the file to finish.
	file     *files.FileRef
	finishes bool
	// dirty leaves the history unchecked, for a case that check history refuses.
	dirty bool
	// empty is a stopped adoption that sealed no file.
	empty bool
	// gives are the files that the plan gives up.
	gives []files.FileRef
	// content makes the bytes of a new sealed file for the folder of the adoption; nil writes fixed bytes.
	content func(folder string) []byte
}

func (w *cgW) rcWrite(c rcAdoption) files.FileRef {
	w.t.Helper()
	card, serial, gen, stopped, row := c.card, c.serial, c.gen, c.stopped, max(c.row, 2)
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	data := fmt.Sprintf("sealed %s %d %s\n", card, gen, folder)
	if c.content != nil {
		data = string(c.content(folder))
	}
	digest := files.Digest([]byte(data))
	ref := files.FileRef{Path: files.SealedCardPath(card, digest), SHA256: digest}
	if c.file != nil {
		ref = *c.file
	}
	change := []any{map[string]any{"change": files.ChangeAdoptCard, "object": "cards/" + card}}
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: insp.State.End,
		CardAdoption: &files.CardAdoptionPlan{Card: card, Serial: serial, Generation: gen, Row: row, Writes: files.NewSealedCardPaths(card), Needs: files.NeedsOfRootCard(row)}}
	if c.finishes {
		plan.CardAdoption.Finishes, plan.CardAdoption.Writes = c.file, ""
	}
	if c.gives != nil {
		plan.CardAdoption.GivesUp = slices.SortedFunc(slices.Values(c.gives), func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	}
	planBytes, err := plan.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}).Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+folder+"/plan.json", string(planBytes))
	w.write("history/"+folder+"/attempt.json", string(attempt))
	if c.file == nil && !c.empty {
		w.write(ref.Path, data)
	}
	rec := &files.Record{Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(planBytes),
		PrevRecordSHA256: insp.State.End, Applied: change, Artifacts: []files.FileRef{ref},
		CardAdoption: &files.CardAdoption{Card: card, Serial: serial, Firmware: "5.7.4", Generation: gen, Row: row}}
	if stopped {
		w.now = w.now.Add(time.Minute)
		closing := w.now.UTC().Format("20060102T150405Z") + "-close"
		rec = &files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: insp.State.End,
			Artifacts: []files.FileRef{ref}, Closes: &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"}}
		if c.empty {
			rec.Artifacts = nil
		}
		folder = closing
	} else {
		settings := w.read("ritueel.yaml")
		w.write("history/"+folder+"/wanted/ritueel.yaml", string(settings))
		rec.Wanted = []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest(settings)}}
	}
	transcript := "transcript of " + folder + "\n"
	w.write("history/"+folder+"/transcript.txt", transcript)
	rec.TranscriptSHA256 = files.Digest([]byte(transcript))
	out, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+folder+"/record.json", string(out))
	if !c.dirty {
		w.clean("the history of the adoption of a root card")
	}
	return ref
}

func (w *cgW) rcPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found := w.suFind()
	p, err := ceremony.MakeRootCardPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v (applies %v)", err, found.Applies)
	}
	return p, found
}

func rcApplies(t testing.TB, found *ceremony.Found, card string) {
	t.Helper()
	want := []ceremony.Change{{Change: "adopt-card", Object: "cards/" + card}}
	if !found.AdoptsCard() || found.SetsUp() || found.Binds() || !slices.Equal(found.Applies, want) {
		t.Errorf("applies %v, want the adoption of %s", found.Applies, card)
	}
}

func TestRootCardsAreAdoptedOneByOneByName(t *testing.T) {
	w := rcNew(t)
	p, found := w.rcPlan()
	rcApplies(t, found, "root-a")
	if suLeft(found, "cards/root-b") != "one ceremony adopts one root card: run apply again after it" {
		t.Errorf("leaves out %v", found.LeavesOut)
	}
	a := p.CardAdoption
	if a.Card != "root-a" || a.Serial != "101" || a.Generation != 1 || a.Row != 2 || a.Finishes != nil || a.Writes != "sealed/cards/root-a-*.age" ||
		!slices.Equal(a.Needs.EmptySlots, []string{"82", "83", "84", "85"}) || a.Needs.PUKTries != 3 || a.Needs.Firmware != "5.7.4" {
		t.Errorf("the plan: %+v", a)
	}
	words := strings.Join(p.Words(), "\n")
	for _, line := range []string{
		"adopts the root card root-a, serial 101", "row 2 for this bundle", "a new random PUK and a new random management key",
		"does not change the PIN, the attestation key in slot f9, FIDO or the key slots", "give this file a passphrase of its own",
		"the only copy of the PUK and of the management key", "a stop before the sealed file leaves the card as it was",
		"run ritueel close; then ritueel apply finishes with the same file", "writes sealed/cards/root-a-*.age", "leaves out cards/root-b", "plan digest " + p.SHA256,
	} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
	w.rcRecord("root-a", "101", 1, false)
	rcApplies(t, w.suFind(), "root-b")
	w.rcRecord("root-b", "202", 1, false)
	if found := w.suFind(); !found.BearsMainKeys() || found.AdoptsCard() {
		t.Errorf("after both: applies %v", found.Applies)
	}
	// new secrets for an adopted card are not built; another card under the name is a card of its own
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	w.rcRefused("a higher generation", ceremony.ErrNotBuilt, "setting new secrets on a root card that is adopted already (cards/root-a)")
	w.rcCard("root-a", "303", "")
	rcApplies(t, w.suFind(), "root-a")
}

// rcRefused fails the test unless Find refuses with every text of says, and with the kind when it is not nil.
func (w *cgW) rcRefused(what string, kind error, says ...string) {
	w.t.Helper()
	_, err := w.find()
	if err == nil || kind != nil && !errors.Is(err, kind) {
		w.t.Errorf("%s: %v", what, err)
		return
	}
	for _, s := range says {
		if !strings.Contains(err.Error(), s) {
			w.t.Errorf("%s: the refusal misses %q: %v", what, s, err)
		}
	}
}

func TestRootCardThatAnotherBundleAdoptedIsNotAdoptedAgain(t *testing.T) {
	w := rcNew(t)
	w.rcRecord("root-b", "202", 1, false) // no other card can be planned
	w.rcCard("root-a", "101", "other_rows: [3]\n")
	w.rcRefused("other_rows with no record", ceremony.ErrNotBuilt, "cards/root-a", "a copy of the secrets by request")
}

func TestRootCardIsMatchedByItsSerial(t *testing.T) {
	w := rcNew(t)
	w.rcRecord("root-x", "101", 1, false)
	w.rcRecord("root-b", "202", 1, false)
	w.rcRefused("a serial under another name", nil, "under the card name root-x", "names it root-a")
}

func TestRootCardOfAStoppedAdoptionKeepsItsRow(t *testing.T) {
	w := rcNew(t)
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, row: 3, stopped: true})
	p, _ := w.rcPlan()
	if p.CardAdoption.Row != 3 || !slices.Equal(p.CardAdoption.Needs.EmptySlots, files.NeedsOfRootCard(3).EmptySlots) {
		t.Errorf("the plan: %+v", p.CardAdoption)
	}
	w.rcCard("root-a", "101", "other_rows: [3]\n")
	w.rcRecord("root-b", "202", 1, false)
	w.rcRefused("the recorded row is in other_rows", nil, "other_rows holds row 3", "for row 3")
}

func TestRootCardHistoryThatDoesNotAgreeIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		write func(w *cgW)
		says  string
	}{
		"a lower generation": {func(w *cgW) {
			w.rcRecord("root-a", "101", 2, false)
			w.rcRecord("root-a", "101", 1, false)
		}, "lowers the generation of its card"},
		"a lower generation that stopped": {func(w *cgW) {
			w.rcRecord("root-a", "101", 2, false)
			w.rcRecord("root-a", "101", 1, true)
		}, "lowers the generation of its card"},
		"a listed file sealed anew": {func(w *cgW) {
			ref := w.rcRecord("root-a", "101", 1, true)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, file: &ref})
		}, "seals a new file, and an earlier record listed it"},
		"a listed file sealed anew by a stopped one": {func(w *cgW) {
			ref := w.rcRecord("root-a", "101", 1, false)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, file: &ref, stopped: true})
		}, "seals a new file, and an earlier record listed it"},
		"a completed file finished": {func(w *cgW) {
			ref := w.rcRecord("root-a", "101", 1, false)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, file: &ref, finishes: true})
		}, "finishes a file that no stopped adoption"},
		"another row finished": {func(w *cgW) {
			ref := w.rcRecord("root-a", "101", 1, true)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, row: 3, file: &ref, finishes: true})
		}, "finishes a file that no stopped adoption"},
		"another generation finished": {func(w *cgW) {
			ref := w.rcRecord("root-a", "101", 1, true)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 2, file: &ref, finishes: true, stopped: true})
		}, "finishes a file that no stopped adoption"},
		"another serial finished": {func(w *cgW) {
			ref := w.rcRecord("root-a", "101", 1, true)
			w.rcWrite(rcAdoption{card: "root-a", serial: "303", gen: 1, file: &ref, finishes: true})
		}, "finishes a file that no stopped adoption"},
	} {
		t.Run(name, func(t *testing.T) {
			w := rcNew(t)
			c.write(w)
			w.rcRefused(name, nil, "do not agree", c.says)
		})
	}
}

func TestRootCardClosingRecordIsWordedByItsKind(t *testing.T) {
	w := rcNew(t)
	other := w.rcRecord("root-b", "202", 1, false)
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, stopped: true, file: &other, dirty: true})
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil {
		t.Fatal(err)
	}
	said := fmt.Sprintf("%+v", insp.Report.Failing())
	if !strings.Contains(said, "of the card of the adoption of a root card it closed") || strings.Contains(said, "set-up") {
		t.Errorf("the findings: %s", said)
	}
}

// The close of an adoption is counted by no other reader: what a closed attempt left in a slot of a card stays named.
func TestRootCardCloseDoesNotHideALostKey(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	w, _ := cdOne(t)
	// no sealed file: the reader of the facts, which the run calls, does not know the record of one
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, stopped: true, empty: true})
	w.now = w.now.Add(time.Hour)
	w.mustRun()
	w.now = w.now.Add(time.Hour)
	if err := os.Remove(filepath.Join(w.dir(), "want", "delegations", "daily.yaml")); err != nil {
		t.Fatal(err)
	}
	w.cbWant("daily2", "sign", "on", "day", "0"+cbSerial)
	lost := cbStopped(w)
	w.now = w.now.Add(time.Hour)
	p, _ := w.mustPlan()
	if b := p.CardBirths[0]; !slices.Equal(b.Unjournaled, []string{lost}) {
		t.Errorf("the plan: %+v", b)
	}
}

func TestRootCardOfAStoppedAdoptionIsFinished(t *testing.T) {
	w := rcNew(t)
	ref := w.rcRecord("root-a", "101", 1, true)
	p, found := w.rcPlan()
	rcApplies(t, found, "root-a")
	if a := p.CardAdoption; a.Finishes == nil || *a.Finishes != ref || a.Writes != "" {
		t.Fatalf("the plan: %+v", a)
	}
	words := strings.Join(p.Words(), "\n")
	for _, line := range []string{"finishes the stopped adoption of the root card root-a", ref.Path, "writes no new sealed file",
		"and the slots 82, 83, 84, 85 empty"} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
}

func TestRootCardOfAStoppedAdoptionThatWasFinished(t *testing.T) {
	w := rcNew(t)
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	ref := w.rcRecord("root-a", "101", 2, true)
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 2, file: &ref, finishes: true})
	rcApplies(t, w.suFind(), "root-b")
	w.rcRecord("root-b", "202", 1, false)
	w.rcCard("root-a", "101", "")
	w.rcRefused("a lower generation", nil, "an adoption of generation 2 of this card")
}

func TestRootCardWaitsForTheWorkUnderTheAdoptedKey(t *testing.T) {
	w := rcNew(t)
	w.request("laptop", "sign")
	found := w.suFind()
	if found.AdoptsCard() || !found.Binds() {
		t.Errorf("applies %v", found.Applies)
	}
}

func TestRootCardIsNotAdoptedWithTheSwitchOff(t *testing.T) {
	w := rcNew(t)
	p, _ := w.rcPlan()
	t.Cleanup(wanted.SetCardBornKeys(false))
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "reserved for stage two") {
		t.Errorf("Find: %v", err)
	}
	if _, err := ceremony.ReadPlanOut(p.JSON); err == nil || !strings.Contains(err.Error(), "card_adoption: unknown member") {
		t.Errorf("the plan: %v", err)
	}
}

func TestRootCardPlanIsReadStrictly(t *testing.T) {
	w := rcNew(t)
	p, _ := w.rcPlan()
	got, err := ceremony.ReadPlanOut(p.JSON)
	if err != nil || got.SHA256 != p.SHA256 || !got.AdoptsCard() {
		t.Fatalf("read again: %v", err)
	}
	for name, edit := range map[string]func(m map[string]any){
		"no last record":    func(m map[string]any) { delete(m, "last_record_sha256") },
		"another time":      func(m map[string]any) { m["made_at"] = "2030-01-01T00:00:00Z" },
		"another name":      func(m map[string]any) { m["ceremony"] = "20300101T000000Z-apply" },
		"two wanted files":  func(m map[string]any) { m["wanted"] = m["wanted"].([]any)[:2] },
		"an unknown member": func(m map[string]any) { m["card_adoption"].(map[string]any)["pin"] = "x" },
		"other needs": func(m map[string]any) {
			m["card_adoption"].(map[string]any)["needs"].(map[string]any)["puk_tries"] = 1
		},
		"a left out card with another reason": func(m map[string]any) {
			m["leaves_out"].([]any)[0].(map[string]any)["reason"] = "later"
		},
		"the card left out": func(m map[string]any) { m["leaves_out"].([]any)[0].(map[string]any)["object"] = "cards/root-a" },
		"a trust sequence":  func(m map[string]any) { m["trust_sequence"] = 1 },
	} {
		var m map[string]any
		if err := strictjson.Unmarshal(p.JSON, &m, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
			t.Fatal(err)
		}
		edit(m)
		b, err := canonjson.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ceremony.ReadPlanOut(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRootCardPlanGoesStale(t *testing.T) {
	w := rcNew(t)
	p, _ := w.rcPlan()
	stale := func() error { return ceremony.CheckRootCardStale(context.Background(), w.fs(), w.env(""), p) }
	if err := stale(); err != nil {
		t.Fatalf("a fresh plan: %v", err)
	}
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	var ref *ceremony.RefusedError
	if err := stale(); !errors.As(err, &ref) || !slices.Contains(ref.Reasons, ceremony.ReasonPlanStale) {
		t.Errorf("a changed card file: %v", err)
	}
	w.rcCard("root-a", "101", "")
	w.rcRecord("root-b", "202", 1, false)
	if err := stale(); !errors.As(err, &ref) || !strings.Contains(err.Error(), "a record was written") {
		t.Errorf("a new record: %v", err)
	}
}

func TestRootCardRunIsNotBuilt(t *testing.T) {
	w := rcNew(t)
	p, _ := w.rcPlan()
	if _, err := ceremony.Run(context.Background(), ceremony.RunIn{Plan: p}); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("Run: %v", err)
	}
}

func TestRootCardOpenAttemptIsUnfinishedUntilItIsClosed(t *testing.T) {
	w := rcNew(t)
	w.rcRecord("root-a", "101", 1, true)
	// leave the newest ceremony open: without its closing record the attempt and its sealed file stand
	closing := w.now.UTC().Format("20060102T150405Z") + "-close"
	folder := w.now.Add(-time.Minute).UTC().Format("20060102T150405Z") + "-apply"
	if err := os.RemoveAll(filepath.Join(w.dir(), "history", closing)); err != nil {
		t.Fatal(err)
	}
	w.clean("an open adoption of a root card")
	w.rcRefused("an open adoption", nil, "an attempt is open", "with ritueel close", "after the close, apply can be run again")
	w.suCloseStopped(folder)
	rcApplies(t, w.suFind(), "root-a")
}

func TestRootCardRecordIsHeldByTheHistory(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(r *files.Record)
		says string
	}{
		"another generation": {func(r *files.Record) { r.CardAdoption.Generation = 2 }, "not the plan of this adoption"},
		"another row":        {func(r *files.Record) { r.CardAdoption.Row = 3 }, "not the plan of this adoption"},
		"no file":            {func(r *files.Record) { r.Artifacts = nil }, "lists one artifact"},
	} {
		t.Run(name, func(t *testing.T) {
			w := rcNew(t)
			w.rcRecord("root-a", "101", 1, false)
			folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
			rec, err := files.ReadRecord(w.read("history/" + folder + "/record.json"))
			if err != nil {
				t.Fatal(err)
			}
			c.edit(rec)
			b, err := rec.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			w.write("history/"+folder+"/record.json", string(b))
			insp, err := history.Inspect(context.Background(), w.fs())
			if err != nil {
				t.Fatal(err)
			}
			var said []string
			for _, f := range insp.Report.Failing() {
				said = append(said, fmt.Sprintf("%+v", f))
			}
			if !strings.Contains(strings.Join(said, "\n"), c.says) {
				t.Errorf("the findings do not say %q: %v", c.says, said)
			}
		})
	}
}
