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
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	data := fmt.Sprintf("sealed %s %d %s\n", card, gen, folder)
	digest := files.Digest([]byte(data))
	ref := files.FileRef{Path: files.SealedCardPath(card, digest), SHA256: digest}
	change := []any{map[string]any{"change": files.ChangeAdoptCard, "object": "cards/" + card}}
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: insp.State.End,
		CardAdoption: &files.CardAdoptionPlan{Card: card, Serial: serial, Generation: gen, Row: 2, Writes: files.NewSealedCardPaths(card), Needs: files.NeedsOfRootCard(2)}}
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
	w.write(ref.Path, data)
	rec := &files.Record{Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(planBytes),
		PrevRecordSHA256: insp.State.End, Applied: change, Artifacts: []files.FileRef{ref},
		CardAdoption: &files.CardAdoption{Card: card, Serial: serial, Firmware: "5.7.4", Generation: gen, Row: 2}}
	if stopped {
		w.now = w.now.Add(time.Minute)
		closing := w.now.UTC().Format("20060102T150405Z") + "-close"
		rec = &files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: insp.State.End,
			Artifacts: []files.FileRef{ref}, Closes: &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"}}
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
	w.clean("the history of the adoption of a root card")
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
		"writes sealed/cards/root-a-*.age", "leaves out cards/root-b", "plan digest " + p.SHA256,
	} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
	w.rcRecord("root-a", "101", 1, false)
	rcApplies(t, w.suFind(), "root-b")
	w.rcRecord("root-b", "202", 1, false)
	if found := w.suFind(); !found.Nothing() || found.AdoptsCard() {
		t.Errorf("after both: applies %v", found.Applies)
	}
	// a higher generation in the card file adopts the card again, and another card under the name is not adopted
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	rcApplies(t, w.suFind(), "root-a")
	w.rcCard("root-a", "303", "")
	rcApplies(t, w.suFind(), "root-a")
}

func TestRootCardRowIsTheLowestOneThatNoOtherBundleHas(t *testing.T) {
	w := rcNew(t)
	w.rcCard("root-a", "101", "other_rows: [2, 3]\n")
	p, _ := w.rcPlan()
	if p.CardAdoption.Row != 4 || !slices.Equal(p.CardAdoption.Needs.EmptySlots, []string{"8a", "8b", "8c", "8d"}) {
		t.Errorf("the plan: %+v", p.CardAdoption)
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
	for _, line := range []string{"finishes the stopped adoption of the root card root-a", ref.Path, "writes no new sealed file"} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
	// two stopped adoptions of one generation leave two files
	w.rcRecord("root-a", "101", 1, true)
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "2 stopped adoptions of generation 1") {
		t.Errorf("two stopped adoptions: %v", err)
	}
	// a higher generation starts anew
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	p, _ = w.rcPlan()
	if p.CardAdoption.Finishes != nil || p.CardAdoption.Generation != 2 {
		t.Errorf("generation 2: %+v", p.CardAdoption)
	}
	w.rcRecord("root-a", "101", 2, false)
	rcApplies(t, w.suFind(), "root-b")
	w.rcCard("root-a", "101", "")
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "an adoption of generation 2 of this card") {
		t.Errorf("a lower generation: %v", err)
	}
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
	w.rcCard("root-a", "101", "other_rows: [2]\n")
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

func TestRootCardOpenAttemptIsUnfinishedAndNotClosed(t *testing.T) {
	w := rcNew(t)
	w.rcRecord("root-a", "101", 1, true)
	// leave the newest ceremony open: without its closing record the attempt and its sealed file stand
	closing := w.now.UTC().Format("20060102T150405Z") + "-close"
	folder := w.now.Add(-time.Minute).UTC().Format("20060102T150405Z") + "-apply"
	if err := os.RemoveAll(filepath.Join(w.dir(), "history", closing)); err != nil {
		t.Fatal(err)
	}
	w.clean("an open adoption of a root card")
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "an attempt is open") {
		t.Errorf("Find: %v", err)
	}
	if _, err := w.suCloseRun(folder); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("close: %v", err)
	}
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
