package ceremony_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the close of an adoption of a root card, of the ways on from a stopped one, and of the other readers of its records. The names have
// RootCard.

// rcStopped writes what a stopped run of the adoption of root-a leaves: the plan, the attempt, two empty journals, and the sealed file when data is
// not nil.
func (w *cgW) rcStopped(finishes *files.FileRef, data []byte, gen int64, gives ...files.FileRef) suAttempt {
	w.t.Helper()
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	a := &files.CardAdoptionPlan{Card: "root-a", Serial: "101", Generation: gen, Row: 2, Writes: files.NewSealedCardPaths("root-a"),
		GivesUp: gives, Needs: files.NeedsOfRootCard(2)}
	if finishes != nil {
		a.Finishes, a.Writes = finishes, ""
	}
	planBytes, err := (&files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, LastRecordSHA256: insp.State.End,
		Applies: []any{map[string]any{"change": files.ChangeAdoptCard, "object": "cards/root-a"}}, CardAdoption: a}).Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}).Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+folder+"/plan.json", string(planBytes))
	w.write("history/"+folder+"/attempt.json", string(attempt))
	w.write("history/"+folder+"/births.jsonl", "")
	w.write("history/"+folder+"/signatures.jsonl", "")
	out := suAttempt{folder: folder, digest: files.Digest(planBytes)}
	if data != nil {
		digest := files.Digest(data)
		out.ref = &files.FileRef{Path: files.SealedCardPath("root-a", digest), SHA256: digest}
		w.write(out.ref.Path, string(data))
	}
	return out
}

func rcSealed(t *testing.T) []byte {
	t.Helper()
	b, err := software.SealCardSecrets([]byte("correct horse battery staple 9"), &software.CardSecrets{
		Card: "root-a", Serial: "101", Generation: 1, Ceremony: "20261120T100000Z-apply",
		Secrets: []software.CardSecret{
			software.NewCardSecret(software.ApplicationPIV, software.SecretPUK, []byte("abcdefgh")),
			software.NewCardSecret(software.ApplicationPIV, software.SecretManagementKey, []byte(strings.Repeat("0123456789abcdef", 3))),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rcSays(t *testing.T, what, text string, says ...string) {
	t.Helper()
	for _, s := range says {
		if !strings.Contains(text, s) {
			t.Errorf("%s: misses %q:\n%s", what, s, text)
		}
	}
}

// rcRestoreFirst holds a close of a missing or damaged file to say, before the confirmation, not to confirm when the file stood.
func rcRestoreFirst(t *testing.T, words string) {
	t.Helper()
	at := strings.Index(words, "do not confirm: restore it from a copy of the bundle, then close; but if it stopped at read-back, or told you to delete that file, the card was not changed: confirm")
	if confirm := strings.Index(words, "confirmed with --confirm"); at < 0 || confirm < at {
		t.Errorf("the close does not say in time to restore the file:\n%s", words)
	}
}

// rcCloses closes the attempt, holds the history to be clean and the closing record to list exactly the file of want, and returns the words.
func (w *cgW) rcCloses(a suAttempt, want *files.FileRef) string {
	w.t.Helper()
	got := w.suClose(a)
	if got.code != cli.ExitOK {
		w.t.Fatalf("close: %d\n%s", got.code, got.stderr)
	}
	w.clean("after the close")
	var refs []files.FileRef
	if want != nil {
		refs = []files.FileRef{*want}
	}
	if listed := w.suListed(a); !slices.Equal(listed, refs) {
		w.t.Errorf("the closing record lists %v, want %v", listed, refs)
	}
	return got.stderr
}

func TestRootCardCloseAfterAStop(t *testing.T) {
	t.Run("before the sealed file", func(t *testing.T) {
		w := rcNew(t)
		words := w.rcCloses(w.rcStopped(nil, nil, 1), nil)
		rcSays(t, "the close", words, "the adoption of the root card root-a, serial 101, generation 1: a new PUK and a new management key",
			"no sealed file of this adoption stands", "the card has its old PUK and management key", "it makes a new plan", "did not look at the card")
		rcRestoreFirst(t, words)
		p, _ := w.rcPlan()
		if a := p.CardAdoption; a.Finishes != nil || a.GivesUp != nil {
			t.Errorf("the plan: %+v", a)
		}
	})
	t.Run("after the sealed file, and while finishing it", func(t *testing.T) {
		w := rcNew(t)
		a := w.rcStopped(nil, rcSealed(t), 1)
		words := w.rcCloses(a, a.ref)
		rcSays(t, "the close", words, a.ref.Path, "the old PUK and management key, or the new ones in that file, or one of each", "OTP may be on or off",
			"to finish the adoption, run ritueel apply again", "the card needs 3 tries left of its PUK", "write a higher admin_pin_generation in want/cards/root-a.yaml",
			"the card refused both the new value and the one given, it has another one", "if the card refused both, you need the one that it has now",
			"one right use of the PUK that the card has, with the maker's tool (ykman), gives them back",
			"if you do not know which PUK the card has, send no PUK to it with another tool", "the next run tries the new PUK first")
		if strings.Contains(words, "do not confirm") || strings.Contains(words, "old PUK first") {
			t.Errorf("the close says:\n%s", words)
		}
		if strings.Contains(words, "damaged") || strings.Contains(words, "finishing an earlier") || strings.Contains(words, "not built") {
			t.Errorf("the close says:\n%s", words)
		}
		p, _ := w.rcPlan()
		if p.CardAdoption.Finishes == nil || *p.CardAdoption.Finishes != *a.ref {
			t.Fatalf("the plan: %+v", p.CardAdoption)
		}
		b := w.rcStopped(a.ref, nil, 1)
		b.ref = a.ref
		rcSays(t, "the second close", w.rcCloses(b, a.ref), "the stopped run was finishing an earlier adoption", a.ref.Path)
		if p, _ = w.rcPlan(); p.CardAdoption.Finishes == nil || *p.CardAdoption.Finishes != *a.ref {
			t.Errorf("the plan: %+v", p.CardAdoption)
		}
	})
	t.Run("a damaged file", func(t *testing.T) {
		w := rcNew(t)
		a := w.rcStopped(nil, []byte("not a sealed file\n"), 1)
		words := w.rcCloses(a, a.ref)
		rcSays(t, "the close", words, "it is damaged, and ritueel cannot open it", "cannot finish the adoption with a damaged file")
		rcRestoreFirst(t, words)
	})
	t.Run("two files", func(t *testing.T) {
		w := rcNew(t)
		a := w.rcStopped(nil, []byte("one\n"), 1)
		digest := files.Digest([]byte("two\n"))
		w.write(files.SealedCardPath("root-a", digest), "two\n")
		got := w.suClose(a)
		if got.code == cli.ExitOK {
			t.Fatalf("close: %s", got.stderr)
		}
		rcSays(t, "the refusal", got.stderr, "sealed/cards/root-a-")
	})
	t.Run("a file that does not fit its name", func(t *testing.T) {
		w := rcNew(t)
		a := w.rcStopped(nil, []byte("one\n"), 1)
		w.write(a.ref.Path, "changed\n")
		got := w.suClose(a)
		if got.code == cli.ExitOK {
			t.Fatalf("close: %s", got.stderr)
		}
		rcSays(t, "the refusal", got.stderr, a.ref.Path+" does not fit its name", "the PUK and the management key of that file",
			"a higher admin_pin_generation than 1 in want/cards/root-a.yaml", "only a reset of the PIV application")
	})
}

func TestRootCardStoppedFileIsGivenUpByAHigherGeneration(t *testing.T) {
	w := rcNew(t)
	old := w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, row: 3, stopped: true})
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	p, found := w.rcPlan()
	rcApplies(t, found, "root-a")
	a := p.CardAdoption
	if a.Finishes != nil || a.Writes != "sealed/cards/root-a-*.age" || a.Generation != 2 || a.Row != 3 || !slices.Equal(a.GivesUp, []files.FileRef{old}) {
		t.Fatalf("the plan: %+v", a)
	}
	rcSays(t, "the words", strings.Join(p.Words(), "\n"), "gives up the sealed file "+old.Path, "stays in the bundle and in the history",
		"only when that file or its passphrase is lost", "the run needs the slots empty", "the PUK and the management key that the card has now",
		"only a reset of the PIV application with the maker's tool", "erases the PIV application only",
		"once the new sealed file stands, the old file is given up for good, also when the card was not changed yet",
		"keep the PUK and the management key that the card has now until the run says that it is done")
	if got, err := ceremony.ReadPlanOut(p.JSON); err != nil || !slices.Equal(got.CardAdoption.GivesUp, a.GivesUp) {
		t.Errorf("read again: %v", err)
	}
	// the run of it stops, and its file is finished; the old one stays given up
	next := w.rcStopped(nil, []byte("the new one\n"), 2, old)
	w.rcCloses(next, next.ref)
	p, _ = w.rcPlan()
	if f := p.CardAdoption.Finishes; f == nil || *f != *next.ref || p.CardAdoption.GivesUp != nil {
		t.Errorf("after the stop: %+v", p.CardAdoption)
	}
	w.rcCard("root-a", "101", "")
	w.rcCard("root-b", "202", "admin_pin_generation: 1\n")
	w.rcRecord("root-b", "202", 1, false)
	w.rcRefused("a lower number", nil, "a stopped adoption of generation 2", "write 2 to finish it")
}

func TestRootCardGivenUpFileNeverCountsAgain(t *testing.T) {
	w := rcNew(t)
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	old := w.rcRecord("root-a", "101", 1, true)
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 2, gives: []files.FileRef{old}})
	rcApplies(t, w.suFind(), "root-b")
	facts := w.rcFacts()
	if s := facts.RootCards["101"]; s.Current == nil || s.Current.File == old || len(s.Stopped) != 0 || s.Generation != 2 {
		t.Errorf("the facts: %+v", s)
	}
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 2, file: &old, finishes: true})
	w.rcRefused("a given up file is finished", nil, "do not agree", "finishes a file that no stopped adoption")
}

// rcFacts are the facts of the history of the bundle.
func (w *cgW) rcFacts() *personalstate.Facts {
	w.t.Helper()
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	facts, err := personalstate.ReadFacts(w.fs(), insp.State)
	if err != nil {
		w.t.Fatal(err)
	}
	return facts
}

func TestRootCardTwoStoppedFilesOfOneGeneration(t *testing.T) {
	w := rcNew(t)
	one := w.rcRecord("root-a", "101", 1, true)
	two := w.rcRecord("root-a", "101", 1, true)
	w.rcRecord("root-b", "202", 1, false)
	w.rcRefused("two files of one generation", nil, "2 stopped adoptions of this card left a sealed file of generation 1 each",
		"write 2 in admin_pin_generation to give them up")
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	p, _ := w.rcPlan()
	want := []files.FileRef{one, two}
	slices.SortFunc(want, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	if !slices.Equal(p.CardAdoption.GivesUp, want) {
		t.Errorf("gives up %v, want %v", p.CardAdoption.GivesUp, want)
	}
}

func TestRootCardChainThatGivesUpWronglyIsRefused(t *testing.T) {
	const wrong = "does not give up exactly the stopped files that stood then"
	foreign := files.FileRef{Path: files.SealedCardPath("root-a", files.Digest([]byte("x"))), SHA256: files.Digest([]byte("x"))}
	for name, c := range map[string]struct {
		had     int64 // the generation of the two stopped files, 1 when it is 0
		gen     int64
		stopped bool
		gives   func(one, two files.FileRef) []files.FileRef
	}{
		"a missing file":           {0, 2, false, func(one, _ files.FileRef) []files.FileRef { return []files.FileRef{one} }},
		"an extra file":            {0, 2, false, func(one, two files.FileRef) []files.FileRef { return []files.FileRef{one, two, foreign} }},
		"a foreign file":           {0, 2, false, func(one, _ files.FileRef) []files.FileRef { return []files.FileRef{one, foreign} }},
		"none, and a higher one":   {0, 2, false, func(_, _ files.FileRef) []files.FileRef { return nil }},
		"the same generation":      {2, 2, false, func(one, two files.FileRef) []files.FileRef { return []files.FileRef{one, two} }},
		"a missing file, stopped":  {0, 2, true, func(one, _ files.FileRef) []files.FileRef { return []files.FileRef{one} }},
		"a foreign file, stopped":  {0, 2, true, func(one, two files.FileRef) []files.FileRef { return []files.FileRef{one, two, foreign} }},
		"none, stopped and higher": {0, 2, true, func(_, _ files.FileRef) []files.FileRef { return nil }},
	} {
		t.Run(name, func(t *testing.T) {
			w := rcNew(t)
			one := w.rcRecord("root-a", "101", max(c.had, 1), true)
			two := w.rcRecord("root-a", "101", max(c.had, 1), true)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: c.gen, stopped: c.stopped, gives: c.gives(one, two)})
			w.rcRefused(name, nil, "do not agree", wrong)
		})
	}
	t.Run("a stopped one with no file", func(t *testing.T) {
		w := rcNew(t)
		w.rcRecord("root-a", "101", 1, true)
		w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 2, stopped: true, empty: true, gives: []files.FileRef{foreign}})
		w.rcRefused("no file", nil, "do not agree", wrong)
	})
}

func TestRootCardPlanGivesUpOnlyInItsForm(t *testing.T) {
	w := rcNew(t)
	one := w.rcRecord("root-a", "101", 1, true)
	two := w.rcRecord("root-a", "101", 1, true)
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	p, _ := w.rcPlan()
	refs := func(m map[string]any) []any { return m["card_adoption"].(map[string]any)["gives_up"].([]any) }
	set := func(m map[string]any, v any) { m["card_adoption"].(map[string]any)["gives_up"] = v }
	for name, edit := range map[string]func(m map[string]any){
		"empty": func(m map[string]any) { set(m, []any{}) },
		"twice": func(m map[string]any) { set(m, []any{refs(m)[0], refs(m)[0]}) },
		"order": func(m map[string]any) { set(m, []any{refs(m)[1], refs(m)[0]}) },
		"a path": func(m map[string]any) {
			refs(m)[0].(map[string]any)["path"] = "sealed/cards/root-b-" + one.SHA256[:8] + ".age"
		},
		"digest": func(m map[string]any) { refs(m)[0].(map[string]any)["sha256"] = two.SHA256[:8] },
		"first":  func(m map[string]any) { m["card_adoption"].(map[string]any)["generation"] = 1 },
		"beside finishes": func(m map[string]any) {
			a := m["card_adoption"].(map[string]any)
			a["finishes"] = refs(m)[0]
			delete(a, "writes")
		},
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

func TestRootCardThatIsRefusedDoesNotStopTheOther(t *testing.T) {
	w := rcNew(t)
	w.rcCard("root-a", "101", "other_rows: [3]\n")
	p, found := w.rcPlan()
	rcApplies(t, found, "root-b")
	why := suLeft(found, "cards/root-a")
	rcSays(t, "the reason", why, "not adopted: a second bundle does not adopt it again")
	rcSays(t, "the words", strings.Join(p.Words(), "\n"), "leaves out cards/root-a: not adopted: ")
	if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
		t.Errorf("read again: %v", err)
	}
	// two cards left out, in the order of their names
	w.rcCard("root-a", "101", "")
	w.rcRecord("root-b", "202", 1, false)
	w.rcCard("root-b", "202", "admin_pin_generation: 2\n")
	_, found = w.rcPlan()
	rcApplies(t, found, "root-a")
	rcSays(t, "the reason", suLeft(found, "cards/root-b"), "not adopted: setting new secrets on a root card that is adopted already")
}

func TestRootCardsThatWaitAreNamedBesideOtherWork(t *testing.T) {
	w := rcNew(t)
	w.rcCard("root-b", "202", "other_rows: [3]\n")
	w.request("laptop", "sign")
	found := w.suFind()
	// two notes of the adoptions, and two of the birth of main keys that waits for them
	if !found.Binds() || len(found.Notes) != 4 {
		t.Fatalf("applies %v, notes %q", found.Applies, found.Notes)
	}
	rcSays(t, "the notes", strings.Join(found.Notes, "\n"), "the root card root-a waits for its adoption", "the root card root-b is not adopted: a second bundle")
	t.Cleanup(wanted.SetCardBornKeys(false))
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "reserved for stage two") {
		t.Errorf("with the switch off: %v", err)
	}
}

// Every reader of the facts that needs no real card takes a bundle with a finished, a completed and a stopped adoption.
func TestRootCardRecordsAreTakenByEveryReader(t *testing.T) {
	for name, read := range map[string]func(t *testing.T, w *cgW){
		"the facts and the state": func(t *testing.T, w *cgW) {
			facts, st := w.rcFacts(), w.state()
			if facts.Adoptions != 1 || facts.Changes != 0 || facts.CompletedApplies != 1 || facts.Others != 0 || facts.Newest.Kind != personalstate.KindAdoption ||
				facts.TrustSequence != 1 || facts.Closes != 2 || len(facts.RootCards) != 3 || st.CompletedApplies != 1 {
				t.Errorf("the facts: %+v", facts)
			}
		},
		"status": func(t *testing.T, w *cgW) {
			got := w.cli("", "status")
			if strings.Contains(got.stdout, "key-state-not-verified") || !strings.Contains(got.stdout, "history:") {
				t.Errorf("status: %d\n%s%s", got.code, got.stdout, got.stderr)
			}
		},
		"a binding of a subkey": func(t *testing.T, w *cgW) {
			w.request("laptop", "sign")
			w.mustRun()
		},
		"an encryption key": func(t *testing.T, w *cgW) {
			w.mkWant(1)
			if _, _, err := w.mkRun(mkPerson()); err != nil {
				t.Fatal(err)
			}
		},
		"a set-up of a card": func(t *testing.T, w *cgW) {
			w.suCard(suCardFile, suSerial, "")
			if _, _, err := w.suRun(suNewCard(openpgpcardtest.Options{AdminPIN: suFactory}), suPerson()); err != nil {
				t.Fatal(err)
			}
		},
		"the close of a set-up": func(t *testing.T, w *cgW) {
			w.suCard(suCardFile, suSerial, "")
			w.now = w.now.Add(time.Hour)
			if got := w.suClose(w.suOpen(suCardFile, nil, suSealed(t, suCardFile))); got.code != cli.ExitOK || !strings.Contains(got.stderr, "to finish the set-up") {
				t.Errorf("close: %d\n%s", got.code, got.stderr)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := rcNew(t)
			ref := w.rcRecord("root-a", "101", 1, true)
			w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, file: &ref, finishes: true})
			w.rcRecord("root-b", "202", 1, false)
			w.rcRecord("root-c", "303", 1, true)
			w.now = w.now.Add(time.Hour)
			read(t, w)
			w.clean(name)
		})
	}
}

func TestRootCardForgedChainIsNamedByStatus(t *testing.T) {
	w := rcNew(t)
	w.rcRecord("root-a", "101", 2, false)
	w.rcRecord("root-a", "101", 1, false)
	got := w.cli("", "status")
	if got.code != cli.ExitCritical || !strings.Contains(got.stdout, "key-state-not-verified") {
		t.Errorf("status: %d\n%s%s", got.code, got.stdout, got.stderr)
	}
}

func TestRootCardFactsNameTheCeremonyThatSealedEachFile(t *testing.T) {
	w := rcNew(t)
	// the folder of the adoption that the newest closing or completed record settled
	applied := func() string { return w.now.UTC().Format("20060102T150405Z") + "-apply" }
	stopped := func() string { return w.now.Add(-time.Minute).UTC().Format("20060102T150405Z") + "-apply" }
	ref := w.rcRecord("root-a", "101", 1, true)
	first := stopped()
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, file: &ref, finishes: true, stopped: true})
	if s := w.rcFacts().RootCards["101"]; len(s.Stopped) != 1 || s.Stopped[0].Ceremony != first {
		t.Errorf("listed again: %+v, want %s", s.Stopped, first)
	}
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, file: &ref, finishes: true})
	if s := w.rcFacts().RootCards["101"]; s.Current == nil || s.Current.Ceremony != first {
		t.Errorf("finished: %+v, want %s", s.Current, first)
	}
	w.rcRecord("root-b", "202", 1, false)
	if s := w.rcFacts().RootCards["202"]; s.Current == nil || s.Current.Ceremony != applied() {
		t.Errorf("drawn: %+v, want %s", s.Current, applied())
	}
}

func TestRootCardNumberIsSaidAsItCanBeWritten(t *testing.T) {
	for name, c := range map[string]struct {
		gen       int64
		want, say string
	}{
		"two files, a lower number": {2, "1", "2 stopped adoptions of this card left a sealed file of generation 2 each: write 3 in admin_pin_generation"},
		"two files at the highest":  {files.MaxGeneration, "1", "no higher admin_pin_generation exists"},
	} {
		t.Run(name, func(t *testing.T) {
			w := rcNew(t)
			w.rcRecord("root-a", "101", c.gen, true)
			w.rcRecord("root-a", "101", c.gen, true)
			w.rcRecord("root-b", "202", 1, false)
			w.rcCard("root-a", "101", "admin_pin_generation: "+c.want+"\n")
			w.rcRefused(name, nil, c.say)
			if _, err := w.find(); err != nil && strings.Contains(err.Error(), "to finish it") {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
}

func TestRootCardAdoptionsAreCounted(t *testing.T) {
	w := rcNew(t)
	for i := range personalstate.MaxCardAdoptions {
		w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: int64(i + 1), dirty: true})
	}
	w.rcFacts()
	w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 100, dirty: true})
	_, err := w.find()
	var ref *ceremony.RefusedError
	if !errors.As(err, &ref) || !slices.Contains(ref.Reasons, ceremony.ReasonHistoryTooLong) {
		t.Errorf("Find: %v", err)
	}
}
