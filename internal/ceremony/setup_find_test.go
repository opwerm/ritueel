package ceremony_test

import (
	"context"
	"errors"
	"fmt"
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

// The tests of the plan of the set-up of a card. The names start with su.

const (
	suSerial    = "12345678"
	suNotYet    = "the set-up of a card is planned and cannot run yet"
	suOtherCard = "one ceremony sets up one card: run apply again after it"
)

// suNew is an adopted bundle whose cards are not set up.
func suNew(t *testing.T) *cgW {
	t.Helper()
	w := cgNew(t)
	w.asNew = true
	return w
}

func (w *cgW) suCard(name, serial, more string) {
	w.write("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: day-to-day\napplications: [openpgp]\n"+more)
}

// suRecord writes the history of one set-up of the card: a completed one, or a stopped one and its closing record. It returns the sealed file.
func (w *cgW) suRecord(card, serial string, gen int64, stopped bool) files.FileRef {
	w.t.Helper()
	return w.suRecordWith(card, serial, gen, stopped, func(folder string) []byte {
		return fmt.Appendf(nil, "sealed %s %d %s\n", card, gen, folder)
	})
}

// suRecordWith is suRecord with the bytes of the sealed file, which the folder of the set-up names.
func (w *cgW) suRecordWith(card, serial string, gen int64, stopped bool, content func(folder string) []byte) files.FileRef {
	w.t.Helper()
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	data := content(folder)
	digest := files.Digest(data)
	ref := files.FileRef{Path: files.SealedCardPath(card, digest), SHA256: digest}
	change := []any{map[string]any{"change": files.ChangeSetCardSecret, "object": "cards/" + card}}
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: insp.State.End,
		CardSetup: &files.CardSetup{Card: card, Serial: serial, Generation: gen, Secrets: []string{files.SecretOpenPGPAdminPIN}}}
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
	w.write(ref.Path, string(data))
	rec := &files.Record{Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(planBytes),
		PrevRecordSHA256: insp.State.End, Applied: change, Artifacts: []files.FileRef{ref}}
	if !stopped {
		settings := w.read("ritueel.yaml")
		w.write("history/"+folder+"/wanted/ritueel.yaml", string(settings))
		rec.Wanted = []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest(settings)}}
	}
	if stopped {
		w.now = w.now.Add(time.Minute)
		closing := w.now.UTC().Format("20060102T150405Z") + "-close"
		rec = &files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: insp.State.End,
			Artifacts: []files.FileRef{ref}, Closes: &files.Closes{Ceremony: folder, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"}}
		folder = closing
	}
	transcript := "transcript of " + folder + "\n"
	w.write("history/"+folder+"/transcript.txt", transcript)
	rec.TranscriptSHA256 = files.Digest([]byte(transcript))
	out, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+folder+"/record.json", string(out))
	w.clean("the history of the set-up")
	return ref
}

func (w *cgW) suFind() *ceremony.Found {
	w.t.Helper()
	found, err := w.find()
	if err != nil {
		w.t.Fatal(err)
	}
	return found
}

func (w *cgW) suPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found := w.suFind()
	p, err := ceremony.MakeSetupPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v (applies %v)", err, found.Applies)
	}
	return p, found
}

func suApplies(t testing.TB, found *ceremony.Found, card string) {
	t.Helper()
	want := []ceremony.Change{{Change: "set-card-secret", Object: "cards/" + card}}
	if !found.SetsUp() || found.MakesKeys() || found.Binds() || !slices.Equal(found.Applies, want) {
		t.Errorf("applies %v, want the set-up of %s", found.Applies, card)
	}
}

func suLeft(found *ceremony.Found, object string) string {
	for _, l := range found.LeavesOut {
		if l.Object == object {
			return l.Reason
		}
	}
	return ""
}

func TestWhichCardIsDueForASetUp(t *testing.T) {
	for name, c := range map[string]struct {
		build func(w *cgW)
		gen   int64 // 0: not due
		done  bool  // the set-up finishes a stopped one
	}{
		"a new card":        {build: func(w *cgW) { w.suCard("daily", suSerial, "") }, gen: 1},
		"a new card from 3": {build: func(w *cgW) { w.suCard("daily", suSerial, "admin_pin_generation: 3\n") }, gen: 3},
		"set up":            {build: func(w *cgW) { w.suCard("daily", suSerial, ""); w.suRecord("daily", suSerial, 1, false) }},
		"leading zeros":     {build: func(w *cgW) { w.suCard("daily", "0"+suSerial, ""); w.suRecord("daily", suSerial, 1, false) }},
		"a higher generation": {build: func(w *cgW) {
			w.suCard("daily", suSerial, "admin_pin_generation: 2\n")
			w.suRecord("daily", suSerial, 1, false)
		}, gen: 2},
		"a stopped set-up": {build: func(w *cgW) { w.suCard("daily", suSerial, ""); w.suRecord("daily", suSerial, 1, true) }, gen: 1, done: true},
		"a stopped set-up and a higher generation": {build: func(w *cgW) {
			w.suCard("daily", suSerial, "admin_pin_generation: 2\n")
			w.suRecord("daily", suSerial, 1, true)
		}, gen: 2},
		"another card under the name": {build: func(w *cgW) { w.suCard("daily", suSerial, ""); w.suRecord("daily", "999", 2, false) }, gen: 1},
		"a rehearsal card with a real key": {build: func(w *cgW) {
			w.write("want/cards/daily.yaml", "version: 1\nserial: \"1\"\nkind: rehearsal\napplications: [openpgp]\n")
		}},
		"a server card": {build: func(w *cgW) {
			w.write("want/cards/daily.yaml", "version: 1\nserial: \"1\"\nkind: server\napplications: [openpgp]\n")
		}},
		"no application openpgp": {build: func(w *cgW) {
			w.write("want/cards/daily.yaml", "version: 1\nserial: \"1\"\nkind: day-to-day\napplications: [fido2]\n")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := suNew(t)
			c.build(w)
			found := w.suFind()
			if c.gen == 0 {
				if !found.Nothing() || found.SetsUp() {
					t.Fatalf("applies %v, want nothing", found.Applies)
				}
				return
			}
			suApplies(t, found, "daily")
			p, _ := w.suPlan()
			s := p.CardSetup
			if s.Generation != c.gen || (s.Finishes != nil) != c.done || s.Serial != suSerial || !p.SetsUp() || p.ChangesKey() || p.Plan.TrustSequence != nil {
				t.Errorf("card_setup %+v", s)
			}
			var paths []string
			for _, f := range p.Wanted {
				paths = append(paths, f.Path)
			}
			if !slices.Equal(paths, []string{"ritueel.yaml", "want/cards/daily.yaml"}) {
				t.Errorf("wanted %v", paths)
			}
		})
	}
}

func TestAGenerationBelowTheSealedFileIsRefused(t *testing.T) {
	for name, stopped := range map[string]bool{"a completed set-up": false, "a stopped one": true} {
		t.Run(name, func(t *testing.T) {
			w := suNew(t)
			w.suCard("daily", suSerial, "")
			w.suRecord("daily", suSerial, 2, stopped)
			_, err := w.find()
			var bad *wanted.Error
			if !errors.As(err, &bad) || bad.Path != "want/cards/daily.yaml" || !strings.Contains(bad.Msg, "admin_pin_generation is 1") {
				t.Fatalf("error %v, want a fault of the card file", err)
			}
		})
	}
}

func TestTwoStoppedSetUpsOfOneGenerationAreRefusedForASetUp(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	w.suRecord("daily", suSerial, 1, true)
	w.suRecord("daily", suSerial, 1, true)
	_, err := w.find()
	var bad *wanted.Error
	if !errors.As(err, &bad) || !strings.Contains(bad.Msg, "raise admin_pin_generation") {
		t.Fatalf("error %v", err)
	}
	w.suCard("daily", suSerial, "admin_pin_generation: 2\n")
	p, _ := w.suPlan()
	if p.CardSetup.Generation != 2 || p.CardSetup.Finishes != nil {
		t.Errorf("card_setup %+v", p.CardSetup)
	}
}

func TestTheOrderOfSetUps(t *testing.T) {
	const first = "set up the card day first, then run apply again"
	t.Run("a key on a card that is not set up", func(t *testing.T) {
		w := suNew(t)
		w.suCard("aaa", "55", "")
		w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
		w.cbWant("ssh", "authenticate", "on", "day", "0"+cbSerial)
		found := w.suFind()
		suApplies(t, found, "day")
		for object, want := range map[string]string{"delegations/daily": first, "delegations/ssh": first, "cards/aaa": suOtherCard} {
			if got := suLeft(found, object); got != want {
				t.Errorf("%s: %q", object, got)
			}
		}
		w.suPlan()
	})
	t.Run("the card is set up", func(t *testing.T) {
		w := suNew(t)
		w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
		w.suRecord("day", cbSerial, 1, false)
		if found := w.suFind(); found.SetsUp() || !found.MakesKeys() {
			t.Errorf("applies %v, want the key", found.Applies)
		}
	})
	t.Run("a key on a set-up card and another card due", func(t *testing.T) {
		w := suNew(t)
		w.suCard("aaa", "55", "")
		w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
		w.suRecord("day", cbSerial, 1, false)
		if found := w.suFind(); found.SetsUp() || !found.MakesKeys() {
			t.Errorf("applies %v, want the key alone", found.Applies)
		}
	})
	t.Run("a binding and a card in a drawer", func(t *testing.T) {
		w := suNew(t)
		w.suCard("aaa", "55", "")
		w.request("work", "sign")
		if found := w.suFind(); found.SetsUp() || !found.Binds() {
			t.Errorf("applies %v, want the binding", found.Applies)
		}
	})
	t.Run("two cards, nothing else", func(t *testing.T) {
		w := suNew(t)
		w.suCard("spare", "55", "")
		w.suCard("aaa", "56", "")
		found := w.suFind()
		suApplies(t, found, "aaa")
		if suLeft(found, "cards/spare") != suOtherCard {
			t.Errorf("leaves out %v", found.LeavesOut)
		}
	})
}

func TestTheSetUpOfACardIsPlanned(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", "55", "")
	if found := w.suFind(); !found.SetsUp() {
		t.Errorf("applies %v, want the set-up", found.Applies)
	}
	w.cbWant("key", "sign", "on", "day", "0"+cbSerial)
	found := w.suFind()
	suApplies(t, found, "day")
	if found.MakesKeys() || suLeft(found, "delegations/key") == "" {
		t.Errorf("applies %v, want the set-up alone", found.Applies)
	}
}

func TestACompanyBundleSaysTheSetUpIsNotBuilt(t *testing.T) {
	files := pfFiles()
	for path := range files {
		if strings.HasPrefix(path, "want/roots/") {
			delete(files, path)
		}
	}
	files["want/cards/daily.yaml"] = "version: 1\nserial: \"1\"\nkind: day-to-day\napplications: [openpgp]\n"
	dir := pfWrite(t, files)
	for _, on := range []bool{false, true} {
		ceremony.PlanCardSetups(t, on)
		found, err := pfFind(t, dir)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		if on {
			want = []string{"the card daily is not set up: the set-up of a card in a company bundle is not built yet"}
		}
		if !found.Nothing() || found.SetsUp() || !slices.Equal(found.Notes, want) {
			t.Errorf("switch %v: applies %v, notes %q", on, found.Applies, found.Notes)
		}
	}
	out := qwCLI(t, qwCall{}, "--dir", dir, "apply", "--plan-only")
	if out.code != cgOK || !strings.Contains(out.stdout+out.stderr, "not built yet") {
		t.Errorf("plan-only: %d %s %s", out.code, out.stdout, out.stderr)
	}
}

func TestTheWordsOfASetUp(t *testing.T) {
	has := func(t *testing.T, p *ceremony.PlanOut, lines ...string) {
		t.Helper()
		cbHas(t, p, lines...)
		for _, l := range p.Words() {
			if !pfPrintable(l) {
				t.Errorf("line %q", l)
			}
		}
	}
	t.Run("the first", func(t *testing.T) {
		w := suNew(t)
		w.suCard("daily", suSerial, "")
		p, _ := w.suPlan()
		has(t, p,
			"sets up the card daily, serial 12345678: a new Admin PIN of its OpenPGP application, generation 1",
			"sets a random Admin PIN on the card 12345678; it is sealed in the bundle first; you will not know it",
			"you type the passphrase of the sealed file twice, at the terminal; use one of its own, which opens nothing else, not that of your key file",
			"the PIN is lost when the sealed file or its passphrase is lost",
			"a copy of the Admin PIN of this card in another bundle stops working",
			"the card needs 2 tries left of its Admin PIN",
			"you are asked for the Admin PIN that the card has now",
			"press Enter alone if the card has the factory PIN; a typed 12345678 is refused",
			"writes sealed/cards/daily-*.age",
			"plan digest "+p.SHA256)
	})
	t.Run("again", func(t *testing.T) {
		w := suNew(t)
		w.suCard("daily", suSerial, "admin_pin_generation: 2\n")
		w.suRecord("daily", suSerial, 1, false)
		p, _ := w.suPlan()
		has(t, p, "the card needs 2 tries left of its Admin PIN",
			"the factory PIN (the card was reset), the sealed one (its file opens with its passphrase), or one that you type")
	})
	t.Run("finishing", func(t *testing.T) {
		w := suNew(t)
		w.suCard("daily", suSerial, "")
		ref := w.suRecord("daily", suSerial, 1, true)
		p, _ := w.suPlan()
		if p.CardSetup.Finishes == nil || *p.CardSetup.Finishes != ref {
			t.Fatalf("finishes %+v, want %+v", p.CardSetup.Finishes, ref)
		}
		has(t, p, "the card needs 3 tries left of its Admin PIN",
			"you are asked for the Admin PIN that the card had before the stopped set-up",
			"writes no new sealed file")
		if strings.Contains(cbWords(p), "twice") {
			t.Errorf("a finishing run types no new passphrase:\n%s", cbWords(p))
		}
	})
}

func TestASetUpDoesNotRunYet(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	p, found := w.suPlan()
	refusedRun := func(what string, found *ceremony.Found) {
		t.Helper()
		done, err := w.run(p, found)
		if done != nil || !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), suNotYet) {
			t.Errorf("%s: %+v, %v", what, done, err)
		}
		if w.console.Len() != 0 || w.out.Len() != 0 || w.asks != 0 || w.opens != 0 {
			t.Errorf("%s: something was shown or asked: %s", what, w.console.String())
		}
	}
	refusedRun("direct", found)
	if w.exists("history/"+p.Name) || w.exists("sealed/cards") {
		t.Error("the refused run wrote")
	}
	w.save(p, found)
	refusedRun("saved", nil)
	if w.exists("history/" + p.Name + "/attempt.json") {
		t.Error("the refused run wrote an attempt")
	}
	w.clean("a planned set-up")
	read, err := ceremony.ReadSavedPlan(w.fs(), "history/"+p.Name+"/plan.json")
	if err != nil || read.SHA256 != p.SHA256 || !read.SetsUp() || read.CardSetup.Card != "daily" {
		t.Errorf("read back: %v", err)
	}
}

func TestASavedPlanOfASetUpGoesStale(t *testing.T) {
	for name, change := range map[string]func(w *cgW){
		"the generation":  func(w *cgW) { w.suCard("daily", suSerial, "admin_pin_generation: 2\n") },
		"the card file":   func(w *cgW) { w.suCard("daily", suSerial, "# a comment\n") },
		"the history":     func(w *cgW) { w.suRecord("other", "77", 1, false) },
		"a stopped one":   func(w *cgW) { w.suRecord("daily", suSerial, 1, true) },
		"something to do": func(w *cgW) { w.request("work", "sign") },
	} {
		t.Run(name, func(t *testing.T) {
			w := suNew(t)
			w.suCard("daily", suSerial, "")
			p, found := w.suPlan()
			w.save(p, found)
			change(w)
			_, err := w.run(p, nil)
			cgRefused(t, name, err, ceremony.ReasonPlanStale)
		})
	}
}

func TestAChangedPlanOfASetUpIsRefused(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	w.suCard("spare", "55", "")
	p, _ := w.suPlan()
	entry := func(m map[string]any) map[string]any { return m["leaves_out"].([]any)[0].(map[string]any) }
	for name, edit := range map[string]func(m map[string]any){
		"nothing":           func(map[string]any) {},
		"another reason":    func(m map[string]any) { entry(m)["reason"] = "no reason" },
		"the chosen card":   func(m map[string]any) { entry(m)["object"] = "cards/daily" },
		"no card file":      func(m map[string]any) { m["wanted"] = m["wanted"].([]any)[:1] },
		"a member too many": func(m map[string]any) { m["root_reason"] = "x" },
		"a trust sequence":  func(m map[string]any) { m["trust_sequence"] = 2 },
		"no last record":    func(m map[string]any) { delete(m, "last_record_sha256") },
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
		if _, err := ceremony.ReadPlanOut(b); (err == nil) != (name == "nothing") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestApplyOfASetUpOnTheCommandLine(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	out := w.cli("", "--output", "json", "apply", "--plan-only")
	if out.code != cgOK || !strings.Contains(out.stdout, `"plan"`) || !strings.Contains(out.stderr, "sets up the card daily") {
		t.Fatalf("plan-only: %d %s %s", out.code, out.stdout, out.stderr)
	}
	w.now = w.now.Add(time.Second)
	// the program of this test reaches no card, and needs no --key-dir for a set-up
	for name, c := range map[string]struct {
		more  []string
		code  int
		words string
	}{
		"direct":            {nil, 1, "this program cannot reach a smart card, and this apply sets one up"},
		"with --card-port":  {[]string{"--card-port", "1-2"}, 1, "cannot reach a smart card"},
		"with --key-dir":    {[]string{"--key-dir", w.keyDir()}, 1, "cannot reach a smart card"},
		"with a passphrase": {[]string{"--passphrase-fd", "3"}, 2, "leave --passphrase-fd out"},
	} {
		out = w.cli("", append([]string{"apply"}, c.more...)...)
		if int(out.code) != c.code || !strings.Contains(out.stderr, c.words) {
			t.Errorf("%s: %d %s", name, out.code, out.stderr)
		}
	}
}
