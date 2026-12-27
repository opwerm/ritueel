package ceremony_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the answer to a request for card secrets. The names have CardAnswer. No card is opened: every way to a card fails the test.

const (
	caHand    = "a hand over passphrase for one holder"
	caName    = "card-secrets-their"
	caRequest = "requests/" + caName + "/" + caName + ".card-secrets.json"
	caAnswer  = "requests/" + caName + "/" + caName + ".card-secrets.age"
	caKey     = "a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788"
)

var caPUK = func() string {
	puk, err := software.GeneratePUK(nil)
	if err != nil {
		panic(err)
	}
	return string(puk)
}()

type caPerson struct {
	source, hand string
	asks         int
}

func (p *caPerson) SourcePassphrase(context.Context, string, bool) ([]byte, error) {
	p.asks++
	return []byte(p.source), nil
}

func (p *caPerson) NewHandOverPassphrase(context.Context) ([]byte, error) {
	p.asks++
	return []byte(p.hand), nil
}

func caSomeone() *caPerson { return &caPerson{source: rrPass, hand: caHand} }

// caNew is an adopted bundle that has adopted the root card root-a, serial 101, and names it for no key.
func caNew(t *testing.T) *cgW {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	w := cgNew(t)
	w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "software]", "software, piv]", 1))
	w.rcCard("root-a", "101", "")
	w.caAdopted("root-a", "101")
	return w
}

// caAdopted writes the history of a completed adoption with a sealed file that opens with rrPass.
func (w *cgW) caAdopted(card, serial string) {
	w.t.Helper()
	w.caAdoptedAs(card, serial, "")
}

// caAdoptedAs is caAdopted with a sealed content that names another ceremony than the one of the history, when named is not empty.
func (w *cgW) caAdoptedAs(card, serial, named string) {
	w.t.Helper()
	w.rcWrite(rcAdoption{card: card, serial: serial, gen: 1, content: func(folder string) []byte {
		if named != "" {
			folder = named
		}
		data, err := software.SealCardSecrets([]byte(rrPass), &software.CardSecrets{Card: card, Serial: serial, Generation: 1, Ceremony: folder,
			Secrets: []software.CardSecret{software.NewCardSecret("piv", "puk", []byte(caPUK)), software.NewCardSecret("piv", "management-key", []byte(caKey))}})
		if err != nil {
			w.t.Fatal(err)
		}
		return data
	}})
}

// caAsk writes the request of a second bundle.
func (w *cgW) caAsk(serial string) {
	w.t.Helper()
	b, err := files.CardSecretsRequest{Name: caName, Card: "their-card", Serial: serial, Generation: 3}.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write(caRequest, string(b))
}

// caRun plans what is due, which must be the answer, and runs it with the person.
func (w *cgW) caRun(who ceremony.CardAnswerPrompts) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	w.now = w.now.Add(time.Hour)
	found := w.suFind()
	p, err := ceremony.MakeCardAnswerPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v (applies %v, notes %v)", err, found.Applies, found.Notes)
	}
	w.caRide(who)
	done, err := w.run(p, found)
	return p, done, err
}

// caRide gives the next runs the person, and fails the test on any way to a card.
func (w *cgW) caRide(who ceremony.CardAnswerPrompts) {
	w.ride = func(in *ceremony.RunIn) {
		in.CardAnswer = ceremony.CardAnswerIn{Prompts: who}
		in.OpenCard = nil
		in.RootCard = ceremony.RootCardIn{Open: func(context.Context, uint32, int) (ceremony.RootCard, error) {
			w.t.Error("a card was opened")
			return nil, errors.New("test: no card")
		}}
	}
}

// caTree is every file of the bundle with its content.
func (w *cgW) caTree() map[string]string {
	w.t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(w.dir(), func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		out[path] = string(b)
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *cgW) caNoSecret(err error) {
	w.t.Helper()
	// the request names their-card, so the plan and the record may; no text names a path of another bundle
	w.suNoSecret(err, rrPass, caHand, caPUK, caKey)
}

func TestCardAnswerOfAnAdoptedCardOpensOnTheOtherSide(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	roots := string(w.read("want/roots/openpgp.yaml"))
	_, done, err := w.adopt(rrSomeone())
	w.adopted("adopt", done, err)
	puk, key := w.secrets(done.Artifacts[0].Path)
	adoptedOnly, _, _ := strings.Cut(roots, "  - {label: B")
	w.write("want/roots/openpgp.yaml", adoptedOnly)
	w.caAsk("101")

	who := caSomeone()
	p, done, err := w.caRun(who)
	if err != nil || who.asks != 2 || len(done.Artifacts) != 0 {
		t.Fatalf("run: %v, %d asks", err, who.asks)
	}
	words := strings.Join(p.Words(), "\n")
	for _, line := range []string{"the root card root-a, serial 101", "for the card file name their-card, generation 3", "writes " + caAnswer,
		"no card is used", "the PUK and the management key", "does not prove who made it", "only a request that you expect",
		"only to the person who asked you", "SHA-256 digest " + files.Digest(w.read(caRequest)), "do not commit"} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
	c, err := software.OpenCardSecretsAnswer([]byte(caHand), w.read(caAnswer), "their-card", "101", 3)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := c.Secret("piv", "puk")
	gotKey, _ := c.Secret("piv", "management-key")
	if string(got) != puk || string(gotKey) != key || c.Ceremony != p.Name {
		t.Error("the answer does not hold the secrets of the card, or the name of another ceremony")
	}
	if st, err := os.Stat(filepath.Join(w.dir(), caAnswer)); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the answer: %v %v", st, err)
	}
	rec, err := files.ReadRecord(w.read(done.RecordPath))
	if err != nil || rec.CardSecretsAnswer == nil || rec.CardSecretsAnswer.AnswerSHA256 != files.Digest(w.read(caAnswer)) || len(rec.Artifacts) != 0 {
		t.Fatalf("the record: %v", err)
	}
	raw, _ := hex.DecodeString(key)
	w.suNoSecret(nil, rrPass, caHand, puk, key, string(raw))
	w.clean("after the answer")
	if !strings.Contains(string(p.JSON), files.Digest(w.read(caRequest))) {
		t.Error("plan.json does not hold the digest of the request")
	}
	// a request that a record answered is said, with the way to a second answer
	answered := func(when string) {
		t.Helper()
		found := w.suFind()
		said := strings.Join(found.Notes, "\n")
		for _, line := range []string{"requests/" + caName + " was answered by the ceremony history/" + p.Name, "raise admin_pin_generation", "delete the old answer"} {
			if !strings.Contains(said, line) {
				t.Errorf("%s: the notes miss %q:\n%s", when, line, said)
			}
		}
		if found.AnswersCardSecrets() {
			t.Errorf("%s: the answer is due again", when)
		}
	}
	answered("after the answer")
	// a new request beside the old answer: a record names that file
	request := w.read(caRequest)
	w.write(caRequest, strings.Replace(string(request), `"generation":3`, `"generation":4`, 1))
	if string(w.read(caRequest)) == string(request) {
		t.Fatal("the request was not changed")
	}
	old := "is the one that history/" + p.Name + " records for an earlier request: delete it, then run apply again"
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), old) {
		t.Errorf("an old answer beside a new request: %v", err)
	}
	kept := w.read(caAnswer)
	if err := os.Remove(filepath.Join(w.dir(), caAnswer)); err != nil {
		t.Fatal(err)
	}
	if !w.suFind().AnswersCardSecrets() {
		t.Error("the new request is not answered")
	}
	w.write(caRequest, string(request))
	w.write(caAnswer, string(kept))
	if out := w.cli("", "status"); out.code != cli.ExitOK {
		t.Errorf("status: %d %s", out.code, out.stderr)
	}
	// deleted later, as the record allows
	if err := os.Remove(filepath.Join(w.dir(), caAnswer)); err != nil {
		t.Fatal(err)
	}
	w.clean("after the delete")
	answered("after the delete")
	w.write(caAnswer, "another file")
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "delete it, then run apply again") {
		t.Errorf("a replaced answer: %v", err)
	}
}

func TestCardAnswerRefusalsWriteNothing(t *testing.T) {
	sealed := func(w *cgW) string {
		m, _ := filepath.Glob(filepath.Join(w.dir(), "sealed", "cards", "*.age"))
		return m[0]
	}
	for name, c := range map[string]struct {
		set  func(w *cgW)
		says []string
	}{
		"unknown serial":   {func(w *cgW) { w.caAsk("999") }, []string{"adopted no root card of that serial"}},
		"stopped adoption": {func(w *cgW) { w.rcCard("root-b", "202", ""); w.rcRecord("root-b", "202", 1, true); w.caAsk("202") }, []string{"whose adoption stopped"}},
		"not a request":    {func(w *cgW) { w.write(caRequest, "{}") }, []string{"is not a request for card secrets"}},
		"too large":        {func(w *cgW) { w.write(caRequest, strings.Repeat("a", 2000)) }, []string{"longer than a request"}},
		"misnamed": {func(w *cgW) {
			w.caAsk("101")
			w.write(caRequest, strings.Replace(string(w.read(caRequest)), caName, "other", 1))
		}, []string{"is not a request"}},
		"answer unrecorded": {func(w *cgW) { w.caAsk("101"); w.write(caAnswer, "x") }, []string{"no record names it: delete it, then run apply again"}},
		"source missing": {func(w *cgW) {
			w.caAsk("101")
			if err := os.Remove(sealed(w)); err != nil {
				w.t.Fatal(err)
			}
		}, []string{"check history"}},
		"source changed": {func(w *cgW) {
			w.caAsk("101")
			if err := os.WriteFile(sealed(w), []byte("other"), 0o600); err != nil {
				w.t.Fatal(err)
			}
		}, []string{"check history"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := caNew(t)
			c.set(w)
			before := w.caTree()
			w.rcRefused(name, nil, c.says...)
			if after := w.caTree(); len(after) != len(before) {
				t.Errorf("files were written: %d, then %d", len(before), len(after))
			}
		})
	}
}

func TestCardAnswerWaitsAndOneRefusedRequestDoesNotStopAnother(t *testing.T) {
	w := caNew(t)
	w.caAsk("101")
	w.write("requests/card-secrets-bad/card-secrets-bad.card-secrets.json", "{}")
	found := w.suFind()
	if !found.AnswersCardSecrets() || !strings.Contains(strings.Join(found.Notes, "\n"), "requests/card-secrets-bad is not answered") {
		t.Errorf("applies %v, notes %v", found.Applies, found.Notes)
	}
	// while a root card is to be adopted, the answer waits
	w2 := rcNew(t)
	w2.caAdopted("root-a", "101")
	w2.caAsk("101")
	found = w2.suFind()
	rcApplies(t, found, "root-b")
	if found.AnswersCardSecrets() || !strings.Contains(strings.Join(found.Notes, "\n"), "requests/"+caName+" waits for its answer") {
		t.Errorf("notes %v", found.Notes)
	}
}

func TestCardAnswerRunWithAWrongPassphraseWritesNoAttempt(t *testing.T) {
	for name, c := range map[string]struct {
		who   *caPerson
		words string
	}{
		"wrong source":            {&caPerson{source: "not the passphrase of that file", hand: caHand}, "did not open the sealed file"},
		"hand-over is the source": {&caPerson{source: rrPass, hand: rrPass}, "it is the passphrase of the sealed file"},
	} {
		t.Run(name, func(t *testing.T) {
			w := caNew(t)
			w.caAsk("101")
			p, _, err := w.caRun(c.who)
			if err == nil || !strings.Contains(err.Error()+w.console.String(), c.words) {
				t.Errorf("%v", err)
			}
			if w.exists(caAnswer) || w.exists("history/"+p.Name+"/attempt.json") {
				t.Error("something was written")
			}
			w.caNoSecret(err)
		})
	}
}

func TestCardAnswerRunRefusesASourceOfAnotherCeremony(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	w := cgNew(t)
	w.write("ritueel.yaml", strings.Replace(string(w.read("ritueel.yaml")), "software]", "software, piv]", 1))
	w.rcCard("root-a", "101", "")
	w.caAdoptedAs("root-a", "101", "20000101T000000Z-apply")
	w.caAsk("101")
	p, _, err := w.caRun(caSomeone())
	cgRefused(t, "another ceremony", err, ceremony.ReasonSealedWrong)
	if w.exists(caAnswer) || w.exists("history/"+p.Name+"/attempt.json") {
		t.Error("something was written")
	}
}

func TestCardAnswerRunStoppedAtEachWriteClosesAndRunsAgain(t *testing.T) {
	// the writes of a whole run, to cut the run at the ones that make or place a file
	whole := caNew(t)
	whole.caAsk("101")
	if _, _, err := whole.caRun(caSomeone()); err != nil {
		t.Fatal(err)
	}
	var cuts []int
	n := 0
	for _, op := range whole.fsst.ops() {
		rest, write := strings.CutPrefix(op, "write ")
		if !write {
			continue
		}
		if n++; strings.HasPrefix(rest, "rename ") || strings.HasPrefix(rest, "create "+"requests/") {
			cuts = append(cuts, n)
		}
	}
	stops := map[string]bool{}
	copies := 0 // the cuts that left a sealed copy under a temporary name
	for _, at := range cuts {
		w := caNew(t)
		w.caAsk("101")
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
		p, _, err := w.caRun(caSomeone())
		what := w.fsst.fired
		if what == "" || err == nil {
			t.Fatalf("cut %d did not stop the run: %q %v", at, what, err)
		}
		w.fsst.kind, w.ride = "", nil
		w.caNoSecret(err)
		recorded := w.exists("history/" + p.Name + "/record.json")
		var stop *ceremony.StoppedError
		if errors.As(err, &stop) {
			stops[stop.Step] = true
			if w.exists(caAnswer) && !recorded && (!strings.Contains(stop.Msg, "the answer "+caAnswer+" stands") || !strings.Contains(stop.Msg, "by hand")) {
				t.Errorf("%s: %s", what, stop.Msg)
			}
		}
		temps, gerr := filepath.Glob(filepath.Join(w.dir(), "requests", caName, ".rt-*"))
		if gerr != nil {
			t.Fatal(gerr)
		}
		where := "may lie in requests/" + caName + "/ under a temporary name (a name that starts with .rt-): delete it by hand"
		if stop != nil && strings.Contains(stop.Msg, where) != (len(temps) > 0) {
			t.Errorf("%s: %d temporary files, and the stop says: %s", what, len(temps), stop.Msg)
		}
		if len(temps) > 0 {
			if b, rerr := os.ReadFile(temps[0]); rerr == nil {
				if _, oerr := software.OpenCardSecretsAnswer([]byte(caHand), b, "their-card", "101", 3); oerr == nil {
					copies++
				}
			}
		}
		if recorded {
			continue
		}
		if w.exists("history/" + p.Name + "/attempt.json") {
			said, cerr := w.suCloseRun(p.Name)
			if cerr != nil || !strings.Contains(said, "delete it by hand") || !strings.Contains(said, where) {
				t.Fatalf("%s: close: %v\n%s", what, cerr, said)
			}
			w.clean("after the close")
		}
		if w.exists(caAnswer) {
			if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "delete it") {
				t.Errorf("%s: an answer that stands: %v", what, err)
			}
			if err := os.Remove(filepath.Join(w.dir(), caAnswer)); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := w.caRun(caSomeone()); err != nil {
			t.Fatalf("%s: the run again: %v", what, err)
		}
		w.clean("after the second run")
	}
	t.Logf("cuts: %d, stops: %v, whole copies: %d", len(cuts), stops, copies)
	if copies == 0 {
		t.Error("no cut left a sealed copy under a temporary name, so its words were not tried")
	}
	for _, step := range []string{ceremony.StepSeal, ceremony.StepTranscript, ceremony.StepRecord} {
		if !stops[step] {
			t.Errorf("no stop at %s: %v", step, stops)
		}
	}
}

func TestCardAnswerSavedPlanIsRun(t *testing.T) {
	w := caNew(t)
	w.caAsk("101")
	w.now = w.now.Add(time.Hour)
	found := w.suFind()
	p, err := ceremony.MakeCardAnswerPlan(found, w.env(""))
	if err != nil {
		t.Fatal(err)
	}
	w.save(p, found)
	w.caRide(caSomeone())
	done, err := w.run(p, nil)
	if err != nil || done.Ceremony != p.Name {
		t.Fatalf("the run of a saved plan: %v", err)
	}
	if _, err := software.OpenCardSecretsAnswer([]byte(caHand), w.read(caAnswer), "their-card", "101", 3); err != nil {
		t.Error(err)
	}
	w.clean("after a saved plan")
}

func TestCardAnswerRunRefusesAStalePlan(t *testing.T) {
	for name, change := range map[string]func(w *cgW){
		"another request": func(w *cgW) {
			w.write(caRequest, strings.Replace(string(w.read(caRequest)), `"generation":3`, `"generation":4`, 1))
		},
		"a later record":   func(w *cgW) { w.rcCard("root-b", "202", ""); w.caAdopted("root-b", "202") },
		"the answer there": func(w *cgW) { w.write(caAnswer, "x") },
	} {
		for _, saved := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, saved %v", name, saved), func(t *testing.T) {
				w := caNew(t)
				w.caAsk("101")
				w.now = w.now.Add(time.Hour)
				found := w.suFind()
				p, err := ceremony.MakeCardAnswerPlan(found, w.env(""))
				if err != nil {
					t.Fatal(err)
				}
				if saved {
					w.save(p, found)
					found = nil
				}
				change(w)
				before := w.caTree()
				who := caSomeone()
				w.caRide(who)
				_, err = w.run(p, found)
				var no *ceremony.RefusedError
				if !errors.As(err, &no) || who.asks != 0 {
					t.Errorf("%v, %d asks", err, who.asks)
				}
				if name != "the answer there" {
					cgRefused(t, name, err, ceremony.ReasonPlanStale)
				}
				if after := w.caTree(); len(after) != len(before) || w.exists("history/"+p.Name+"/attempt.json") {
					t.Errorf("files were written: %d, then %d", len(before), len(after))
				}
			})
		}
	}
}

// caForged writes a completed answer that no run made: a record and its plan, for the card of the name and serial and the sealed file source.
func (w *cgW) caForged(card, serial string, source files.FileRef) {
	w.t.Helper()
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	request := files.FileRef{Path: caRequest, SHA256: files.Digest([]byte("a request"))}
	change := []any{map[string]any{"change": files.ChangeAnswerCardSecrets, "object": "cards/" + card}}
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, Applies: change, LastRecordSHA256: insp.State.End,
		CardSecretsAnswer: &files.CardSecretsAnswerPlan{Card: card, Serial: serial, ForCard: "their-card", Generation: 3, Source: source, Request: request,
			Writes: caAnswer, Needs: files.NeedsOfCardSecretsAnswer()}}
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
	settings := w.read("ritueel.yaml")
	w.write("history/"+folder+"/wanted/ritueel.yaml", string(settings))
	transcript := "transcript of " + folder + "\n"
	w.write("history/"+folder+"/transcript.txt", transcript)
	rec := &files.Record{Version: 1, Ceremony: folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted, PlanSHA256: files.Digest(planBytes),
		PrevRecordSHA256: insp.State.End, Applied: change, Artifacts: []files.FileRef{}, TranscriptSHA256: files.Digest([]byte(transcript)),
		Wanted:            []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest(settings)}},
		CardSecretsAnswer: &files.CardSecretsAnswer{Card: card, Serial: serial, RequestSHA256: request.SHA256, AnswerSHA256: files.Digest([]byte("x"))}}
	out, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+folder+"/record.json", string(out))
}

func TestCardAnswerForgedRecordIsAFinding(t *testing.T) {
	const unknown, unlisted = "names a card that no completed set-up or adoption", "opens a sealed file that this history does not list for its card"
	other := files.FileRef{Path: files.SealedCardPath("root-a", files.Digest([]byte("other"))), SHA256: files.Digest([]byte("other"))}
	// a plan names a sealed file of its own card name only, so a card of another name has a file of that name
	ofNoCard := files.FileRef{Path: files.SealedCardPath("root-x", other.SHA256), SHA256: other.SHA256}
	for name, c := range map[string]struct {
		card, serial string
		source       func(adopted, setUp files.FileRef) files.FileRef
		says         string
	}{
		"adopted card":    {"root-a", "101", func(a, _ files.FileRef) files.FileRef { return a }, ""},
		"card set up":     {"day", "303", func(_, s files.FileRef) files.FileRef { return s }, ""},
		"unknown name":    {"root-x", "101", func(_, _ files.FileRef) files.FileRef { return ofNoCard }, unknown},
		"unknown serial":  {"root-a", "999", func(a, _ files.FileRef) files.FileRef { return a }, unknown},
		"unlisted source": {"root-a", "101", func(_, _ files.FileRef) files.FileRef { return other }, unlisted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(wanted.SetCardBornKeys(true))
			w := cgNew(t)
			adopted := w.rcRecord("root-a", "101", 1, false)
			setUp := w.suRecord("day", "303", 1, false)
			w.caForged(c.card, c.serial, c.source(adopted, setUp))
			rep, err := history.Check(context.Background(), w.fs())
			if err != nil {
				t.Fatal(err)
			}
			var said []string
			for _, f := range rep.Findings {
				said = append(said, f.Line())
			}
			all := strings.Join(said, "\n")
			if c.says == "" && !rep.Clean() || c.says != "" && (rep.Clean() || !strings.Contains(all, c.says)) {
				t.Errorf("clean %v:\n%s", rep.Clean(), all)
			}
		})
	}
}

func TestCardAnswerIsBehindTheSwitch(t *testing.T) {
	w := caNew(t)
	w.caAsk("101")
	found := w.suFind()
	p, err := ceremony.MakeCardAnswerPlan(found, w.env(""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wanted.SetCardBornKeys(false))
	if _, err := ceremony.ReadPlanOut(p.JSON); err == nil {
		t.Error("the plan is read with the switch off")
	}
	if found, err := w.find(); err == nil && found.AnswersCardSecrets() {
		t.Error("an answer is planned with the switch off")
	}
}

func TestCardAnswerThroughTheCommand(t *testing.T) {
	w := caNew(t)
	w.caAsk("101")
	for args, says := range map[string]string{"--passphrase-fd 0 --confirm x": "leave --passphrase-fd out", "": "standard input is not a terminal"} {
		out := w.cli("", append([]string{"apply"}, strings.Fields(args)...)...)
		if out.code != cli.ExitUsage || !strings.Contains(out.stderr, says) {
			t.Errorf("apply %s: %d %s", args, out.code, out.stderr)
		}
	}
	w.now = w.now.Add(time.Hour)
	out := w.cli("", "apply", "--plan-only")
	if out.code != cli.ExitOK || !strings.Contains(out.stderr+out.stdout, "answers the request for card secrets") {
		t.Errorf("plan-only: %d %s %s", out.code, out.stdout, out.stderr)
	}
	if rep, err := history.Check(context.Background(), w.fs()); err != nil || !rep.Clean() {
		t.Errorf("check: %v", err)
	}
}
