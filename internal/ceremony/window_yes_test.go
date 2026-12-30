//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/window/question"
	"ritueel.id/ritueel/internal/window/yes"
)

// The yes in the window (record 0018, rules 7 and 8; record 0029). The names of this file start with wy.

// wyWindow is a person at the window. Without anything set the person says yes.
type wyWindow struct {
	asked  []ceremony.WindowQuestion
	signed []bool // which of the two questions was asked
	// meanwhile happens while the page is open.
	meanwhile func()
	byEmail   bool
	digest    string // instead of the digest that was shown
	err       error
	again     bool // reads the plan again before the answer, as the page does
}

func (w *wyWindow) Sign(ctx context.Context, q ceremony.WindowQuestion) (ceremony.WindowAnswer, error) {
	return w.answer(ctx, q, true)
}

func (w *wyWindow) Begin(ctx context.Context, q ceremony.WindowQuestion) (ceremony.WindowAnswer, error) {
	return w.answer(ctx, q, false)
}

func (w *wyWindow) answer(ctx context.Context, q ceremony.WindowQuestion, signs bool) (ceremony.WindowAnswer, error) {
	w.asked, w.signed = append(w.asked, q), append(w.signed, signs)
	if w.meanwhile != nil {
		w.meanwhile()
	}
	if w.err != nil {
		return ceremony.WindowAnswer{}, w.err
	}
	a := ceremony.WindowAnswer{Digest: q.Digest, ByEmail: w.byEmail}
	if w.digest != "" {
		a.Digest = w.digest
	}
	if w.again {
		if _, err := q.Again(ctx); err != nil {
			return ceremony.WindowAnswer{}, err
		}
	}
	return a, nil
}

func TestAYesInTheWindowRunsThePlanAndTheRecordSaysHow(t *testing.T) {
	for word, byEmail := range map[string]bool{"name": false, "email": true} {
		for _, saved := range []bool{false, true} {
			r, w := rtNew(t), &wyWindow{byEmail: byEmail, again: true}
			var in ceremony.RunIn
			if saved {
				in = r.savedIn(r.savePlan(), ceremony.Confirm{Window: w})
			} else {
				p, f := r.plan()
				in = r.in(p, f, ceremony.Confirm{Window: w})
			}
			p := in.Plan
			if _, err := ceremony.Run(context.Background(), in); err != nil {
				t.Fatalf("%s, saved %v: %v", word, saved, err)
			}
			if len(w.asked) != 1 || !w.signed[0] {
				t.Fatalf("asked %d times, %v", len(w.asked), w.signed)
			}
			q := w.asked[0]
			if q.Name != "Example" || q.Email != "release@example.org" || q.Digest != p.SHA256 || q.Signatures != len(p.Signatures) || q.Button != "" {
				t.Errorf("the question is %+v", q)
			}
			if !slices.Equal(q.Words, p.Words()) {
				t.Errorf("the window shows %q, and a terminal %q", q.Words, p.Words())
			}
			rec, b := r.record(p.Name)
			if rec.Version != 2 || rec.Confirmation == nil || rec.Confirmation.By != word || rec.Confirmation.At == "" {
				t.Errorf("%s: the record has version %d and %+v", word, rec.Version, rec.Confirmation)
			}
			if !bytes.Contains(b, []byte(`"version":2,`)) {
				t.Errorf("the record is %s", b)
			}
			if reasons := pfHistoryReasons(t, r.bundleDir); len(reasons) != 0 {
				t.Errorf("check history says %v", reasons)
			}
			if tr := r.transcript(p.Name); !strings.Contains(tr, "in the window") || strings.Contains(tr, "type the first") {
				t.Errorf("the transcript is %q", tr)
			}
		}
	}
}

func TestAYesOnTheCommandLineKeepsVersionOneOfTheRecord(t *testing.T) {
	r := rtNew(t)
	_, p := r.mustDirect()
	rec, b := r.record(p.Name)
	if rec.Version != 1 || rec.Confirmation.By != "flag" || !bytes.Contains(b, []byte(`"version":1,`)) {
		t.Errorf("the record is %s", b)
	}
}

func TestWhatIsNoYesInTheWindowStartsNothing(t *testing.T) {
	for name, w := range map[string]*wyWindow{
		"no":                    {err: ceremony.ErrNotConfirmed},
		"another digest":        {digest: strings.Repeat("0", 64)},
		"the first eight of it": {digest: "00000000"},
	} {
		t.Run(name, func(t *testing.T) {
			r := rtNew(t)
			p, f := r.plan()
			rtUntouched(t, r, p, f, ceremony.Confirm{Window: w})
			if len(w.asked) != 1 {
				t.Errorf("asked %d times", len(w.asked))
			}
		})
	}
}

// wyRefused runs in, which must end with an error of the kind and change nothing but what the test itself changed.
func wyRefused(t *testing.T, r *rt, in ceremony.RunIn, w *wyWindow, kind string) error {
	t.Helper()
	var before map[string]string
	keys, change := r.keyTree(), w.meanwhile
	w.meanwhile = func() {
		if change != nil {
			change()
		}
		before = r.tree()
	}
	done, err := ceremony.Run(context.Background(), in)
	if done != nil || rtKind(err) != kind {
		t.Fatalf("Run = %v, %v; want %s", done, err, kind)
	}
	if len(w.asked) > 0 {
		sameTree(t, "after the refusal", before, r.tree())
	}
	sameTree(t, "the key directory after the refusal", keys, r.keyTree())
	return err
}

func TestAWindowThatCannotAskIsAFailureAndNotANo(t *testing.T) {
	fault := errors.New("the browser is gone")
	r, w := rtNew(t), &wyWindow{err: fault}
	p, f := r.plan()
	if err := wyRefused(t, r, r.in(p, f, ceremony.Confirm{Window: w}), w, "failure"); !errors.Is(err, fault) || !strings.Contains(err.Error(), "nothing was written") {
		t.Errorf("err = %v", err)
	}
	_ = wyRefused(t, r, r.in(p, f, ceremony.Confirm{Window: (*wyWindow)(nil)}), &wyWindow{}, "failure")

	both := &wyWindow{}
	_ = wyRefused(t, r, r.in(p, f, ceremony.Confirm{Window: both, Flag: true, Digest: p.SHA256}), both, "failure")
	if len(both.asked) != 0 {
		t.Error("the window was asked beside --confirm")
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := &wyWindow{meanwhile: cancel}
	if _, err := ceremony.Run(ctx, r.in(p, f, ceremony.Confirm{Window: stopped})); !errors.Is(err, context.Canceled) {
		t.Errorf("a run that was stopped: %v", err)
	}
	if _, ok := r.tree()["history"]; ok {
		t.Error("history/ was made")
	}
}

// A yes covers what was shown. Whatever changes between the page and the yes starts nothing, also when the window itself
// does not read the plan again.
func TestAYesForSomethingThatWasNotShownStartsNothing(t *testing.T) {
	for name, c := range map[string]struct {
		saved  bool
		path   string // under the bundle; %s is the ceremony
		remove bool
	}{
		"the plan":                      {saved: true, path: "history/%s/plan.json"},
		"a copy of a wanted file":       {saved: true, path: "history/%s/wanted/ritueel.yaml"},
		"a wanted file of a saved plan": {saved: true, path: "want/roots/x509.yaml"},
		"the settings":                  {path: "ritueel.yaml"},
		"a wanted file":                 {path: "want/roots/x509.yaml"},
		"a wanted file that is new":     {path: "want/delegations/more.yaml"},
		"a wanted file that is gone":    {path: "want/roots/x509.yaml", remove: true},
		"a ceremony that began":         {path: "history/20261120T095959Z-apply/attempt.json"},
		"a trust set":                   {path: "trust/1-00000000/root-list.json"},
		"a request":                     {path: "requests/ci/ci.proof.json"},
		"a sealed file":                 {path: "sealed/day-1.age"},
	} {
		for _, again := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				r, w := rtNew(t), &wyWindow{again: again}
				var in ceremony.RunIn
				if c.saved {
					in = r.savedIn(r.savePlan(), ceremony.Confirm{Window: w})
				} else {
					p, f := r.plan()
					in = r.in(p, f, ceremony.Confirm{Window: w})
				}
				path := strings.ReplaceAll(c.path, "%s", in.Plan.Name)
				w.meanwhile = func() { wyChange(t, filepath.Join(r.bundleDir, filepath.FromSlash(path)), c.remove) }
				err := wyRefused(t, r, in, w, "refused")
				if got := refusedReasons(err); !slices.Equal(got, []string{"bundle-changed"}) {
					t.Errorf("reasons = %v", got)
				}
				if !strings.Contains(err.Error(), "changed after the plan was shown") || !strings.Contains(err.Error(), "nothing was written") {
					t.Errorf("the words are %q", err)
				}
			})
		}
	}
}

// wyChange adds a byte to the file, makes it, or removes it.
func wyChange(t *testing.T, path string, remove bool) {
	t.Helper()
	if remove {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// What the plan was made from must still stand when the page opens, so that a person is not asked for nothing.
func TestAPlanThatIsOldBeforeThePageOpensIsNotAskedFor(t *testing.T) {
	r, w := rtNew(t), &wyWindow{}
	p, f := r.plan()
	wyChange(t, filepath.Join(r.bundleDir, "want", "roots", "x509.yaml"), false)
	before := r.tree()
	_, err := ceremony.Run(context.Background(), r.in(p, f, ceremony.Confirm{Window: w}))
	if len(w.asked) != 0 || !slices.Equal(refusedReasons(err), []string{"bundle-changed"}) {
		t.Errorf("asked %d times, %v", len(w.asked), err)
	}
	sameTree(t, "after the refusal", before, r.tree())
}

// A change that is taken back before the answer was still seen by the page.
func TestAChangeThatThePageSawIsNotForgotten(t *testing.T) {
	r, w := rtNew(t), &wyWindow{}
	p, f := r.plan()
	path := filepath.Join(r.bundleDir, "ritueel.yaml")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	w.meanwhile = func() {
		wyChange(t, path, false)
		if _, err := w.asked[0].Again(context.Background()); err == nil {
			t.Error("the plan reads well after a change")
		}
		if err := os.WriteFile(path, good, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_ = wyRefused(t, r, r.in(p, f, ceremony.Confirm{Window: w}), w, "refused")
}

func TestAnAdoptionTakesTheTypedNameOfThePerson(t *testing.T) {
	s, w := arNew(t, false), &wyWindow{}
	in := s.in(false)
	in.Confirm = ceremony.Confirm{Window: w}
	p, err := ceremony.PrepareAdoption(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	if len(w.asked) != 1 || !w.signed[0] || w.asked[0].Name != "Quokka Tester" || w.asked[0].Email != "quokka@example.org" {
		t.Errorf("asked %+v", w.asked)
	}
	if p.Confirmed != in.Plan.SHA256 {
		t.Errorf("the make step gets %q, want the whole digest", p.Confirmed)
	}
}

func TestAStepThatSignsNothingTakesTheButtonAndSoDoesItsClose(t *testing.T) {
	w, page := suWorld(t), &wyWindow{}
	h, person := suNewCard(openpgpcardtest.Options{}), suPerson()
	run := func() (*ceremony.PlanOut, *ceremony.Done, error) {
		w.now = w.now.Add(time.Second)
		p, found := w.suPlan()
		w.ride = func(in *ceremony.RunIn) {
			in.OpenCard = h.open
			in.Setup = ceremony.SetupIn{Prompts: person}
			in.Confirm = ceremony.Confirm{Window: page}
		}
		done, err := w.run(p, found)
		return p, done, err
	}

	h.cut = func(command []byte) (bool, bool) { return command[1] == 0x24, false }
	p, _, err := run()
	if _, stopped := rtStopped(err); !stopped {
		t.Fatalf("the run did not stop: %v", err)
	}
	h.cut = nil
	closing := &wyWindow{}
	done, err := w.wyClose(p.Name, closing)
	if err != nil {
		t.Fatal(err)
	}
	if len(closing.asked) != 1 || closing.signed[0] || closing.asked[0].Digest != p.SHA256 || closing.asked[0].Button == "" ||
		!slices.ContainsFunc(closing.asked[0].Words, func(l string) bool { return strings.Contains(l, "closing the attempt of the ceremony") }) {
		t.Errorf("close asked %+v", closing.asked)
	}
	if rec := w.record(done.Ceremony); rec.Version != 2 || rec.Confirmation.By != "button" {
		t.Errorf("the closing record has version %d and %+v", rec.Version, rec.Confirmation)
	}
	w.clean("after the close")

	p, _, err = run()
	if err != nil {
		t.Fatal(err)
	}
	q := page.asked[len(page.asked)-1]
	if slices.Contains(page.signed, true) || q.Button == "" || q.Title == "" || q.Signatures != 0 ||
		!slices.Equal(q.Cards, []ceremony.WindowCard{{Name: suCardFile, Serial: suSerial}}) {
		t.Errorf("the set-up asked %+v", q)
	}
	if rec := w.record(p.Name); rec.Version != 2 || rec.Confirmation.By != "button" {
		t.Errorf("the record has version %d and %+v", rec.Version, rec.Confirmation)
	}
	w.clean("after the set-up")
	w.state() // the reader of a personal bundle takes both records
}

// wyClose closes the stopped ceremony with a yes in the window.
func (w *cgW) wyClose(name string, page *wyWindow) (*ceremony.CloseDone, error) {
	w.t.Helper()
	wr, err := fsx.Open(w.dir())
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = wr.Close() }()
	w.now = w.now.Add(time.Second)
	return ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: wr, Env: ceremony.Env{Now: func() time.Time { return w.now }, Out: ceremony.NewConsole(io.Discard, io.Discard)},
		Ceremony: name, Reason: "the run stopped", Confirm: ceremony.Confirm{Window: page},
	})
}

func TestACloseThatWasNotShownWritesNothing(t *testing.T) {
	w := suWorld(t)
	h := suNewCard(openpgpcardtest.Options{})
	h.cut = func(command []byte) (bool, bool) { return command[1] == 0x24, false }
	p, _, err := w.suRun(h, suPerson())
	if _, stopped := rtStopped(err); !stopped {
		t.Fatalf("the run did not stop: %v", err)
	}
	no := &wyWindow{err: ceremony.ErrNotConfirmed}
	if _, err := w.wyClose(p.Name, no); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Errorf("a no: %v", err)
	}
	changed := &wyWindow{meanwhile: func() { w.write("history/"+p.Name+"/births.jsonl", "x") }}
	if _, err := w.wyClose(p.Name, changed); !slices.Equal(refusedReasons(err), []string{"bundle-changed"}) {
		t.Errorf("a journal that changed: %v", err)
	}
	if got := w.suClosings(); len(got) != 0 {
		t.Errorf("a closing record stands: %v", got)
	}
}

// wyDesk loads each page of the real desk and answers it.
type wyDesk struct {
	desk   *question.Desk
	page   string
	answer string
}

func (d *wyDesk) Safe(context.Context) error { return nil }
func (d *wyDesk) Leave()                     {}

func (d *wyDesk) Show(context.Context) error {
	f, ok := d.desk.Get("/")
	if !ok {
		return errors.New("no page")
	}
	d.page = string(f.Body)
	_, rest, _ := strings.Cut(d.page, `data-number="`)
	number, _, _ := strings.Cut(rest, `"`)
	go d.desk.Message(question.Origin, []byte(number+" "+d.answer))
	return nil
}

// The whole way: the question page, the engine and the record.
func TestTheNameTypedOnTheQuestionPageRunsACeremony(t *testing.T) {
	d := &wyDesk{answer: "yes " + hex.EncodeToString([]byte("Example"))}
	desk, err := question.NewDesk(d)
	if errors.Is(err, harden.ErrUnsupported) {
		t.Skip("this system has no locked memory for a secret")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer desk.Close()
	d.desk = desk
	r := rtNew(t)
	p, f := r.plan()
	if _, err := ceremony.Run(context.Background(), r.in(p, f, ceremony.Confirm{Window: yes.In(desk)})); err != nil {
		t.Fatal(err)
	}
	if rec, _ := r.record(p.Name); rec.Version != 2 || rec.Confirmation.By != "name" {
		t.Errorf("the record has version %d and %+v", rec.Version, rec.Confirmation)
	}
	if !strings.Contains(d.page, p.SHA256) {
		t.Error("the page does not show the digest")
	}

	d.answer = "no"
	r = rtNew(t)
	p, f = r.plan()
	rtUntouched(t, r, p, f, ceremony.Confirm{Window: yes.In(desk)})
}

// Every plan that signs asks for a typed name, and a plan of a kind that the window has no words for does too.
func TestOnlyTheFourKindsThatSignNothingHaveAButton(t *testing.T) {
	button := func(p files.Plan) bool { return ceremony.StepButton(&ceremony.PlanOut{Plan: &p}) != "" }
	for name, p := range map[string]files.Plan{
		"set-up": {CardSetup: &files.CardSetup{Card: "day"}}, "load": {CardLoad: &files.CardLoad{Card: "day"}},
		"adoption of a card": {CardAdoption: &files.CardAdoptionPlan{Card: "root-a"}},
		"answer":             {CardSecretsAnswer: &files.CardSecretsAnswerPlan{Card: "root-a"}},
	} {
		if !button(p) {
			t.Errorf("%s has no button", name)
		}
		p.Signatures = []any{"one"}
		if button(p) {
			t.Errorf("%s has a button beside a signature", name)
		}
	}
	for name, p := range map[string]files.Plan{
		"empty": {}, "main keys": {MainKeyBirth: &files.MainKeyBirthPlan{}}, "company": {CompanyBirth: &files.CompanyBirthPlan{}},
		"encryption key": {EncryptionKey: &files.EncryptionKey{}}, "renewal": {Renewal: &files.RenewalPlan{}},
		"lost card": {CardRevocation: &files.CardRevocationPlan{}},
	} {
		if button(p) {
			t.Errorf("%s has a button", name)
		}
	}
}
