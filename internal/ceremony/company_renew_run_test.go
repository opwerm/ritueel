//go:build linux || darwin

package ceremony_test

import (
	"context"
	"crypto"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/rootcard"
)

// The tests of the yearly renewal of a company's root: the whole way on the simulated cards, after a real birth. The names start with cw.

type cwW struct {
	*crunW
	// born is the day of the birth; the root list ends 13 months later.
	born time.Time
	// pin is what the person types for the PIN of a card, by serial, and asked the serials that were asked.
	pin   map[string]string
	asked []string
	// noTouch is the number of the signature whose touch nobody gives, 0 for none; opens the cards that were opened.
	noTouch, touch int
	opens          []string
	// allow are the names of --allow-missing of every renewal that is planned.
	allow []string
}

func cwBorn(t *testing.T) *cwW {
	t.Helper()
	w := &cwW{crunW: crunNew(t, ckOptions{both: true}), born: aoClock, pin: map[string]string{"101": cpPINA, "202": cpPINB}}
	if _, err := w.run(aoClock, nil); err != nil {
		t.Fatal(err)
	}
	return w
}

// PIN is [ceremony.RootSignerPrompts].
func (w *cwW) PIN(_ context.Context, _, serial string) ([]byte, error) {
	w.asked = append(w.asked, serial)
	return []byte(w.pin[serial]), nil
}

type cwCard struct {
	*rootcard.Card
	w      *cwW
	serial string
}

func (c cwCard) Signer(ctx context.Context, spki []byte, touch func()) (crypto.Signer, error) {
	return c.Card.Signer(ctx, spki, func() {
		touch()
		c.w.touch++
		if c.w.touch == c.w.noTouch {
			c.w.cards[c.serial].NoTouch()
		}
	})
}

func (w *cwW) open(_ context.Context, serial uint32, _ int, purpose string) (ceremony.RootSignCard, error) {
	s := strconv.FormatUint(uint64(serial), 10)
	w.opens = append(w.opens, s+" "+purpose)
	if !w.plugged[s] {
		return nil, rootcard.ErrNoCard
	}
	o := w.cards[s].Options(rootcard.JobSign)
	o.Purpose = purpose
	c, err := rootcard.Open(context.Background(), o)
	if err != nil {
		return nil, err
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return cwCard{Card: c, w: w, serial: s}, nil
}

func cwEnv(now time.Time) ceremony.Env {
	env := aoClockEnv()
	env.Now = func() time.Time { return now }
	return env
}

func (w *cwW) find(now time.Time, with, reason string) (*ceremony.Found, error) {
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.dir), Now: cwEnv(now).Now, With: with, Reason: reason, WithoutRequest: w.allow})
}

func (w *cwW) plan(now time.Time, with, reason string) (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found, err := w.find(now, with, reason)
	if err != nil {
		w.t.Fatal(err)
	}
	if !found.RenewsCompany() {
		w.t.Fatalf("no renewal is due: %v", found.Notes)
	}
	plan, err := ceremony.MakeCompanyRenewalPlan(context.Background(), found, cwEnv(now))
	if err != nil {
		w.t.Fatal(err)
	}
	return plan, found
}

// renew is a direct apply at the time now.
func (w *cwW) renew(now time.Time, with, reason string) (*ceremony.Done, error) {
	w.t.Helper()
	return w.renewOn(now, with, reason, nil)
}

// renewOn is [cwW.renew] with fsys in the place of the bundle of the run.
func (w *cwW) renewOn(now time.Time, with, reason string, fsys func(fsx.FS) fsx.FS) (*ceremony.Done, error) {
	w.t.Helper()
	plan, found := w.plan(now, with, reason)
	w.console.Reset()
	w.stdout.Reset()
	w.touch, w.asked, w.opens = 0, nil, nil
	bundle := pfOpen(w.t, w.dir)
	if fsys != nil {
		bundle = fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	w.t.Cleanup(func() { _ = writer.Close() })
	env := cwEnv(now)
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	return ceremony.Run(context.Background(), ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: found.Wanted, BundleDir: w.dir,
		Confirm:        ceremony.Confirm{Flag: true, Digest: plan.SHA256},
		CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}})
}

func (w *cwW) clean(records int) {
	w.t.Helper()
	rep, err := history.Check(context.Background(), pfOpen(w.t, w.dir))
	if err != nil {
		w.t.Fatal(err)
	}
	if !rep.Clean() || rep.Records != records {
		w.t.Errorf("the history: %d records, %v", rep.Records, rep.Findings)
	}
}

func (w *cwW) files() []string {
	return crunNames(w.t, w.dir, "history", "roots", "trust", "recovery", "sealed")
}

func TestCwTheRenewalIsDueFourMonthsBeforeTheFirstEnd(t *testing.T) {
	w := cwBorn(t)
	due := w.born.AddDate(0, 9, 0)
	found, err := w.find(due.Add(-time.Second), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if found.RenewsCompany() || !found.Nothing() || !strings.Contains(strings.Join(found.Notes, "\n"), "the card of the year is root-a (key A)") {
		t.Errorf("a second before: %v %v", found.RenewsCompany(), found.Notes)
	}
	var usage *ceremony.UsageError
	if _, err := w.find(due.Add(-time.Second), "root-b", "why"); !errors.As(err, &usage) {
		t.Errorf("--with when nothing is due: %v", err)
	}
	before := w.files()
	plan, found := w.plan(due, "", "")
	words := strings.Join(plan.Words(), "\n")
	for _, want := range []string{"on the root card root-a, serial 101", "the other root card is not needed", "signatures: 3, each with one touch"} {
		if !strings.Contains(words, want) {
			t.Errorf("the words lack %q:\n%s", want, words)
		}
	}
	again, err := ceremony.ReadPlanOut(plan.JSON)
	if err != nil || again.SHA256 != plan.SHA256 || !again.RenewsCompany() || again.Renews() || !again.SignsOnRootCard() {
		t.Errorf("the reader: %v", err)
	}
	if len(found.Applies) != 2 || !slices.Equal(before, w.files()) {
		t.Errorf("a plan changes nothing: %v", found.Applies)
	}
	// long after the end of the list the renewal is still the way
	late, err := w.find(w.born.AddDate(0, 14, 0), "", "")
	if err != nil || !late.RenewsCompany() || !strings.Contains(strings.Join(late.Notes, "\n"), "the root list ended on") {
		t.Errorf("after the list ended: %v %v", err, late.Notes)
	}
}

func TestCwAnotherCardNeedsAReason(t *testing.T) {
	w := cwBorn(t)
	now := w.born.AddDate(0, 10, 0)
	for _, x := range []struct{ with, reason, want string }{
		{"root-b", "", "say why with --reason"},
		{"root-a", "why", "leave --reason out"},
		{"root-c", "why", "--with names the card file"},
	} {
		var usage *ceremony.UsageError
		if _, err := w.find(now, x.with, x.reason); !errors.As(err, &usage) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%+v: %v", x, err)
		}
	}
	plan, _ := w.plan(now, "root-b", "root-a is at the other place")
	words := strings.Join(plan.Words(), "\n")
	if !strings.Contains(words, "on the root card root-b, serial 202") || !strings.Contains(words, "root-a is at the other place") {
		t.Errorf("%s", words)
	}
	if _, err := w.renew(now, "root-b", "root-a is at the other place"); err != nil {
		t.Fatal(err)
	}
	w.clean(2)
}

func TestCwTheWantedFilesMustStillAskForTheSameCompany(t *testing.T) {
	w := cwBorn(t)
	name := filepath.Join(w.dir, "ritueel.yaml")
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]string{{"name: Example", "name: Another"}, {"release@example.org", "other@example.org"}} {
		if err := os.WriteFile(name, []byte(strings.Replace(string(data), x[0], x[1], 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := w.find(w.born.AddDate(0, 10, 0), "", "")
		if !errors.Is(err, ceremony.ErrNotFirst) || !strings.Contains(err.Error(), "a renewal is due") {
			t.Errorf("%v: %v", x, err)
		}
		_, err = w.find(w.born.AddDate(0, 1, 0), "", "")
		if !errors.Is(err, ceremony.ErrNotFirst) || strings.Contains(err.Error(), "a renewal is due") {
			t.Errorf("%v, nothing due: %v", x, err)
		}
	}
}

func TestCwTheCardsTakeTurns(t *testing.T) {
	w := cwBorn(t)
	before := w.files()
	root, err := os.ReadFile(filepath.Join(w.dir, "roots", "B", files.RootJSONFile))
	if err != nil {
		t.Fatal(err)
	}
	at := w.born
	for i, serial := range []string{"101", "202", "101", "202"} {
		at = at.AddDate(0, 10, 0)
		done, err := w.renew(at, "", "")
		if err != nil {
			t.Fatalf("renewal %d: %v", i+1, err)
		}
		if !slices.Equal(w.asked, []string{serial}) || w.touch != 3 || done.Records != i+2 || done.TrustSequence != int64(i+2) {
			t.Errorf("renewal %d: asked %v, %d touches, %d records, set %d", i+1, w.asked, w.touch, done.Records, done.TrustSequence)
		}
		for _, o := range w.opens {
			if !strings.HasPrefix(o, serial+" ") {
				t.Errorf("renewal %d opened %s", i+1, o)
			}
		}
		out := w.console.String()
		for _, want := range []string{"touch 1 of 3: touch the root card", "touch 3 of 3: ", "publish " + done.TrustSet + "/ca-bundle.pem", "before the old one ends"} {
			if !strings.Contains(out, want) {
				t.Errorf("renewal %d: no %q in\n%s", i+1, want, out)
			}
		}
		if w.stdout.String() != done.EndLine+"\n" {
			t.Errorf("renewal %d: standard output %q", i+1, w.stdout.String())
		}
		w.clean(i + 2)
	}
	after, err := os.ReadFile(filepath.Join(w.dir, "roots", "B", files.RootJSONFile))
	if err != nil || string(after) != string(root) {
		t.Errorf("roots/B changed: %v", err)
	}
	for _, name := range before {
		if !slices.Contains(w.files(), name) {
			t.Errorf("%s is gone", name)
		}
	}
}

func TestCwASavedPlanRunsAndIsUsedOnce(t *testing.T) {
	w := cwBorn(t)
	now := w.born.AddDate(0, 10, 0)
	plan, found := w.plan(now, "", "")
	dir := filepath.Join(w.dir, "history", plan.Name)
	writer := &fsx.Writer{FS: pfOpen(t, w.dir)}
	folder, err := ceremony.NewFolder(writer, plan.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := folder.WritePlan(plan.JSON, found.Wanted); err != nil {
		t.Fatal(err)
	}
	saved, err := ceremony.ReadSavedPlan(pfOpen(t, w.dir), "history/"+plan.Name+"/"+files.PlanFile)
	if err != nil {
		t.Fatal(err, dir)
	}
	env := cwEnv(now.Add(time.Hour))
	env.Out = ceremony.NewConsole(&w.console, io.Discard)
	in := ceremony.RunIn{Writer: &fsx.Writer{FS: pfOpen(t, w.dir)}, Env: env, Plan: saved, Saved: true, BundleDir: w.dir,
		Confirm:        ceremony.Confirm{Flag: true, Digest: saved.SHA256},
		CompanyRenewal: ceremony.CompanyRenewalRunIn{Prompts: w, Open: w.open}}
	if _, err := ceremony.Run(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	w.clean(2)
	in.Writer = &fsx.Writer{FS: pfOpen(t, w.dir)}
	if _, err := ceremony.Run(context.Background(), in); err == nil {
		t.Error("the plan ran a second time")
	}
}

func TestCwAStopAtEachTouchIsClosedAndRunAgain(t *testing.T) {
	for n := 1; n <= 3; n++ {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			w := cwBorn(t)
			now := w.born.AddDate(0, 10, 0)
			w.noTouch = n
			_, err := w.renew(now, "", "")
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCompanySign || !stop.Attempt {
				t.Fatalf("%v", err)
			}
			for _, want := range []string{"the renewal makes no key", strconv.Itoa(n-1) + " of 3 signatures", "no file of a trust set was written", "ritueel close " + stop.Ceremony} {
				if !strings.Contains(stop.Msg, want) {
					t.Errorf("no %q in %s", want, stop.Msg)
				}
			}
			if _, err := w.find(now.Add(time.Minute), "", ""); err == nil {
				t.Error("an apply over an open attempt")
			}
			digest := w.attemptPlan(stop.Ceremony)
			writer, err := fsx.Open(w.dir)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ceremony.Close(context.Background(), ceremony.CloseIn{
				Writer: writer, Env: ceremony.Env{Now: cwEnv(now.Add(2 * time.Minute)).Now, Out: ceremony.NewConsole(&w.console, io.Discard)},
				Ceremony: stop.Ceremony, Reason: "nobody touched", Confirm: ceremony.Confirm{Flag: true, Digest: digest},
			})
			_ = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			w.clean(2)
			w.noTouch = 0
			w.cards["101"].Touch()
			done, err := w.renew(now.Add(time.Hour), "", "")
			if err != nil {
				t.Fatal(err)
			}
			if w.touch != 3 || done.Records != 3 || done.TrustSequence != 2 {
				t.Errorf("%d touches, %d records, set %d", w.touch, done.Records, done.TrustSequence)
			}
			w.clean(3)
		})
	}
}

func (w *cwW) attemptPlan(name string) string {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, "history", name, files.PlanFile))
	if err != nil {
		w.t.Fatal(err)
	}
	return files.Digest(data)
}

// A stop after the set was written: close lists its four files, and its number is not used again.
func TestCwAStopAtTheRecordLeavesASetThatIsNotTrust(t *testing.T) {
	w := cwBorn(t)
	now := w.born.AddDate(0, 10, 0)
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	probe := cwBorn(t)
	if _, err := probe.renewOn(now, "", "", func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, "record.json") })
	st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
	_, err := w.renewOn(now, "", "", func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
	var stop *ceremony.StoppedError
	if at < 0 || !errors.As(err, &stop) || stop.Step != ceremony.StepRecord || !strings.Contains(stop.Msg, "no record names it") {
		t.Fatalf("%v\n%q", err, writes)
	}
	digest := w.attemptPlan(stop.Ceremony)
	writer, err := fsx.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	w.console.Reset()
	_, err = ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: writer, Env: ceremony.Env{Now: cwEnv(now.Add(time.Minute)).Now, Out: ceremony.NewConsole(&w.console, io.Discard)},
		Ceremony: stop.Ceremony, Reason: "the disk was gone", Confirm: ceremony.Confirm{Flag: true, Digest: digest},
	})
	_ = writer.Close()
	if err != nil {
		t.Fatal(err)
	}
	words := w.console.String()
	for _, want := range []string{"left the trust set trust/2-", "root-list.jws", "keyring.gpg", "none of its files is to be published", "it made no key"} {
		if !strings.Contains(words, want) {
			t.Errorf("no %q in\n%s", want, words)
		}
	}
	w.clean(2)
	done, err := w.renew(now.Add(time.Hour), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if done.TrustSequence != 3 {
		t.Errorf("set %d, want 3: the number 2 is dead", done.TrustSequence)
	}
	w.clean(3)
}

func TestCwARefusalBeforeTheAttemptWritesNothing(t *testing.T) {
	now := aoClock.AddDate(0, 10, 0)
	for name, x := range map[string]struct {
		set    func(w *cwW)
		reason string
		asked  int
	}{
		"the card of the year is not there": {func(w *cwW) { delete(w.plugged, "101") }, ceremony.ReasonCardUnknown, 0},
		"a wrong PIN":                       {func(w *cwW) { w.pin["101"] = cpPINB }, ceremony.ReasonWrongPIN, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := cwBorn(t)
			before := w.files()
			x.set(w)
			_, err := w.renew(now, "", "")
			var refusal *ceremony.RefusedError
			var backend *ceremony.BackendError
			var reasons []string
			switch {
			case errors.As(err, &refusal):
				reasons = refusal.Reasons
			case errors.As(err, &backend):
				reasons = backend.Reasons
			}
			if !slices.Equal(reasons, []string{x.reason}) || len(w.asked) != x.asked || w.touch != 0 {
				t.Errorf("%v, asked %v, %d touches", err, w.asked, w.touch)
			}
			if !slices.Equal(before, w.files()) {
				t.Errorf("files changed: %v", w.files())
			}
			if x.reason != ceremony.ReasonWrongPIN {
				return
			}
			// two tries are left: the PIN is not asked for again
			w.pin["101"] = cpPINA
			_, err = w.renew(now.Add(time.Minute), "", "")
			if !errors.As(err, &backend) || !slices.Equal(backend.Reasons, []string{ceremony.ReasonPINTriesLow}) || len(w.asked) != 0 {
				t.Errorf("with two tries: %v, asked %v", err, w.asked)
			}
		})
	}
}

// Every write of a run fails once. Whatever stands then, the words say what to do and are right: a close settles an attempt that stands, a record that
// stands needs none, and the next apply renews.
func TestCwEveryWriteThatFailsIsLeftForTheNextRun(t *testing.T) {
	w := cwBorn(t)
	now, born := w.born.AddDate(0, 10, 0), w.dir
	gone := errors.New("test: the disk is gone")
	// the birth is made once: a renewal changes no card, and each run has its own copy of the bundle
	fresh := func(t *testing.T) {
		w.t, w.dir = t, t.TempDir()
		if err := os.CopyFS(w.dir, os.DirFS(born)); err != nil {
			t.Fatal(err)
		}
	}
	defer func(old *testing.T) { w.t = old }(w.t)
	fresh(t)
	dry := &qsFSState{kind: "write", err: gone}
	if _, err := w.renewOn(now, "", "", func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	seen := map[string]int{}
	for i, op := range writes {
		t.Run(strconv.Itoa(i+1), func(t *testing.T) {
			fresh(t)
			st := &qsFSState{kind: "write", at: i + 1, err: gone}
			_, err := w.renewOn(now, "", "", func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
			if err == nil {
				t.Fatalf("%s failed and the run did not say so", op)
			}
			records, at := 1, now.Add(time.Minute)
			var stop *ceremony.StoppedError
			if errors.As(err, &stop) {
				name := filepath.Join(w.dir, "history", stop.Ceremony)
				_, noAttempt := os.Stat(filepath.Join(name, files.AttemptFile))
				_, noRecord := os.Stat(filepath.Join(name, files.RecordFile))
				if strings.Contains(stop.Msg, "nothing was written") {
					t.Errorf("%s: a run that wrote its attempt says %s", op, stop.Msg)
				}
				word := "close the attempt with ritueel close"
				switch {
				case noRecord == nil:
					word = "the record stands"
				case noAttempt != nil:
					word = "no attempt was "
				}
				seen[word]++
				if !strings.Contains(stop.Msg, word) || stop.Attempt != (noAttempt == nil && noRecord != nil) {
					t.Errorf("%s: no %q (attempt %v) in %s", op, word, stop.Attempt, stop.Msg)
				}
				if noRecord == nil {
					// the ceremony has ended, and the next one is due in the year after
					w.clean(2)
					return
				}
				if noAttempt == nil {
					writer, err := fsx.Open(w.dir)
					if err != nil {
						t.Fatal(err)
					}
					_, err = ceremony.Close(context.Background(), ceremony.CloseIn{
						Writer: writer, Env: ceremony.Env{Now: cwEnv(at).Now, Out: ceremony.NewConsole(&w.console, io.Discard)},
						Ceremony: stop.Ceremony, Reason: "the disk was gone", Confirm: ceremony.Confirm{Flag: true, Digest: w.attemptPlan(stop.Ceremony)},
					})
					_ = writer.Close()
					if err != nil {
						t.Fatalf("%s: close: %v", op, err)
					}
					records++
				}
			}
			done, err := w.renew(now.Add(time.Hour), "", "")
			if err != nil {
				t.Fatalf("%s, then %v, then %v", op, stop, err)
			}
			if done.Records != records+1 {
				t.Errorf("%s: %d records, want %d", op, done.Records, records+1)
			}
			w.clean(records + 1)
		})
	}
	if len(seen) != 3 {
		t.Errorf("the stops of the sweep: %v", seen)
	}
}

// After the root list ended, the last words do not promise a time that has passed.
func TestCwTheLastWordsAfterTheListEnded(t *testing.T) {
	w := cwBorn(t)
	if _, err := w.renew(w.born.AddDate(0, 14, 0), "", ""); err != nil {
		t.Fatal(err)
	}
	out := w.console.String()
	if !strings.Contains(out, "the old list ended on") || strings.Contains(out, "before the old one ends") || !strings.Contains(out, "takes the new primary before its old end") {
		t.Errorf("%s", out)
	}
	w.clean(2)
}
