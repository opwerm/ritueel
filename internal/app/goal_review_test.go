//go:build linux

package app

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// What a review of the goals that replace and end keys found: each test fails without its repair.

// clockAt stops the sitting, sets the day and starts again.
func (r *rig) clockAt(now time.Time) {
	r.stop()
	r.mu.Lock()
	r.now = now
	r.mu.Unlock()
	r.start()
}

func (r *rig) settings() (string, []byte) {
	r.t.Helper()
	path := filepath.Join(r.bundle(), wanted.SettingsPath)
	data, err := os.ReadFile(path)
	if err != nil {
		r.t.Fatal(err)
	}
	return path, data
}

// atRunStep walks to the page of the run of the key, before anything was touched.
func (r *rig) atRunStep() {
	r.t.Helper()
	r.walk(func(v View) bool {
		if v.Goal == nil || !v.Goal.Open {
			return false
		}
		_, ok := v.Goal.Steps[v.Goal.At].(*TouchStep)
		return ok && (v.Goal.Now.Phase == PhaseCards || v.Goal.Now.Phase == PhaseReady)
	})
}

// A second replacement, after the first one ended, writes a ritueel.yaml that reads.
func TestASecondRootKeyReplacementWritesSettingsThatRead(t *testing.T) {
	t.Parallel()
	r, key := rootOnCards(t)
	r.rootCard("root-d", rootcardtest.Options{})
	// a card has another ID in every sitting
	second := func() string {
		return `{"goal":"replace","key":"` + key + `","card":"` + r.idOf("root-b") + `","place":"cards"}`
	}
	r.wish(r.replaceRoot(key))
	r.walk(r.over())
	if p := r.preview(second()); p.CanStart || !strings.Contains(p.Why, "End it first") {
		t.Fatalf("while a replacement is open: %+v", p)
	}
	r.clockAt(r.clock().AddDate(0, 6, 2))
	r.wish(r.endRoot(key))
	r.walk(r.over())
	if p := r.preview(second()); !p.CanStart {
		t.Fatalf("after the end: %+v", p)
	}
	r.wish(second())
	r.walk(r.over())
	r.clean()
	path, text := r.settings()
	if _, err := wanted.ParseSettings(path, text); err != nil {
		t.Fatalf("the settings do not read: %v\n%s", err, text)
	}
	if f := r.factsNow(); len(f.Company.Keys) != 3 || len(r.faults) > 0 {
		t.Fatalf("keys %+v; faults %v; said %q", f.Company.Keys, r.faults, r.person.said)
	}
}

// A run that was planned for one key does not end another one that has become due first: when the goal goes on after a
// stop, and also when the day passes while the page waits for the cards.
func TestTheRunNeverEndsAnotherRootKeyThanTheTitleSays(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]bool{"after a stop": true, "while the page waits": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			neverEndsAnother(t, stop)
		})
	}
}

func neverEndsAnother(t *testing.T, stop bool) {
	t.Helper()
	r, key := rootOnCards(t)
	t0 := r.clock()
	r.wish(r.replaceRoot(key))
	over := r.over()
	r.walk(func(v View) bool {
		if g := v.Goal; g != nil && g.Open && g.Steps[g.At].base().Kind == StepOverlapDay && g.Now.Phase == PhaseForm {
			day := t0.AddDate(0, 8, 0)
			_ = r.do(fmt.Sprintf(`{"do":"overlap-day","day":{"year":%d,"month":%d,"day":%d}}`, day.Year(), day.Month(), day.Day()))
		}
		return over(v)
	})
	// the second key gets a day of its own, written by hand as the command line has it
	path, text := r.settings()
	day := t0.AddDate(0, 3, 0).Format(time.DateOnly)
	text = []byte(strings.Replace(string(text), "card: root-b}", "card: root-b, retire_on: \""+day+"\", retire_reason: \"old card\"}", 1))
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	r.clockAt(t0.AddDate(0, 3, 2))
	endB := `{"goal":"end","key":"` + key + `","card":"` + r.idOf("root-b") + `"}`
	r.wish(endB)
	r.atRunStep()
	// now the first key is due too, and the engine takes it first
	if stop {
		r.clockAt(t0.AddDate(0, 8, 2))
	} else {
		r.mu.Lock()
		r.now = t0.AddDate(0, 8, 2)
		r.mu.Unlock()
	}
	r.mu.Lock()
	r.faults = nil // what the restart itself reported
	r.mu.Unlock()
	over = r.over()
	r.walk(func(v View) bool {
		return over(v) || len(r.faults) > 0 || strings.Contains(strings.Join(r.person.said, " "), "End that key")
	})
	if f := r.factsNow(); len(f.Company.Keys) != 3 {
		t.Fatalf("a key was ended: %+v; said %q", f.Company.Keys, r.person.said)
	}
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, "End that key, then this one.") || !strings.Contains(said, "end this plan first") {
		t.Errorf("it said %q", said)
	}
}

// With two keys due, the page that names none takes the one that is due first.
func TestEndChoosesTheRootKeyThatIsDueFirst(t *testing.T) {
	t.Parallel()
	r, key := rootOnCards(t)
	path, text := r.settings()
	day := r.clock().AddDate(0, 0, 3).Format(time.DateOnly)
	text = []byte(strings.Replace(string(text), "card: root-b}", "card: root-b, retire_on: \""+day+"\", retire_reason: \"old card\"}", 1))
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	r.wish(r.replaceRoot(key))
	r.walk(r.over())
	r.clockAt(r.clock().AddDate(0, 0, 5))
	if p := r.preview(`{"goal":"end","key":"` + key + `"}`); !p.CanStart || !strings.Contains(asJSON(t, p), "root-b") {
		t.Fatalf("the plan is %+v", p)
	}
}

// The lost card held a main key too: one new card takes both new keys, and after a stop the second copy of the files that
// can end the new root key is still made.
func TestOneNewCardTakesBothKeysAndBothCopiesAreMadeAfterAStop(t *testing.T) {
	t.Parallel()
	r := aKeyOnTwoRootCards(t)
	r.rootOnMyCards()
	r.walk(madeRoot)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	r.plug("root-b")
	rootDir := ""
	for _, d := range r.kept().Owners[0].Bundles {
		if f, err := readFacts(t.Context(), r.kept(), d); err == nil && f.Company != nil {
			rootDir = d
		}
	}
	r.walk(func(v View) bool {
		f, err := readFacts(t.Context(), r.kept(), rootDir)
		return v.Goal != nil && v.Goal.Open && err == nil && f.rootKey("root-c") != nil
	})
	r.stop()
	r.start()
	r.walk(r.over())
	r.clean()
	f, err := readFacts(t.Context(), r.kept(), rootDir)
	if err != nil {
		t.Fatal(err)
	}
	made := f.rootKey("root-c")
	if made == nil {
		t.Fatalf("no new root key: %+v; said %q", f.Company.Keys, r.person.said)
	}
	var copies []string
	for _, place := range r.places.folders {
		_ = filepath.WalkDir(place.Path, func(p string, _ fs.DirEntry, err error) error {
			if err == nil && strings.Contains(filepath.Base(p), made.Pin) && !slices.Contains(copies, place.Name) {
				copies = append(copies, place.Name)
			}
			return nil
		})
	}
	if len(copies) != 2 {
		t.Errorf("the files that end the new root key are in %q, not in two places", copies)
	}
}

// The labels of keys that ended are never given to another key.
func TestLabelsOfEndedRootKeysStayTaken(t *testing.T) {
	t.Parallel()
	r, key := rootOnCards(t)
	r.wish(r.replaceRoot(key))
	r.walk(r.over())
	r.clockAt(r.clock().AddDate(0, 6, 2))
	r.wish(r.endRoot(key))
	r.walk(r.over())
	f := r.factsNow()
	if len(f.Company.Retired) == 0 {
		t.Fatalf("no key has ended: %+v", f.Company)
	}
	ended := f.Company.Retired[0]
	if held := f.recorded(); held[ended.Label] != ended.Card {
		t.Errorf("the label %s of the ended key is free: %v", ended.Label, held)
	}
}

// strandedRevocation ends the brought-along key as stolen, and ends the program between the trust set and its record.
func strandedRevocation(t *testing.T) (*rig, string) {
	t.Helper()
	r := made(t)
	folder := r.keyFolderChoice()
	r.wish(r.broughtWish("stolen"))
	sets := len(r.glob("trust/*"))
	done := false
	stop := fsx.OnChange(func() {
		if !done && len(r.glob("trust/*")) > sets && len(r.glob("history/*-revoke/record.json")) == 0 {
			r.kill()
			done = true // after the kill: the walker takes it as the word that the program starts again
		}
	})
	defer stop()
	r.walkChoosingKeys(func(v View) bool { return done && r.crash.Load() == nil }, folder)
	return r, folder
}

// An end of the program between the files and their record is finished by the same goal. The tests that end the program
// hear every writer, so they do not run beside others.
func TestAnEndOfTheOldKeyBetweenTheFilesAndTheRecordIsFinished(t *testing.T) {
	r, folder := strandedRevocation(t)
	if f := r.factsNow(); f.Brought == nil {
		t.Fatalf("the facts: %+v", f)
	}
	// what the end of the program itself reported
	r.mu.Lock()
	r.faults = nil
	r.mu.Unlock()
	over := r.over()
	r.walkChoosingKeys(func(v View) bool { return over(v) || len(r.faults) > 0 }, folder)
	r.clean()
	if f := r.factsNow(); !f.Brought.Ended || len(r.glob("history/*-revoke/record.json")) != 1 {
		t.Fatalf("the old key: %+v; faults %v; said %q", f.Brought, r.faults, r.person.said)
	}
}

// strandAtTheNextSet ends the program once a new set of public files stands and no new record lists it, while the rig
// walks. It says whether that happened.
func (r *rig) strandAtTheNextSet() (happened func() bool) {
	r.t.Helper()
	sets, records := len(r.glob("trust/*")), len(r.glob("history/*/record.json"))
	done := false
	stop := fsx.OnChange(func() {
		if !done && len(r.glob("trust/*")) > sets && len(r.glob("history/*/record.json")) == records {
			r.kill()
			done = true // after the kill, as above
		}
	})
	r.t.Cleanup(stop)
	return func() bool { return done }
}

// The end of a main key on a lost root card is finished after the same end of the program.
func TestAnEndOfALostMainKeyBetweenTheFilesAndTheRecordIsFinished(t *testing.T) {
	r := made(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-b"))
	r.unplug("root-b")
	r.plug("root-a")
	happened := r.strandAtTheNextSet()
	r.walk(func(View) bool { return happened() && r.crash.Load() == nil })
	r.mu.Lock()
	r.faults = nil // what the end of the program itself reported
	r.mu.Unlock()
	over := r.over()
	r.walk(func(v View) bool { return over(v) || len(r.faults) > 0 })
	r.clean()
	if f := r.factsNow(); f.Ended["root-b"] == "" || f.Standby != "root-c" {
		t.Fatalf("ended %v, standby %s; faults %v; said %q", f.Ended, f.Standby, r.faults, r.person.said)
	}
}

// So is the end of a root key of a certificate root.
func TestAnEndOfALostRootKeyBetweenTheFilesAndTheRecordIsFinished(t *testing.T) {
	r, _ := aRoot(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	happened := r.strandAtTheNextSet()
	r.walk(func(View) bool { return happened() && r.crash.Load() == nil })
	r.mu.Lock()
	r.faults = nil
	r.mu.Unlock()
	over := r.over()
	r.walk(func(v View) bool { return over(v) || len(r.faults) > 0 })
	r.clean()
	if f := r.factsNow(); f.Ended["root-a"] == "" || f.rootKey("root-c") == nil {
		t.Fatalf("ended %v, root keys %+v; faults %v; said %q", f.Ended, f.Company.Keys, r.faults, r.person.said)
	}
}

// Every write of the end of the brought-along key: after an end of the program there, the key ends once, and when the
// goal goes on from a plan it still says what is left to publish.
func TestEveryEndOfTheProgramOfTheEndOfTheOldKey(t *testing.T) {
	if !slow {
		t.Skip("an end at every write takes minutes: run with RITUEEL_SLOW_TESTS=1")
	}
	n := 1
	for ; !t.Failed(); n++ {
		ended := false
		t.Run(fmt.Sprintf("write %d", n), func(t *testing.T) {
			r := made(t)
			folder := r.keyFolderChoice()
			r.wish(r.broughtWish("stolen"))
			writes := 0
			stop := fsx.OnChange(func() {
				if !ended {
					if writes++; writes == n {
						r.kill()
						ended = true // after the kill, as above
					}
				}
			})
			defer stop()
			first := r.over()
			r.walkChoosingKeys(func(v View) bool { return ended && r.crash.Load() == nil || !ended && first(v) }, folder)
			if !ended {
				return
			}
			r.mu.Lock()
			r.faults = nil // what the end of the program itself reported
			r.mu.Unlock()
			planned := anyPlan(r)
			if !planned && !r.factsNow().Brought.Ended {
				r.wish(r.broughtWish("stolen"))
			}
			if planned || !r.factsNow().Brought.Ended {
				over := r.over()
				v := r.walkChoosingKeys(func(v View) bool { return over(v) || len(r.faults) > 0 }, folder)
				if !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftPublishEnded }) {
					t.Errorf("left to do: %+v", v.Left)
				}
			}
			r.clean()
			if f := r.factsNow(); !f.Brought.Ended || len(r.glob("history/*-revoke/record.json")) != 1 {
				t.Errorf("the old key: %+v; faults %v; said %q", f.Brought, r.faults, r.person.said)
			}
		})
		if !ended {
			break
		}
	}
	t.Logf("%d writes", n-1)
}

// The line "publish the new files" is still there after the program ended on the page that says it.
func TestPublishingStaysLeftToDoAfterTheProgramEnded(t *testing.T) {
	t.Parallel()
	r := made(t)
	folder := r.keyFolderChoice()
	r.wish(r.broughtWish("stolen"))
	ended := false
	r.person.mu.Lock()
	r.person.instead = func(title string) (string, error, bool) {
		if title == "Publish the new files now" && !ended {
			ended = true
			r.end()
			return "", fmt.Errorf("closed"), true
		}
		return "", nil, false
	}
	r.person.mu.Unlock()
	r.walkChoosingKeys(func(v View) bool { return ended }, folder)
	r.stop()
	r.start()
	from := len(r.person.said)
	v := r.walk(r.over())
	if !strings.Contains(asJSON(t, v.Left), `"`+leftPublishEnded+`"`) {
		t.Errorf("left to do: %+v; said %q", v.Left, r.person.said[from:])
	}
}

// After a wrong passphrase, a note stands before the next question.
func TestAWrongPassphraseOfTheOldKeyIsSaid(t *testing.T) {
	t.Parallel()
	r := made(t)
	folder := r.keyFolderChoice()
	r.wish(r.broughtWish("stolen"))
	asked := 0
	r.person.mu.Lock()
	r.person.instead = func(title string) (string, error, bool) {
		if title == "Open the locked file of your old key" {
			asked++
			if asked == 1 {
				return "wrong passphrase here 1234", nil, true
			}
		}
		return "", nil, false
	}
	r.person.mu.Unlock()
	over := r.over()
	r.walkChoosingKeys(func(v View) bool { return over(v) }, folder)
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, wrongPassphrase) {
		t.Errorf("asked %d times; it said %q", asked, said)
	}
}

// The app never ends the last root key.
func TestTheLastRootKeyIsNotEndedInTheApp(t *testing.T) {
	t.Parallel()
	r, _ := aRoot(t)
	r.newRootCard("root-c")
	r.newRootCard("root-d")
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Open && v.Goal.Steps[v.Goal.At].base().Kind == "new-card" && r.factsNow().Ended["root-a"] != ""
	})
	r.s.lead(errStopped)
	r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	r.walk(func(v View) bool { return v.Goal == nil })
	if n := len(r.factsNow().Company.Keys); n != 1 {
		t.Fatalf("%d root keys", n)
	}
	_, v := r.view(0)
	if p := r.preview(`{"goal":"end","key":"` + v.Owners[0].ID + `/root-main"}`); p.CanStart {
		t.Fatalf("the plan ends the last root key: %+v", p)
	}
}
