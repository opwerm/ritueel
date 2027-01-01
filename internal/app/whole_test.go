//go:build linux

package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/window"
)

// views is the folder of the states for the page. The name of a preview begins with "preview-", and every other file is a whole state. The
// tests of the page read them, so they are what this package really gives. RITUEEL_WRITE_VIEWS=1 writes them all anew: then run all tests of the package.
const views = "../../testdata/app-views"

var writes = os.Getenv("RITUEEL_WRITE_VIEWS") == "1"

func TestMain(m *testing.M) {
	if writes {
		if err := os.RemoveAll(views); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

var cardIDs = regexp.MustCompile(`"card-[0-9]+"`)

// renameCardIDs numbers the IDs of the cards of a state in the order in which they stand in it. The program numbers a card
// when it first sees it, and that is not the same in every run: after a start, the first state and the reader of the card
// that is plugged in race for the number. Which things are the same card stays as it is.
func renameCardIDs(state string) string {
	renamed := map[string]string{}
	return cardIDs.ReplaceAllStringFunc(state, func(id string) string {
		if renamed[id] == "" {
			renamed[id] = fmt.Sprintf(`"card-%d"`, len(renamed)+1)
		}
		return renamed[id]
	})
}

// Two states that differ only in the numbers of their cards are the same, and two cards never become one.
func TestRenamingCardIDsKeepsTheCardsApart(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`"card-2" "card-3" "card-2" "card-4"`: `"card-1" "card-2" "card-1" "card-3"`,
		// a number that is a new name already, and one that comes in another order
		`"card-2" "card-1" "card-2" "card-10" "card-1"`: `"card-1" "card-2" "card-1" "card-3" "card-2"`,
		`"card-new" "card-back" "card-7"`:               `"card-new" "card-back" "card-1"`,
	} {
		if got := renameCardIDs(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if renameCardIDs(`"card-1" "card-1"`) == renameCardIDs(`"card-1" "card-2"`) {
		t.Errorf("one card and two cards are the same")
	}
}

// holdView compares a state with its file, or writes the file. A time and the fingerprint of the old key, which is another key in each
// run, get a value that stays.
func holdView(t *testing.T, name string, v any) {
	t.Helper()
	holdViewAs(t, name, v)
}

// holdViewAs is holdView for a state that names a folder of the test: swap has pairs of what stands there and what stays in the file.
func holdViewAs(t *testing.T, name string, v any, swap ...string) {
	t.Helper()
	text := strings.NewReplacer(swap...).Replace(asJSON(t, v))
	text = regexp.MustCompile(`"until": \d+`).ReplaceAllString(text, `"until": 1798621215000`)
	// the model cards make other keys in each run; "text" is what the sheet of a key has its fingerprints in
	text = regexp.MustCompile(`"(fingerprint|text)": "[0-9A-F]{4}( [0-9A-F]{4}){9}"`).ReplaceAllString(text,
		`"$1": "28E1 BF74 F9C9 C480 E8BB 4D06 94C6 D305 52E0 A390"`)
	// so are the fingerprints of a root certificate, which are written with colons
	text = regexp.MustCompile(`"text": "([0-9A-F]{2}:){31}[0-9A-F]{2}"`).ReplaceAllString(text,
		`"text": "84:40:22:CA:72:6F:92:E7:96:3F:38:F2:CA:70:2A:1A:30:C1:20:CA:59:4B:81:A8:2F:8D:C7:B0:72:66:F2:9E"`)
	// the key of a request is another one in each run too
	text = regexp.MustCompile(`"fingerprint": "([0-9a-f]{4} ){15}[0-9a-f]{4}"`).ReplaceAllString(text,
		`"fingerprint": "b291 dd9f d4ff 30d0 5a5e 7a3c 4b58 3890 343e d3ca 56d1 63af 314b 895e 053f 228e"`)
	text = regexp.MustCompile(`"keyId": "([0-9a-f]{2}:){19}[0-9a-f]{2}"`).ReplaceAllString(text,
		`"keyId": "bb:4a:40:cf:20:86:5f:a4:e7:bb:9b:fc:98:a6:b0:42:66:c4:99:8a"`)
	text = renameCardIDs(text)
	path := filepath.Join(views, name+".json")
	if writes {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Error(err)
		return
	}
	if renameCardIDs(string(want)) != text {
		t.Errorf("the state %s is another one than its file. When that is right, run this test with RITUEEL_WRITE_VIEWS=1. Now:\n%s", name, text)
	}
}

// at says that the goal is at a step of the kind in the phase.
func at(kind string, phase Phase, more ...func(Now) bool) func(View) bool {
	return func(v View) bool {
		if v.Goal == nil || !v.Goal.Open || v.Goal.Steps[v.Goal.At].base().Kind != kind || v.Goal.Now.Phase != phase {
			return false
		}
		return !slices.ContainsFunc(more, func(f func(Now) bool) bool { return !f(v.Goal.Now) })
	}
}

func TestTheWholeGoalWithAnOldKey(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	s := r.start()
	_, first := r.view(0)
	holdView(t, "first-day", first)
	wish, err := window.NewMessage(oneDay)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := s.Preview(context.Background(), wish)
	if err != nil {
		t.Fatal(err)
	}
	holdView(t, "preview-gpg-cards", preview)
	last := r.walk(finished)
	r.clean()
	if len(r.person.said) > 0 || len(r.faults) > 0 {
		t.Errorf("a straight run said %q, with the faults %v", r.person.said, r.faults)
	}

	// the state right after the end can come before the list of owners
	last = r.walk(func(v View) bool {
		return finished(v) && len(v.Owners) == 1 && len(v.Owners[0].Groups) == 1 && !anyPlan(r)
	})
	// the page of the new key comes with the last look; nothing is pressed until it is there
	for n := int64(0); len(last.Publish) == 0; {
		n, last = r.view(n)
	}
	for i := range last.Cards {
		if !last.Cards[i].Good {
			t.Errorf("the card %s is not finished: %+v", last.Cards[i].Name, last.Cards[i])
		}
	}
	holdView(t, "keys-made", last)
	if day := r.days[serials["day-a"]].model; day.PublicKey(openpgpcardtest.Signature) == nil || day.PublicKey(openpgpcardtest.Authentication) == nil || day.Public(openpgpcardtest.Decryption) == nil {
		t.Error("the day-to-day card does not hold its three keys")
	}
	touched := func(more func(Now) bool) func(View) bool { return at("touch", PhaseRun, more) }
	r.holdViews(map[string]func(View) bool{
		"old-key":        at(StepOldKey, PhaseForm, func(n Now) bool { return n.Ask != nil }),
		"old-key-opened": at(StepOldKey, PhaseForm, func(n Now) bool { return n.OldKey != nil && n.OldKey.Opened != nil }),
		"passphrase":     at(StepPassphrase, PhaseForm, func(n Now) bool { return n.Ask != nil }),
		"end-places":     at(StepEndPlaces, PhaseForm, func(n Now) bool { return n.Places != nil }),
		"yes":            at("yes", PhaseForm, func(n Now) bool { return n.Ask != nil }),
		"card-plug":      at("new-card", PhasePlug),
		"card-pin":       at("new-card", PhasePIN),
		"card-touch":     at("new-card", PhaseTouch, func(n Now) bool { return n.Waits != nil }),
		"run-cards":      at("touch", PhaseReady),
		"run-first":      touched(func(n Now) bool { return n.Waits != nil }),
		"run-half":       touched(func(n Now) bool { return n.Waits != nil && n.Touched == 9 }),
		"run-done":       at("touch", PhaseDone),
		"files-second":   at("files", PhaseForm, func(n Now) bool { return n.Places != nil }),
		"day-keys-cards": at("touch", PhaseReady, func(n Now) bool { return len(n.Lines) > 0 && n.Lines[0].Card == "day-a" }),
		"root-away":      at("root-away", PhaseForm),
		"publish-step":   func(v View) bool { return at("publish", PhaseForm)(v) && answered(v) },
		"use-card":       at("use-card", PhaseForm),
	})
	r.touchesAsPlanned()
	if n := r.person.count("Type your passphrase for ritueel"); n != 0 {
		t.Errorf("the passphrase was typed %d times after it was chosen", n)
	}
}

func anyPlan(r *rig) bool {
	var keeper Keeper = r.keeper
	if r.stored != nil {
		keeper = r.s.cfg.Keeper
	}
	b, _ := keeper.Read()
	return b.Plan != nil
}

// holdViews holds the first state that each question finds.
func (r *rig) holdViews(want map[string]func(View) bool) {
	r.t.Helper()
	for name, is := range want {
		i := slices.IndexFunc(r.states, is)
		if i < 0 {
			r.t.Errorf("no state is %s", name)
			continue
		}
		holdView(r.t, name, r.states[i])
	}
}

// touchesAsPlanned holds that the numbers of touches of the preview are those of the plans.
func (r *rig) touchesAsPlanned() {
	r.t.Helper()
	plans := map[string]int{}
	for _, v := range r.states {
		if v.Goal == nil || !v.Goal.Open || len(v.Goal.Now.Lines) == 0 {
			continue
		}
		if step, ok := v.Goal.Steps[v.Goal.At].(*TouchStep); ok {
			plans[step.Title] = step.Touches
		}
	}
	for title, touches := range map[string]int{"Make the two main keys": mainKeyTouches, "Make the keys of day-a": dayTouches, "Make the key for your mail": encryptionTouches} {
		if plans[title] != touches {
			r.t.Errorf("%s: the plan has %d touches, and the preview says %d", title, plans[title], touches)
		}
	}
}
