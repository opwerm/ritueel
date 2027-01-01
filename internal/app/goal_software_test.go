//go:build linux

package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/window"
)

const (
	testProject = "Quokka Tool"
	// softwareWish has the signing key on a card, and softwareCloudWish where the page proposes it.
	softwareWish      = `{"way":"software","place":"cards","days":1,"old":false,"cloudSign":false,"signPlace":"cards"}`
	softwareCloudWish = `{"way":"software","place":"cards","days":1,"old":false,"cloudSign":false,"signPlace":"cloud"}`
)

// softwareRig is a computer with two new root cards and a new signing card, on which the goal is about to start.
func softwareRig(t *testing.T, wish string) *rig {
	t.Helper()
	r := newRig(t)
	r.dayCard("sign-a", openpgpcardtest.Options{})
	r.want = wish
	r.start()
	return r
}

func setUpSoftware(t *testing.T) (*rig, func(View) bool) {
	return softwareRig(t, softwareWish), finished
}

// ringOf is the keyring file that the goal saved on the first stick.
func (r *rig) ringOf() []byte {
	r.t.Helper()
	files, err := filepath.Glob(filepath.Join(r.keeper.dir, "places", "Blue stick", "quokka-tool-keyring-until-*.gpg"))
	if err != nil || len(files) == 0 {
		r.t.Fatalf("no keyring file: %v", err)
	}
	data, err := os.ReadFile(slices.Max(files))
	if err != nil {
		r.t.Fatal(err)
	}
	return data
}

// oneKeyMade reports the end of the goal, with one key on Home and no plan left.
func (r *rig) oneKeyMade(v View) bool {
	return finished(v) && len(v.Owners) == 1 && len(v.Owners[0].Groups) == 1 && !anyPlan(r)
}

// made reports the keys of the whole goal: one group of a software key with the main key and the signing card.
func softwareMade(t *testing.T, r *rig, v View, tiles int) {
	t.Helper()
	if len(v.Owners) != 1 || len(v.Owners[0].Groups) != 1 {
		t.Fatalf("the owners %s", asJSON(t, v.Owners))
	}
	g := v.Owners[0].Groups[0]
	if g.Way != waySoftware || len(g.Tiles) != tiles || g.Tiles[0].Title != testProject || len(g.Tiles[0].Things) != 2 {
		t.Errorf("the group %s", asJSON(t, g))
	}
	f := r.factsNow()
	if !f.hasSoftwareKeys() || f.MainKeys() || f.Software.Published != "root-a" || f.Software.Standby != "root-b" {
		t.Errorf("the facts %+v", f.Software)
	}
	for _, c := range v.Cards {
		if !c.Good {
			t.Errorf("the card %s is not finished: %+v", c.Name, c)
		}
	}
}

func TestTheWholeGoalOfASoftwareKey(t *testing.T) {
	t.Parallel()
	r := softwareRig(t, softwareWish)
	p := preview(t, r.s, softwareWish)
	if !p.Plan.CanStart || !slices.Contains(p.NotBuilt, "This version makes test keys on test cards only.") ||
		!slices.Contains(p.NotBuilt, keyringBySelf) || len(p.Have) != 3 || p.Have[2].Thing.Name != "sign-a" || len(p.Pair) != 0 {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	v := r.walk(finished)
	if v.Just.Made != waySoftware {
		t.Fatalf("made %q", v.Just.Made)
	}
	v = r.walk(r.oneKeyMade)
	softwareMade(t, r, v, 2)
	if r.days[serials["sign-a"]].model.PublicKey(openpgpcardtest.Signature) == nil {
		t.Error("the signing card holds no key")
	}
	primaries, err := openpgp.WithoutSubkeys(r.ringOf())
	if err != nil || len(primaries) == 0 {
		t.Errorf("the keyring file: %v", err)
	}
	holdView(t, "preview-software", p)
	holdView(t, "software-made", v)
	r.holdViews(map[string]func(View) bool{
		"software-project": at(StepProject, PhaseForm),
		"software-run":     at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil && n.Touched == 7 }),
		"software-sign": func(v View) bool {
			return at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil && n.Touched == 1 })(v) &&
				v.Goal.Steps[v.Goal.At].(*TouchStep).Run == RunSignKey
		},
		"software-keyring": at(StepKeyring, PhaseForm),
	})
	touches := map[string]int{}
	for _, s := range r.states {
		if s.Goal != nil && s.Goal.Open && len(s.Goal.Now.Lines) > 0 {
			if step, ok := s.Goal.Steps[s.Goal.At].(*TouchStep); ok {
				touches[step.Title] = step.Touches
			}
		}
	}
	if touches["Make the two main keys"] != softwareKeyTouches || touches["Make the signing key of sign-a"] != signingTouches {
		t.Errorf("the touches %v", touches)
	}
	if len(r.person.said) > 0 || len(r.faults) > 0 {
		t.Errorf("a straight run said %q, with the faults %v", r.person.said, r.faults)
	}
	r.clean()
}

// With the signing key in the cloud or in a file, only the main keys are made, and the plan says what is left.
func TestASoftwareKeyWithoutASigningCard(t *testing.T) {
	t.Parallel()
	r := softwareRig(t, softwareCloudWish)
	p := preview(t, r.s, softwareCloudWish)
	if !slices.Contains(p.NotBuilt, signLater) || len(p.Have) != 2 {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	file := preview(t, r.s, strings.Replace(softwareCloudWish, `"signPlace":"cloud"`, `"signPlace":"file"`, 1))
	if !slices.Contains(file.NotBuilt, signNoFile) {
		t.Errorf("the preview %s", asJSON(t, file))
	}
	r.walk(finished)
	v := r.walk(r.oneKeyMade)
	softwareMade(t, r, v, 1)
	for _, s := range r.states {
		if s.Goal != nil && slices.ContainsFunc(s.Goal.Steps, func(s Step) bool { t, ok := s.(*TouchStep); return ok && t.Run == RunSignKey }) {
			t.Fatal("the goal has a step for a signing card")
		}
	}
	r.clean()
}

// A wish that names another place of the signing key is refused.
func TestASoftwareWishWithAnUnknownPlace(t *testing.T) {
	t.Parallel()
	m, err := window.NewMessage(strings.Replace(softwareWish, `"signPlace":"cards"`, `"signPlace":"drawer"`, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readWish(m); !errors.Is(err, window.ErrMessage) {
		t.Errorf("got %v", err)
	}
	r := softwareRig(t, softwareWish)
	if _, err := r.s.Preview(context.Background(), m); !errors.Is(err, window.ErrMessage) {
		t.Errorf("got %v", err)
	}
}

// A name or an address that cannot be written into a key is refused, and nothing is made.
func TestTheProjectOfASoftwareKeyIsChecked(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ name, address string }{
		"the example name":    {starterName, "releases@example.org"},
		"the example address": {testProject, "release@example.org"},
		"no name":             {"", "releases@example.org"},
		"angle brackets":      {"Quokka <Tool>", "releases@example.org"},
		"no address":          {testProject, "releases"},
	} {
		if projectProblem(c.name, c.address, true) == "" {
			t.Errorf("%s is taken", name)
		}
	}
	if why := projectProblem(testProject, "releases@example.org", true); why != "" {
		t.Errorf("a good name is refused: %s", why)
	}
	r := softwareRig(t, softwareWish)
	r.walk(at(StepProject, PhaseForm))
	r.must(`{"do":"project","name":"Example","address":"releases@example.org"}`)
	r.walk(func(View) bool { return len(r.saidNow()) > 0 })
	if r.kept().Plan != nil || len(r.kept().Owners) != 0 {
		t.Errorf("a bundle was made for the example name: %+v", r.kept())
	}
}

// The goal is stopped at each step and goes on from what the bundle holds.
func TestTheSoftwareKeyGoesOnAfterAStopAtEachStep(t *testing.T) {
	t.Parallel()
	r := softwareRig(t, softwareWish)
	stopped := map[int]bool{}
	for {
		var at int
		v := r.walk(func(v View) bool {
			if finished(v) {
				return true
			}
			g := v.Goal
			if g == nil || !g.Open || stopped[g.At] || g.Now.Phase == PhaseWork || g.Now.Phase == PhaseRun {
				return false
			}
			at = g.At
			return true
		})
		if finished(v) {
			break
		}
		stopped[at] = true
		r.stop()
		r.start()
	}
	if len(stopped) < 10 {
		t.Errorf("stopped at %v", stopped)
	}
	v := r.walk(r.oneKeyMade)
	softwareMade(t, r, v, 2)
	r.clean()
}

// Ending the plan says what stays, and frees only the cards that hold no key.
func TestEndingThePlanOfASoftwareKey(t *testing.T) {
	t.Parallel()
	r := softwareRig(t, softwareWish)
	r.walk(at("new-card", PhasePlug, func(n Now) bool { return true }))
	r.must(`{"do":"stop"}`)
	v := r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
	if !slices.Contains(v.Goal.End.Stays, "No main key is made.") {
		t.Errorf("the words %s", asJSON(t, v.Goal.End))
	}

	r = softwareRig(t, softwareWish)
	r.walk(at("new-card", PhasePIN, func(n Now) bool { return true }))
	r.walk(func(v View) bool {
		return at("new-card", PhasePlug)(v) && v.Goal.Steps[v.Goal.At].(*NewCardStep).Card == "sign-a"
	})
	r.must(`{"do":"stop"}`)
	v = r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
	words := strings.Join(v.Goal.End.Stays, " ")
	if !strings.Contains(words, "The main keys of "+testProject+" are made") || strings.Contains(words, "ykman piv reset") {
		t.Errorf("the words %s", asJSON(t, v.Goal.End))
	}
	r.must(`{"do":"end-plan"}`)
	r.walk(func(v View) bool { return v.Goal == nil && !anyPlan(r) })
	r.clean()
}

// A software key that is due is renewed from its page: the signing key and, with it, the keyring file.
func TestASoftwareKeyIsRenewed(t *testing.T) {
	t.Parallel()
	r := softwareRig(t, softwareWish)
	r.walk(finished)
	v := r.walk(r.oneKeyMade)
	first := r.ringOf()
	until := r.factsNow().Software.End
	id := v.Owners[0].ID + softwareKeyEnd
	sheet := func(k KeyFacts) bool {
		return k.ID == id && k.Way == waySoftware && k.Address == "releases@example.org"
	}
	if v.Changes == nil || !slices.ContainsFunc(v.Changes.Keys, sheet) {
		t.Fatalf("no sheet of the key: %s", asJSON(t, v.Changes))
	}
	wish := `{"goal":"renew","key":"` + id + `"}`
	// before it is due the plan says when
	early := r.preview(wish)
	if early.CanStart || !strings.Contains(early.Why, "Nothing is due yet") {
		t.Errorf("early %s", asJSON(t, early))
	}
	r.mu.Lock()
	r.now = r.factsNow().DayEnd.AddDate(0, -2, 0)
	r.mu.Unlock()
	r.stop()
	r.start()
	p := r.preview(wish)
	if !p.CanStart || !strings.HasPrefix(p.Lead, "After this your signing keys are valid until ") || len(p.Rows) != 3 {
		t.Fatalf("the plan %s", asJSON(t, p))
	}
	holdView(t, "change-renew-software", p)
	r.wish(wish)
	r.walk(r.over())
	f := r.factsNow()
	if f.DayEnd.IsZero() || !f.DayEnd.After(r.clock().AddDate(1, 0, 0)) {
		t.Errorf("the signing key ends %s", f.DayEnd)
	}
	if f.Software.End.Before(until) {
		t.Errorf("the main key ends %s, and it ended %s", f.Software.End, until)
	}
	// the new file is saved beside the old one, which stays as it was
	ring, err := filepath.Glob(filepath.Join(r.keeper.dir, "places", "Blue stick", "*.gpg"))
	if err != nil || len(ring) != 2 {
		t.Fatalf("the keyring files %v, %v", ring, err)
	}
	same := 0
	for _, file := range ring {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(data, first) {
			same++
		}
	}
	if same != 1 {
		t.Errorf("%d of the files %v are the file of before", same, ring)
	}
	r.clean()
}

// A second software project would get the ID of the first, so the window does not start one.
func TestASecondSoftwareProjectIsRefused(t *testing.T) {
	t.Parallel()
	r := softwareRig(t, softwareWish)
	r.walk(finished)
	r.walk(r.oneKeyMade)
	p := preview(t, r.s, softwareWish)
	if p.Plan.CanStart || p.Plan.Why != oneProject {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	if err := r.do(`{"do":"start","want":` + softwareWish + `}`); err == nil {
		t.Error("a second project was started")
	}
	r.clean()
}

// The end of the program at one write of the goal: after the goal starts again it goes on to its end.
func TestTheSoftwareKeyGoesOnAfterAnEndOfTheProgram(t *testing.T) { endOnce(t, setUpSoftware, 3, 1) }

// The first write of the set-up of the signing card.
func TestTheSoftwareKeyGoesOnAfterAnEndInASetUp(t *testing.T) { endOnce(t, setUpSoftware, 4, 1) }

func TestEveryEndOfTheProgramOfASoftwareKey(t *testing.T) { endsAtEveryWrite(t, setUpSoftware) }

func TestTheSoftwareKeyGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride, kill := momentsOf(t, 100)
	r := softwareRig(t, softwareWish)
	r.moments(from, stride, kill, finished)
	r.clean()
}
