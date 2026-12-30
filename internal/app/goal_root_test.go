//go:build linux

package app

import (
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
)

const rootWish = `{"way":"root","place":"cards","days":1,"old":false,"cloudSign":false,"newCards":true}`

func preview(t *testing.T, s *Sitting, wish string) Preview {
	t.Helper()
	m, err := window.NewMessage(wish)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	return p.(Preview)
}

// The whole goal "a certificate root" on two new cards, with model cards: the name, the two cards, the birth and the file.
func TestTheWholeGoalOfACertificateRoot(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.want = rootWish
	s := r.start()
	p := preview(t, s, rootWish)
	if !p.Plan.CanStart || !slices.Contains(p.NotBuilt, "This version makes test keys on test cards only.") || len(p.Have) != 2 {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	var touches []int
	var lines []string
	r.on = func(v View) {
		if g := v.Goal; g != nil {
			if step, ok := g.Steps[g.At].(*TouchStep); ok && g.Now.Phase == PhaseRun && len(g.Now.Lines) > 0 {
				touches = append(touches, step.Touches)
				lines = lines[:0]
				for _, l := range g.Now.Lines {
					lines = append(lines, l.Code+" "+l.Card)
				}
			}
		}
	}
	v := r.walk(finished)
	holdView(t, "preview-root", p)
	holdView(t, "root-made", v)
	r.holdViews(map[string]func(View) bool{
		"root-name":        at(StepRootName, PhaseForm),
		"root-run":         at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil && n.Touched == 7 }),
		"root-certificate": at("root-certificate", PhaseForm),
	})
	if v.Just.Made != wayRoot {
		t.Fatalf("made %q", v.Just.Made)
	}
	if len(touches) == 0 || touches[0] != rootTouches || len(lines) != 11 {
		t.Errorf("touches %v, lines %q", touches, lines)
	}
	if len(v.Owners) != 1 || len(v.Owners[0].Groups) != 1 || v.Owners[0].Groups[0].Way != wayRoot || !v.Owners[0].Groups[0].NoSign {
		t.Errorf("the owners %s", asJSON(t, v.Owners))
	}
	file := filepath.Join(r.keeper.dir, "places", "Blue stick", "quokka-lab-root.pem")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		n++
	}
	if n != 2 {
		t.Errorf("%d certificates in the file", n)
	}
	for _, title := range r.person.asked {
		if strings.Contains(title, "old key") || strings.Contains(strings.ToLower(title), "recovery") {
			t.Errorf("asked %q", title)
		}
	}
	if len(r.faults) > 0 {
		t.Errorf("faults %v", r.faults)
	}
}

// The plan of a root on the cards of a GPG key says that it is not built yet, and starts nothing.
func TestARootOnTheCardsOfAnotherKeyIsNotBuilt(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	for i, name := range []string{"root-a", "root-b"} {
		if err := r.keeper.KeepCard(KnownCard{Serial: openpgpapp.Serial(serials[name]), Name: name, Role: RoleRoot, Colour: colourOf(RoleRoot, i)}); err != nil {
			t.Fatal(err)
		}
	}
	s := r.start()
	same := preview(t, s, strings.Replace(rootWish, `,"newCards":true`, "", 1))
	if same.Plan.CanStart || !strings.Contains(same.Plan.Why, "not built in this window yet") || !strings.Contains(same.Plan.Why, "ritueel new --certificate-only") ||
		!slices.Equal(same.Pair, []string{"root-a", "root-b"}) {
		t.Errorf("the preview %s", asJSON(t, same))
	}
	fresh := preview(t, s, rootWish)
	if !fresh.Plan.CanStart || fresh.Have[0].Thing.Name != "root-c" {
		t.Errorf("the preview %s", asJSON(t, fresh))
	}
}

// A touch that is missed during the birth stops it, after the keys were made. The next try deletes them after a yes, and makes new ones.
func TestTheCertificateRootAfterAMissedTouch(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.want = rootWish
	r.start()
	missed := false
	r.on = func(v View) {
		if g := v.Goal; !missed && g != nil && g.Now.Phase == PhaseRun && g.Now.Touched == 6 {
			missed = true
			r.roots[serials["root-a"]].NoTouch()
		}
	}
	stopped := r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Phase == PhaseMissed })
	if stopped.Goal.Now.Stop == nil {
		t.Errorf("no stop: %s", asJSON(t, stopped.Goal.Now))
	}
	r.roots[serials["root-a"]].Touch()
	r.walk(finished)
	if !slices.Contains(r.person.asked, "Delete the unfinished key") {
		t.Errorf("asked %q", r.person.asked)
	}
}

// The goal is stopped at each step and goes on from what the bundle holds.
func TestTheCertificateRootGoesOnAfterAStopAtEachStep(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.want = rootWish
	r.start()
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
	if len(stopped) < 8 {
		t.Errorf("stopped at %v", stopped)
	}
}
