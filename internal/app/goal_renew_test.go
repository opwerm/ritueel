//go:build linux

package app

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/window"
)

func (r *rig) renew() string { return `{"goal":"renew","key":"` + r.keyOf() + `"}` }

// tenMonthsOn moves the clock of the computer and of the program on, so that a renewal is due.
func (r *rig) tenMonthsOn() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = r.now.AddDate(0, 10, 0)
}

// madeAndDue has the keys of a person on cards, ten months old, with the program started again as on another day.
func madeAndDue(t *testing.T) *rig {
	t.Helper()
	r := made(t)
	r.stop()
	r.tenMonthsOn()
	r.start()
	return r
}

func TestARenewal(t *testing.T) {
	t.Parallel()
	r := madeAndDue(t)
	p := r.preview(r.renew())
	if !p.CanStart || len(p.Rows) != 3 || !strings.Contains(p.Lead, "valid until ") || !strings.Contains(p.Rows[0].Does, "root-a and its PIN") {
		t.Fatalf("the plan is %+v", p)
	}
	holdViewAs(t, "change-renew", p)
	from := len(r.states)
	r.wish(r.renew())
	v := r.walk(r.over())
	r.clean()
	if line := calendarLine(v); line == nil || !strings.HasSuffix(line.Day, "2028") { // the day of the renewal after this one
		t.Errorf("the line of the calendar after a renewal: %+v", line)
	}
	if n := r.doneRuns(from, RunRenew); n != 1 {
		t.Errorf("the keys were renewed %d times", n)
	}
	r.publishesBeforeTheCardGoesBack(from)
	r.holdViews(map[string]func(View) bool{"renew": at("touch", PhaseReady, func(n Now) bool { return n.Ask != nil && n.Ask.Kind == AskYes })})
	// the new dates are far enough away that nothing is due any more
	if again := r.preview(r.renew()); again.CanStart || !strings.Contains(again.Why, "Nothing is due yet") {
		t.Errorf("after the renewal: %+v", again)
	}
}

func TestARenewalGoesOnAfterARestartAtEachStep(t *testing.T) {
	t.Parallel()
	r := madeAndDue(t)
	from := len(r.states)
	r.wish(r.renew())
	titles := r.restarts()
	r.clean()
	if len(titles) < 2 {
		t.Errorf("the program was ended at %q", titles)
	}
	if n := r.doneRuns(from, RunRenew); n != 1 {
		t.Errorf("the keys were renewed %d times", n)
	}
}

// A certificate root that the goal of a root made is renewed from its own key, by a run whose words speak of the root.
func TestARenewalOfACertificateRoot(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.want = rootWish
	r.start()
	made := r.walk(finished)
	r.stop()
	r.tenMonthsOn()
	r.start()
	wish := `{"goal":"renew","key":"` + made.Owners[0].ID + `/root-main"}`
	p := r.preview(wish)
	if !p.CanStart || !strings.Contains(p.Lead, "your root is valid until ") || p.NotBuilt != "" {
		t.Fatalf("the plan is %+v", p)
	}
	from := len(r.states)
	r.wish(wish)
	last := r.walk(r.over())
	r.clean()
	// the machines need the new certificate, and the line stands once
	if lines := slices.DeleteFunc(slices.Clone(last.Left), func(l Left) bool { return l.Kind != leftInstallRoot }); len(lines) != 1 || !lines[0].Renewed {
		t.Errorf("left to do: %+v", last.Left)
	}
	if root, keys := r.doneRuns(from, RunRenewRoot), r.doneRuns(from, RunRenew); root != 1 || keys != 0 {
		t.Errorf("the root was renewed %d times, and keys %d times", root, keys)
	}
	if kinds := r.kindsSince(from); slices.Contains(kinds, "publish") {
		t.Errorf("a certificate root is not published: %q", kinds)
	}
}

func TestARenewalThatIsNotDueIsRefused(t *testing.T) {
	t.Parallel()
	r := made(t)
	p := r.preview(r.renew())
	// the keys end after 13 months, and a renewal is due from 4 months before
	month := r.clock().AddDate(0, 9, 0).Format("Jan 2006")
	if p.CanStart || !strings.HasPrefix(p.Why, "Nothing is due yet. ritueel renews from ") || !strings.Contains(p.Why, month) {
		t.Errorf("%+v, want a day in %s", p, month)
	}
	if err := r.do(`{"do":"change","want":` + r.renew() + `}`); !errors.Is(err, window.ErrNotNow) {
		t.Errorf("a renewal that is not due starts: %v", err)
	}
}
