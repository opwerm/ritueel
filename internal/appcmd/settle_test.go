//go:build linux

package appcmd

import (
	"strings"
	"testing"
)

// ending is a program whose emptying goes on while the window is closed.
type ending struct {
	emptying, settled bool
	out               *strings.Builder
	before            string // what the terminal had when Settle began
}

func (e *ending) Emptying() bool { return e.emptying }

func (e *ending) Settle() { e.before, e.settled = e.out.String(), true }

func (e *ending) LateWords() string {
	if e.emptying && e.settled {
		return "The GPG part is empty."
	}
	return ""
}

func TestTheTerminalSaysThatAnEmptyingGoesOnAndHowItEnded(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	e := &ending{emptying: true, out: &out}
	settle(e, &out)
	if !strings.Contains(e.before, "still being emptied") || !strings.Contains(out.String(), "has ended. The GPG part is empty.") {
		t.Errorf("%q then %q", e.before, out.String())
	}
	out.Reset()
	if settle(&ending{out: &out}, &out); out.Len() != 0 {
		t.Errorf("%q", out.String())
	}
}
