//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What `ritueel keys make gpg` refuses. The names start with mg.

func TestMakeGPGIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		edit func(e *Env)
		want string
	}{
		"no terminal":        {edit: func(e *Env) { e.StdinIsTerminal = false }, want: "standard input is not a terminal"},
		"no computer":        {edit: func(e *Env) { e.Goals = nil }, want: "ritueel keys make gpg is not built"},
		"an argument":        {args: []string{"now"}, want: "takes no argument"},
		"JSON":               {args: []string{"--output", "json"}, want: "no JSON output"},
		"a folder":           {args: []string{"--dir", "x"}, want: "takes no --dir"},
		"confirm":            {args: []string{"--confirm", "abcd"}, want: "confirm"},
		"the cloud":          {args: []string{"--place", "cloud"}, want: "two cards only"},
		"a file":             {args: []string{"--place", "file"}, want: "two cards only"},
		"another place":      {args: []string{"--place", "paper"}, want: "--place is cards, cloud or file"},
		"the place twice":    {args: []string{"--place", "cards", "--place", "cards"}, want: "given once"},
		"another goal":       {args: []string{"root"}, want: "takes no argument"},
		"a real root switch": {args: []string{"--real-root-cards"}, want: "real-root-cards"},
	} {
		t.Run(name, func(t *testing.T) {
			m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
			p := &mgPerson{t: t, m: m}
			term := &mgTerm{p: p}
			r := adRun(t, func(e *Env) {
				e.Goals, e.Terminal, e.Stdin, e.StdinIsTerminal = m.computer(), term, p, true
				if tc.edit != nil {
					tc.edit(e)
				}
			}, append([]string{"keys", "make", "gpg"}, tc.args...)...)
			if r.code != ExitUsage || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("(%d, %q), want a usage error with %q", int(r.code), r.stderr, tc.want)
			}
			mgNothing(t, m, term)
		})
	}
}

// mgNothing holds that nothing was written and nothing secret was asked.
func mgNothing(t *testing.T, m *mgComputer, term *mgTerm) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(m.dir, "keys")); err == nil {
		t.Error("a folder of keys was made")
	}
	if len(m.book.Owners) > 0 || m.book.Plan != nil || len(m.book.Cards) > 0 {
		t.Errorf("the list of owners was changed: %+v", m.book)
	}
	if term.written.Len() > 0 {
		t.Errorf("the terminal was asked: %q", term.written.String())
	}
}

func TestMakeGPGOtherGoalsStayNotBuilt(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	for _, args := range [][]string{{"keys", "make", "root"}, {"keys", "make", "software"}, {"keys", "make", "root", "--place", "cards"}} {
		r := adRun(t, func(e *Env) { e.Goals = m.computer() }, args...)
		if r.code != ExitUsage || !strings.Contains(r.stderr, "not built") {
			t.Errorf("%q: (%d, %q)", args, int(r.code), r.stderr)
		}
	}
	r := Run(context.Background(), []string{"keys", "make"}, Env{Harden: hardenOK, Goals: m.computer()})
	if r != ExitUsage {
		t.Errorf("keys make alone: %d", int(r))
	}
}

// The person says no before anything is started.
func TestMakeGPGNotStarted(t *testing.T) {
	for name, tc := range map[string]struct {
		at, line string
		code     ExitCode
		want     string
	}{
		"no old key":      {at: "Type yes or no.", line: "no", code: ExitUsage, want: "not built for a first key without an old one"},
		"no answer":       {at: "Type yes or no.", line: "perhaps", code: ExitNotConfirmed, want: "nothing was started"},
		"no count":        {at: "Type a number from 1 to 9", line: "many", code: ExitNotConfirmed, want: "nothing was started"},
		"stop at start":   {at: "Press Enter to start", line: "stop", code: ExitNotConfirmed, want: "nothing was started"},
		"no place chosen": {at: "Type a number from 1 to 3", line: "", code: ExitNotConfirmed, want: "nothing was started"},
	} {
		t.Run(name, func(t *testing.T) {
			m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
			say := func(news string) (string, bool) { return tc.line, strings.Contains(news, tc.at) }
			args := []string{"--place", "cards"}
			if name == "no place chosen" {
				args = []string{}
			}
			r, _, term := mgMake(t, m, say, args...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("(%d, %q)", int(r.code), r.stderr)
			}
			mgNothing(t, m, term)
		})
	}
}

// mgLast is the last line that was written for the person.
func mgLast(news string) string {
	lines := strings.Split(strings.TrimRight(news, "\n"), "\n")
	return lines[len(lines)-1]
}

// A wrong digest runs no plan.
func TestMakeGPGWrongDigest(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	wrong := false
	r, _, term := mgMake(t, m, func(news string) (string, bool) {
		switch last := mgLast(news); {
		case strings.HasPrefix(last, "type the first 8 characters of"):
			wrong = true
			return "00000000", true
		case wrong && strings.HasSuffix(last, "or type stop."):
			return "stop", true
		}
		return "", false
	})
	if r.code != ExitNotConfirmed || !wrong || !strings.Contains(r.stderr, "not confirmed") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "keys", "roots")); err == nil {
		t.Error("a plan ran")
	}
	if strings.Contains(r.stdout, "Same as") {
		t.Error("a goal that was not reached has no line")
	}
	mgNoSecret(t, r, term)
}

// An old key that is no test key is not taken: there is no flag for it.
func TestMakeGPGRealKeyRefused(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "", nil)
	refused := false
	r, _, term := mgMake(t, m, func(news string) (string, bool) {
		if strings.Contains(news, "TEST ONLY).") && strings.Contains(news, "This is the key") || strings.Contains(news, "ritueel cannot do this step") {
			refused = true
		}
		if refused && strings.HasSuffix(mgLast(news), "or type stop.") {
			return "stop", true
		}
		return "", false
	})
	t.Log(r.stderr)
	if r.code != ExitNotConfirmed {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "keys", "history")); err == nil {
		if h := mgHistory(t, filepath.Join(m.dir, "keys")); len(h) > 0 {
			t.Error("a ceremony ran")
		}
	}
	mgNoSecret(t, r, term)
}

// A goal that was stopped goes on with the same command, and then only the steps of the second run are listed.
func TestMakeGPGStoppedAndGoneOn(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	r, _, term := mgMake(t, m, func(news string) (string, bool) {
		if strings.Contains(news, "Step 6 of") && strings.HasSuffix(mgLast(news), "or type stop.") {
			return "stop", true
		}
		return "", false
	})
	if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "goes on from there") {
		t.Fatalf("(%d, %q)", int(r.code), r.stderr)
	}
	mgNoSecret(t, r, term)
	again, _, term := mgMake(t, m, nil)
	if again.code != ExitOK || !strings.Contains(again.stderr, "You have a goal that is not finished") ||
		!strings.Contains(again.stdout, "Only the steps of this run are listed") {
		t.Errorf("(%d, %q, %q)", int(again.code), again.stderr, again.stdout)
	}
	mgNoSecret(t, again, term)
}
