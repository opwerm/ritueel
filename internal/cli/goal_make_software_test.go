//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `ritueel keys make software` from start to end on the made-up computer of `keys make gpg`. The signing key that the
// person chooses is one in a cloud key service, which the goal leaves to `ritueel apply`.

// mgSoftware answers what only the goal of a software key asks.
func mgSoftware(news string) (string, bool) {
	switch last := mgLast(news); {
	case strings.HasPrefix(last, "Type a number from 1 to 3"):
		return "3", true // the signing key: in a locked file, which is not built, so none is made
	case strings.HasPrefix(last, "Type the name of the project"):
		return "Quokka Tool", true
	case strings.HasPrefix(last, "Type the release address"):
		return "releases@example.org", true
	}
	return "", false
}

// The goal stops after the project has its name, the overview names the command, the same command goes on to the end with what
// was kept on the disk, and a second project is refused.
func TestMakeSoftwareStoppedAndGoneOn(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	run := func(say func(string) (string, bool)) (result, *mgPerson) {
		p := &mgPerson{t: t, m: m, say: say}
		return mgRun(t, m, p, &mgTerm{p: p}, []string{"keys", "make", "software", "--place", "cards"}), p
	}
	r, p := run(func(news string) (string, bool) {
		if strings.HasPrefix(mgLast(news), "Press Enter to use them") {
			return "stop", true
		}
		return mgSoftware(news)
	})
	if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "ritueel keys make software goes on") {
		t.Fatalf("the stop: (%d)\n%s", int(r.code), p.all.String())
	}
	overview := adRun(t, func(e *Env) { e.Goals, e.Home, e.Now = m.computer(), m.home, m.clock })
	if !strings.Contains(overview.stdout, "Next: ritueel keys make software\n") {
		t.Errorf("the overview does not name the command:\n%s", overview.stdout)
	}

	r, p = run(mgSoftware)
	if r.code != ExitOK || !strings.Contains(r.stderr, "You have a goal that is not finished: Make a GPG key for my software.") {
		t.Fatalf("going on: (%d)\n%s", int(r.code), p.all.String())
	}

	// The command offers the signing key of the project that is there. Another project is the second choice.
	r, p = run(func(news string) (string, bool) {
		if strings.HasPrefix(mgLast(news), "Type a number from 1 to 2") {
			return "2", true
		}
		return mgSoftware(news)
	})
	if !strings.Contains(r.stderr, "add a signing key in AWS KMS to Quokka Tool") {
		t.Errorf("the signing key is not offered:\n%s", p.all.String())
	}
	if r.code == ExitOK || !strings.Contains(r.stderr, "the key of one software project for each owner") {
		t.Errorf("a second project: (%d)\n%s", int(r.code), p.all.String())
	}
}

func TestMakeSoftwareFromStartToEnd(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	p := &mgPerson{t: t, m: m, say: mgSoftware}
	term := &mgTerm{p: p}
	r := mgRun(t, m, p, term, []string{"keys", "make", "software", "--place", "cards"})
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)
	for _, words := range []string{
		"This version makes test keys on test cards only.",
		"Where does the signing key live?",
		"A signing key in a locked file is not built yet.",
		"Your software key is made. These are TEST keys",
		"ritueel publishes nothing: put it on the release page",
		"Left to do: put root-",
	} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("not said: %q", words)
		}
	}
	for _, words := range []string{"old key", "Your GPG key is made", "keys publish"} {
		if strings.Contains(r.stderr+r.stdout, words) {
			t.Errorf("said: %q", words)
		}
	}
	lines := mgSameLines(r.stdout)
	if len(lines) == 0 || !strings.Contains(lines[len(lines)-1], "--revocation-dir") || !strings.Contains(r.stdout, "keyring.gpg") {
		t.Errorf("the commands %q", lines)
	}
	saved, err := filepath.Glob(filepath.Join(m.dir, "*", "quokka-tool-keyring-until-*.gpg"))
	if err != nil || len(saved) != 1 {
		t.Fatalf("the keyring file: %q, %v", saved, err)
	}
	if info, err := os.Stat(saved[0]); err != nil || info.Size() == 0 {
		t.Errorf("the keyring file is empty: %v", err)
	}
}
