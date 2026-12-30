//go:build linux

package cli

import (
	"strings"
	"testing"
)

const (
	mgBornName    = "Quokka Tester (TEST ONLY)"
	mgBornAddress = "quokka@example.org"
)

// mgBorn answers as a person who has no old key: who they are, when the goal asks.
func mgBorn(news string) (string, bool) {
	switch last := mgLast(news); {
	case strings.HasPrefix(last, "Type your name and press Enter"):
		return mgBornName, true
	case strings.HasPrefix(last, "Type your mail address"):
		return mgBornAddress, true
	}
	return "", false
}

// No file of an old key is found. The person opens the choice of a file, goes back out of it, and says that they have no
// key yet. The goal goes on to the end with two main keys born on the root cards.
func TestMakeGPGWithoutAnOldKey(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	chose, asked := false, 0
	r, _, term := mgMake(t, m, func(news string) (string, bool) {
		switch last := mgLast(news); {
		case strings.HasPrefix(last, "No file of an old key was found."):
			asked++
			if !chose {
				return "", true
			}
			return "none", true
		case strings.HasPrefix(last, "Type the path of the file of your old key"):
			chose = true
			return "back", true
		}
		return mgBorn(news)
	})
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)
	if !chose || asked != 2 {
		t.Errorf("the choice of a file was opened: %v, the question was asked %d times, want 2", chose, asked)
	}
	for _, words := range []string{"Say whose keys these are", "Your old key signs", "Take your old key"} {
		if got, want := strings.Contains(r.stderr, words), words == "Say whose keys these are"; got != want {
			t.Errorf("%q is said: %v", words, got)
		}
	}
	for _, line := range mgSameLines(r.stdout) {
		if strings.Contains(line, "--import") || strings.Contains(line, "--key-dir") {
			t.Errorf("a command of an old key: %q", line)
		}
	}
	for _, words := range []string{"old key in", "--key-dir"} {
		if strings.Contains(r.stderr+r.stdout, words) {
			t.Errorf("the lines about the commands say %q", words)
		}
	}
	// the commands take the wanted files as the goal left them
	mgSameAs(t, m, r, func(full string) string { return full })
}

// The person says at the start that they have no key: the plan says so, and no old key is asked for. A name that is not
// that of a test key is refused, and nothing is written.
func TestMakeGPGWithoutAnOldKeyRefusesARealName(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	named := 0
	r, p, term := mgMake(t, m, func(news string) (string, bool) {
		switch last := mgLast(news); {
		case strings.HasSuffix(last, "Type yes or no."):
			return "no", true
		case strings.HasPrefix(last, "Type your name and press Enter"):
			if named++; named > 2 {
				return "stop", true
			}
			return []string{"Quokka Tester", "Quokka  Tester (TEST ONLY)"}[named-1], true
		case strings.HasPrefix(last, "Type your mail address"):
			return mgBornAddress, true
		}
		return "", false
	})
	if r.code != ExitNotConfirmed || named != 3 {
		t.Errorf("(%d, %q), asked for the name %d times", int(r.code), r.stderr, named)
	}
	said := p.all.String()
	for _, words := range []string{"Your name must end with (TEST ONLY).", "with no space at its start or end"} {
		if !strings.Contains(said, words) {
			t.Errorf("not said: %q", words)
		}
	}
	if strings.Contains(said, "Open your old key") {
		t.Error("an old key is asked for")
	}
	mgNothing(t, m, term)
}
