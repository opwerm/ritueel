//go:build linux

package cli

import (
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// `ritueel keys make root` from start to end on the made-up computer of `keys make gpg`, and then the commands of "Same
// as" on a second one. The names start with mg.

const mgRootName = "Quokka Lab Root"

// mgRoot answers what only the goal of a certificate root asks: the root keys live on cards, and its name.
func mgRoot(news string) (string, bool) {
	switch last := mgLast(news); {
	case strings.HasPrefix(last, "Type a number from 1 to 3"):
		return "1", true
	case strings.HasPrefix(last, "Type a name and press Enter"):
		return mgRootName, true
	case strings.HasPrefix(last, "Press Enter to keep this name"):
		return "", true
	}
	return "", false
}

// mgMakeRoot runs `ritueel keys make root` with the person. say comes before the usual answers.
func mgMakeRoot(t *testing.T, m *mgComputer, say func(string) (string, bool), args ...string) (result, *mgPerson, *mgTerm) {
	t.Helper()
	p := &mgPerson{t: t, m: m, say: func(news string) (string, bool) {
		if say != nil {
			if line, ok := say(news); ok {
				return line, true
			}
		}
		return mgRoot(news)
	}}
	term := &mgTerm{p: p}
	return mgRun(t, m, p, term, append([]string{"keys", "make", "root"}, args...)), p, term
}

// mgCertificate is the root certificate file that the goal saved on the first stick: it holds two certificates.
func mgCertificate(t *testing.T, m *mgComputer) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(m.sticks[0], "quokka-lab-root.pem"))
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
}

func TestMakeRootFromStartToEnd(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	r, _, term := mgMakeRoot(t, m, nil)
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d)", int(r.code))
	}
	mgNoSecret(t, r, term)
	for _, words := range []string{
		"This version makes test keys on test cards only.",
		"Each new card must still have the PIN it came with. You choose your own during the goal.",
		"It makes no backup recovery keys.",
		"Your certificate root is made. These are TEST keys",
		"Give it to every machine that must trust your root",
		"Left to do: put root-",
	} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("not said: %q", words)
		}
	}
	for _, words := range []string{"old key", "Your GPG key", "keys publish", "must end with (TEST ONLY)"} {
		if strings.Contains(r.stderr+r.stdout, words) {
			t.Errorf("said: %q", words)
		}
	}
	lines := mgSameLines(r.stdout)
	if len(lines) != 3 || !strings.Contains(lines[2], "--revocation-dir") || strings.Contains(r.stdout, "--import") || strings.Contains(r.stdout, "--key-dir") {
		t.Errorf("the commands %q", lines)
	}
	mgCertificate(t, m)
	mgSameAs(t, m, r, nil)
}

// The goal is stopped at the places and again before the birth, and the same command goes on to the end.
func TestMakeRootStoppedAndGoneOn(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	for _, at := range []string{"Press Enter to use them", "Next the plan of this step is shown."} {
		r, p, _ := mgMakeRoot(t, m, func(news string) (string, bool) { return "stop", strings.HasPrefix(mgLast(news), at) })
		if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "ritueel keys make root goes on") {
			t.Fatalf("at %q: (%d)\n%s", at, int(r.code), p.all.String())
		}
	}
	r, p, term := mgMakeRoot(t, m, nil)
	if r.code != ExitOK {
		t.Fatalf("(%d)\n%s", int(r.code), p.all.String())
	}
	mgNoSecret(t, r, term)
	if !strings.Contains(r.stderr, "You have a goal that is not finished: Make my own certificate root.") || !strings.Contains(r.stdout, "Only the steps of this run are listed.") {
		t.Errorf("(%q, %q)", r.stderr, r.stdout)
	}
	mgCertificate(t, m)
}

// Two root cards that are known and hold no main key do not take a root: the person who chooses them reads so.
func TestMakeRootOnCardsWithoutAKeyIsRefused(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	keeper, release, err := m.computer().Keeper(m.home, "", m.clock, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"root-a", "root-b"} {
		card := app.KnownCard{Serial: openpgpapp.Serial(mgSerials[name]), Name: name, Role: app.RoleRoot, Colour: []string{"blue", "gold"}[i]}
		if err := keeper.KeepCard(card); err != nil {
			t.Fatal(err)
		}
	}
	release()
	asked := false
	r, _, term := mgMakeRoot(t, m, func(news string) (string, bool) {
		if !strings.HasPrefix(mgLast(news), "Type a number from 1 to 2") {
			return "", false
		}
		asked = strings.Contains(news, "1. Use root-a and root-b")
		return "1", true
	})
	if r.code != ExitUsage || !asked || !strings.Contains(r.stderr, "no main key of yours on those two cards") {
		t.Errorf("(%d, %v)\n%s", int(r.code), asked, r.stderr)
	}
	if term.written.Len() > 0 {
		t.Errorf("the terminal was asked: %q", term.written.String())
	}
}

func TestMakeRootIsBuiltOnCardsOnly(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	for _, args := range [][]string{{"--place", "file"}, {"--place", "drawer"}, {"extra"}} {
		r, _, _ := mgMakeRoot(t, m, nil, args...)
		if r.code != ExitUsage {
			t.Errorf("%q: (%d, %q)", args, int(r.code), r.stderr)
		}
	}
	if r := Run(context.Background(), []string{"keys", "make", "root", "--output", "json"}, Env{Harden: hardenOK, Goals: m.computer(), Home: m.home}); r != ExitUsage {
		t.Errorf("json: %d", int(r))
	}
}

// The root on the two root cards of the GPG key that was made before: the person says which cards, and types the passphrase that they have. Each
// card answers for itself, so "Same as" says which folder to copy where.
func TestMakeRootOnTheCardsOfTheGPGKey(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if r, p, _ := mgMake(t, m, nil); r.code != ExitOK {
		t.Fatalf("the GPG key: (%d)\n%s", int(r.code), p.all.String())
	}
	asked := false
	r, p, term := mgMakeRoot(t, m, func(news string) (string, bool) {
		if strings.HasPrefix(mgLast(news), "Type a number from 1 to 2") {
			asked = strings.Contains(news, "1. Use root-a and root-b")
			return "1", true
		}
		return "", false
	})
	if r.code != ExitOK || !asked {
		t.Fatalf("(%d, %v)\n%s\n%s", int(r.code), asked, p.all.String(), term.written.String())
	}
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	mgNoSecret(t, r, term)
	mgCertificate(t, m)
	lines := mgSameLines(r.stdout)
	if len(lines) != 4 || !strings.HasPrefix(lines[3], lines[0]+" --revocation-dir ") || lines[1] != lines[2] || lines[0] == lines[1] {
		t.Errorf("same as %q", lines)
	}
	for _, words := range []string{"copy one request folder", "hand-over"} {
		if !strings.Contains(r.stdout, words) {
			t.Errorf("%q is not said", words)
		}
	}
}
