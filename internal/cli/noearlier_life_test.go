//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The life of the main keys of a person who had no key before (record 0027), through the command and from the word new on. It has the rig of the
// other lives, with no key directory: keys is "" in it, so that a test that would use one fails. The names start with ne.

// neBundle is the bundle that new makes for such a person, with their name, their address and their two root cards written.
func neBundle(t *testing.T) *rcaRig {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "bundle")
	if r := apRun(t, apClock, "new", "--template", "personal", "--no-earlier-key", dir); r.code != ExitOK {
		t.Fatalf("new: (%d, %q)", int(r.code), r.stderr)
	}
	c := &acCase{rcCase: &rcCase{t: t, root: root, bundle: dir}, now: apClock}
	toReplace(c, wanted.SettingsPath, wanted.ExamplePersonName, "Quokka Tester")
	toReplace(c, wanted.SettingsPath, wanted.ExamplePersonAddress, "quokka@example.org")
	toReplace(c, leRoot, wanted.ExamplePersonAddress, "quokka@example.org")
	toReplace(c, leRoot, wanted.ExamplePersonAddress, "quokka@example.org")
	toReplace(c, leRoot, "encryption: true ", "encryption: false ") // the life asks for it later
	for name, serial := range map[string]string{"root-b": "202", "root-a": "101"} {
		c.put("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\n")
	}
	return &rcaRig{c: c, card: rootcardtest.New(t, rootcardtest.Options{Serial: 101, PIN: rcaPIN}),
		mg: mgmtcardtest.New(mgmtcardtest.Options{Serial: 101}), ports: []string{rcaPort}}
}

// The root cards, B and C, daily keys and an encryption key under B, a takeover by C, keys under C and a new standby D. GnuPG reads the result.
func TestTheLifeOfAPersonWithNoKeyBeforeThroughTheCommand(t *testing.T) {
	m := mkbOn(t, neBundle(t))
	l := &leRig{m: m, c: m.k.c, pub: 101}
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	toReplace(l.c, leRoot, "encryption: false", "encryption_generation: 1\nencryption: true")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")
	const takenOver = "sign auth enc standby former standby-due"
	l.revoke("B", 202, takenOver, "encryption_generation is 1, and the published key has no live encryption key")
	toReplace(l.c, leRoot, "encryption_generation: 1", "encryption_generation: 2")
	l.dayCard(toCard, toSerial, 12345678, "c", mkbPIN, takenOver, "enc standby former standby-due")
	l.encrypt(mkbPIN, toCard, "standby standby-due unloaded", "standby standby-due")
	l.standby(mkbPIN, "standby standby-due", "nothing")
	l.gnuPG("B", map[string]string{"B": "", "C": "B", "D": "C"})
}

// The birth itself: what is asked, what is said, and which flags have no place.
func TestTheBirthOfTheFirstMainKeysThroughTheCommand(t *testing.T) {
	m := mkbOn(t, neBundle(t))
	for name, tc := range map[string]struct {
		args []string
		says string
	}{
		"no revocation folder": {[]string{"apply", m.path, "--confirm", m.digest}, "--revocation-dir DIR"},
		"an import":            {m.flags("--import", "x"), importNoEarlierKey},
		"an import, a plan":    {[]string{"apply", "--plan-only", "--import", "x"}, importNoEarlierKey},
	} {
		term := crTerm()
		if r := m.run(term, nil, tc.args...); r.code != ExitUsage || !strings.Contains(r.stderr, tc.says) || term.asked != 0 {
			t.Errorf("%s: (%d, %q), %d entries", name, int(r.code), r.stderr, term.asked)
		}
	}
	term := m.straight()
	r := m.run(term, nil, m.flags()...)
	if r.code != ExitOK || term.asked != 5 {
		t.Fatalf("the run: (%d, %q), %d entries", int(r.code), r.stderr, term.asked)
	}
	neWords(t, "the terminal", term.written)
	neWords(t, "the run", r.stdout+r.stderr)
	if ents, err := os.ReadDir(m.revDir); err != nil || len(ents) != 4 {
		t.Errorf("%d revocation files, %v", len(ents), err)
	}
	// nothing is to be done, and no key directory is asked for
	m.k.c.now = m.k.c.now.Add(time.Second)
	r = m.run(crTerm(), nil, "apply")
	if r.code != ExitOK || !strings.HasPrefix(r.stdout, nothingToApply) {
		t.Errorf("apply after the birth: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	neWords(t, "nothing to apply", r.stdout+r.stderr)
	if r = m.run(crTerm(), nil, "apply", "--import", "x"); r.code != ExitUsage || !strings.Contains(r.stderr, importNoEarlierKey) {
		t.Errorf("an import after the birth: (%d, %q)", int(r.code), r.stderr)
	}
}

// A person who writes only the starter is told what is missing, one file at a time, and is asked for no key directory.
func TestTheStarterOfAPersonWithNoKeyBeforeSaysWhatIsMissing(t *testing.T) {
	k := neBundle(t)
	for _, name := range []string{"root-a", "root-b"} {
		if err := os.Remove(filepath.Join(k.c.bundle, "want", "cards", name+".yaml")); err != nil {
			t.Fatal(err)
		}
	}
	r := k.do(nil, nil, "apply")
	if r.code != ExitFailure || !strings.Contains(r.stderr, "the card root-a has no card file in want/cards") {
		t.Errorf("without the card files: (%d, %q)", int(r.code), r.stderr)
	}
	s := k.do(nil, nil, "status")
	if s.code != ExitOK || !strings.Contains(s.stdout, "holds no main key yet: its first two are made on the two root cards") {
		t.Errorf("status: (%d, %q, %q)", int(s.code), s.stdout, s.stderr)
	}
	neWords(t, "status", s.stdout)
}

func TestNewForAPersonWithNoKeyBefore(t *testing.T) {
	for _, test := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "ada")
		args := []string{"new", "--template", "personal", "--no-earlier-key", dir}
		if test {
			args = slices.Insert(args, 1, "--test-root")
		}
		r := apRun(t, apClock, args...)
		if r.code != ExitOK || r.stderr != "" || !strings.Contains(r.stdout, "write a card file for each of your two root cards") || strings.Contains(r.stdout, "TEST ONLY") != test {
			t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
		neWords(t, "new", r.stdout)
		if strings.Contains(r.stdout, "fingerprint") {
			t.Errorf("new asks for a fingerprint: %q", r.stdout)
		}
	}
	dir := filepath.Join(t.TempDir(), "ada")
	r := apRun(t, apClock, "new", "--no-earlier-key", dir)
	if _, err := os.Stat(dir); r.code != ExitUsage || !strings.Contains(r.stderr, "give --template personal with it") || err == nil {
		t.Errorf("without the template: (%d, %q), %v", int(r.code), r.stderr, err)
	}
}
