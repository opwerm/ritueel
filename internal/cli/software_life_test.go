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

// The key for software through the command and from the word new on, with no key directory. The names have Software.

// swBundle is the bundle that new makes for a key for software, with a name, an address and the two root cards written.
func swBundle(t *testing.T) *rcaRig {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "bundle")
	if r := apRun(t, apClock, "new", "--template", "software", dir); r.code != ExitOK {
		t.Fatalf("new: (%d, %q)", int(r.code), r.stderr)
	}
	c := &acCase{rcCase: &rcCase{t: t, root: root, bundle: dir}, now: apClock}
	toReplace(c, wanted.SettingsPath, "name: Example", "name: Quokka Tools")
	for _, path := range []string{wanted.SettingsPath, leRoot, leRoot} {
		toReplace(c, path, "release@example.org", "releases@example.org")
	}
	for name, serial := range map[string]string{"root-b": "202", "root-a": "101"} {
		c.put("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\n")
	}
	return &rcaRig{c: c, card: rootcardtest.New(t, rootcardtest.Options{Serial: 101, PIN: rcaPIN}),
		mg: mgmtcardtest.New(mgmtcardtest.Options{Serial: 101}), ports: []string{rcaPort}}
}

func TestNewForASoftwareKey(t *testing.T) {
	for _, test := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "tools")
		args := []string{"new", "--template", "software", dir}
		if test {
			args = slices.Insert(args, 1, "--test-root")
		}
		r := apRun(t, apClock, args...)
		if r.code != ExitOK || r.stderr != "" || !strings.Contains(r.stdout, "write a card file for each of your two root cards") || strings.Contains(r.stdout, "TEST ONLY") != test {
			t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
		// the starter is refused until its examples are replaced
		if r = apRun(t, apClock, "--dir", dir, "apply", "--plan-only"); r.code == ExitOK || !strings.Contains(r.stderr, "replace the example") {
			t.Errorf("the plan of an untouched starter: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
	}
	dir := filepath.Join(t.TempDir(), "tools")
	r := apRun(t, apClock, "new", "--template", "software", "--no-earlier-key", dir)
	if _, err := os.Stat(dir); r.code != ExitUsage || err == nil {
		t.Errorf("with --no-earlier-key: (%d, %q), %v", int(r.code), r.stderr, err)
	}
}

// The root cards are adopted and the two keys are born through the command, with no key directory, and status and check history read the result.
func TestTheBirthOfASoftwareKeyThroughTheCommand(t *testing.T) {
	m := mkbOn(t, swBundle(t))
	if r := m.run(crTerm(), nil, "status"); r.code != ExitOK || !strings.Contains(r.stdout, softwareNoKeyWords) || !strings.Contains(r.stdout, softwareNotBuilt) {
		t.Errorf("status before the birth: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	m.k.c.now = m.k.c.now.Add(time.Second)
	m.path, m.digest = m.k.plan()
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	m.k.c.now = m.k.c.now.Add(time.Second)
	for _, args := range [][]string{{"status"}, {"apply"}, {"check", "history"}} {
		r := m.run(crTerm(), nil, args...)
		if r.code != ExitOK {
			t.Errorf("%v: (%d, %q, %q)", args, int(r.code), r.stdout, r.stderr)
		}
		neWords(t, strings.Join(args, " "), r.stdout+r.stderr)
		if args[0] == "status" && (!strings.Contains(r.stdout, softwareNotBuilt) || strings.Contains(r.stdout, "you had no key") || strings.Contains(r.stdout, "due under key")) {
			t.Errorf("status: %q", r.stdout)
		}
		t.Log(r.stdout)
	}
}
