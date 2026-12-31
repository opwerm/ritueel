//go:build linux

package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// endsA is the end of the root key A through the command, after the adding of the key that replaces it: the words of the
// overlap, the flags that do not belong to it, the run with three cards at a pseudo terminal, and the words after it.
func (k *coRig) endsA() {
	t := k.m.k.c.t
	t.Helper()
	if h := k.do(nil, "status"); !strings.Contains(h.stdout, "root key A") || strings.Contains(h.stdout, "ended root key") {
		t.Errorf("status in the overlap: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	// the day that the person named is over in UTC
	k.m.k.c.now = k.m.k.c.now.AddDate(0, 0, 41)
	if h := k.do(nil, "status"); strings.Contains(h.stdout, nothingDueLine) || !strings.Contains(h.stdout, "ritueel apply") {
		t.Errorf("status after the day: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}

	for _, x := range []struct {
		args []string
		want string
	}{
		{[]string{"apply", "--plan-only", "--key-dir", t.TempDir()}, retireKeyDir},
		{[]string{"apply", "--plan-only", "--import", "key.asc"}, retireImport},
		{[]string{"apply", "--plan-only", "--with", "root-b", "--reason", "why"}, "--with and --reason"},
		{[]string{"apply", "--with", "root-b", "--reason", "why"}, "--with and --reason"},
		{[]string{"apply", "--key-dir", t.TempDir()}, retireKeyDir},
		{[]string{"apply", "--import", "key.asc"}, retireImport},
		{[]string{"apply", "--passphrase-fd", "0"}, retireNoDescriptor},
		{[]string{"apply"}, retireNoTerminal},
		{[]string{"apply", "--revocation-dir", t.TempDir()}, "--revocation-dir"},
		{[]string{"apply", "--recovery-software", "pair.age"}, "leave the flag out"},
		{[]string{"apply", "--allow-missing", "root-a"}, "--allow-missing"},
	} {
		if r := k.do(nil, x.args...); r.code == ExitOK || !strings.Contains(r.stderr, x.want) {
			t.Errorf("%v: (%d, %q, %q)", x.args, int(r.code), r.stdout, r.stderr)
		}
	}

	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	p := k.do(nil, "apply", "--plan-only")
	for _, want := range []string{
		"needs 3 root cards, one after the other: root-a (key A), root-b (key B), root-c (key C)",
		"ENDS THE ROOT KEY A of the company's root, for ever",
		"the key C was made to replace it",
	} {
		if p.code != ExitOK || !strings.Contains(p.stderr, want) {
			t.Errorf("no %q in the plan: (%d, %q)", want, int(p.code), p.stderr)
		}
	}
	path, digest := k.plan()
	r, shown := k.atTerminal("--output", "json", "apply", path, "--confirm", digest)
	if r.code != ExitOK {
		t.Fatalf("the end: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	for _, secret := range []string{rcaPIN, mkbPIN, mkbPINNew, "\x1b[?1049h"} { // no PIN and no screen of a paper
		if strings.Contains(r.stdout+shown, secret) {
			t.Error("a PIN, or the screen of a paper, is in the output")
		}
	}
	if out := apObject(t, r.stdout); fmt.Sprint(out["trust_sequence"]) != "3" {
		t.Errorf("the object: %v", out)
	}
	if want := "ceremony " + filepath.Base(filepath.Dir(path)) + " is recorded"; !strings.Contains(shown, want) {
		t.Errorf("no %q in %q", want, shown)
	}

	k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "apply"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") {
		t.Errorf("after the end: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "status"); !strings.Contains(h.stdout, "ended root key A, on the card root-a, and C is in its place: it ended in good order") {
		t.Errorf("status after the end: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

func TestTheWordsOfARefusedEndNameTheFlag(t *testing.T) {
	for flag, words := range map[string]string{"--key-dir": retireKeyDir, "--passphrase-fd": retireNoDescriptor, "--import": retireImport} {
		if !strings.Contains(words, "ends a root key") || !strings.Contains(words, "leave "+flag+" out") {
			t.Errorf("%s: %s", flag, words)
		}
	}
}
