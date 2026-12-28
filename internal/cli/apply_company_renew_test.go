//go:build linux

package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// The yearly renewal of a company's root through the command, after its birth through the command.
func TestACompanyRootThroughTheCommandIsRenewed(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.m.k.c.now = k.m.k.c.now.AddDate(0, 10, 0)

	for _, x := range []struct {
		args []string
		want string
	}{
		{[]string{"apply", "--plan-only", "--key-dir", t.TempDir()}, "leave --key-dir out"},
		{[]string{"apply", "--plan-only", "--reason", "why"}, "give it with --with"},
		{[]string{"apply", "--plan-only", "--with", "root-b"}, "say why with --reason"},
		{[]string{"apply", path, "--with", "root-b", "--reason", "why"}, "a saved plan names its card already"},
		{[]string{"apply", "--plan-only", "--with", "root-a", "--with", "root-b"}, "--with is given once"},
		{[]string{"apply"}, "run it at a terminal"},
	} {
		if r := k.do(nil, x.args...); r.code != ExitUsage || !strings.Contains(r.stderr, x.want) {
			t.Errorf("%v: (%d, %q)", x.args, int(r.code), r.stderr)
		}
	}
	if r := k.do(nil, "apply", "--plan-only", "--with", "root-b", "--reason", "root-a is away"); r.code != ExitOK ||
		!strings.Contains(r.stderr, "on the root card root-b, serial 202") || !strings.Contains(r.stderr, "root-a is away") {
		t.Errorf("--with: (%d, %q)", int(r.code), r.stderr)
	}

	renewal, sum := k.plan()
	if r := k.do(crTerm(rcaPIN), "apply", renewal, "--confirm", sum, "--key-dir", t.TempDir()); r.code != ExitUsage {
		t.Errorf("a run with --key-dir: (%d, %q)", int(r.code), r.stderr)
	}
	r := k.do(crTerm(rcaPIN), "apply", renewal, "--confirm", sum)
	if r.code != ExitOK {
		t.Fatalf("the renewal: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	for _, want := range []string{"touch 3 of 3", "ceremony " + filepath.Base(filepath.Dir(renewal)) + " is recorded", "publish trust/2-", "next: copy the bundle to another disk or stick now"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("no %q in %q", want, r.stderr)
		}
	}
	if strings.Contains(r.stderr, rcaPIN) || strings.Contains(r.stdout, rcaPIN) {
		t.Error("the PIN was shown")
	}
	k.m.k.c.now = k.m.k.c.now.Add(1e9)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "apply"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") || !strings.Contains(h.stdout, "the card of the year is root-b") {
		t.Errorf("after the renewal: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}
