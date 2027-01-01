//go:build linux && !offline

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

// The standby key of a key for software is not sent without --key either. The keyring file that the software carries holds both keys (record 0019,
// rule 4), and publish does not change it.
func TestPublishKeepsTheStandbyOfASoftwareKey(t *testing.T) {
	m := mkbOn(t, swBundle(t))
	m.k.c.now = m.k.c.now.Add(time.Second)
	m.path, m.digest = m.k.plan()
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	w, config := servertest.New(publish.OpenPGPOrg, publish.Ubuntu), filepath.Join(t.TempDir(), "ritueel")
	publishRun := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), append([]string{"--dir", m.k.c.bundle, "keys", "publish"}, args...), Env{
			Stdin: strings.NewReader("yes\n"), Stdout: &stdout, Stderr: &stderr, StdinIsTerminal: true,
			Now: func() time.Time { return m.k.c.now.Add(time.Hour) }, Network: w, ConfigDir: config,
		})
		if code != ExitOK {
			t.Fatalf("publish %v: (%d)\n%s%s", args, int(code), stderr.String(), stdout.String())
		}
		return stderr.String() + stdout.String()
	}
	before := len(rings(t, m.k.c.bundle))
	out := publishRun()
	if len(w.At(publish.Ubuntu).Keys) != 1 || !strings.Contains(out, "is not there, as it should be. ritueel sends a standby key only when you name it") {
		t.Errorf("%d keys were sent:\n%s", len(w.At(publish.Ubuntu).Keys), out)
	}
	if out := publishRun(); !strings.Contains(out, "There is nothing to send.") {
		t.Errorf("a second run:\n%s", out)
	}
	if after := len(rings(t, m.k.c.bundle)); before == 0 || after != before {
		t.Errorf("the files of the bundle: %d, and %d before", after, before)
	}
}

// rings are the names of the files of the trust folder.
func rings(t *testing.T, dir string) (names []string) {
	t.Helper()
	sets, err := os.ReadDir(dir + "/trust")
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range sets {
		files, err := os.ReadDir(dir + "/trust/" + set.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			names = append(names, set.Name()+"/"+f.Name())
		}
	}
	return names
}
