package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The build with the tag offline has no word publish and no network client of ritueel (record 0011, rule 3), and the usual
// build has both. Nothing here asks a server: publish --servers reads a list from the disk.
func TestTheOfflineBuildHasNoPublish(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not on PATH: cannot build the program for this test")
	}
	readSources(t)
	for _, tc := range []struct {
		tags string
		has  bool
	}{{"", true}, {"offline", false}} {
		run := func(name string, args ...string) (string, error) {
			cmd := exec.CommandContext(t.Context(), name, args...)
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local", "XDG_CONFIG_HOME="+t.TempDir())
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		deps, err := run(goBin, "list", "-tags", tc.tags, "-deps", "ritueel.id/ritueel/cmd/ritueel")
		if err != nil {
			t.Fatalf("go list: %v\n%s", err, deps)
		}
		if got := strings.Contains(deps, "ritueel.id/ritueel/internal/publish/web\n"); got != tc.has {
			t.Errorf("tags %q: the client is linked: %v", tc.tags, got)
		}
		exe := filepath.Join(t.TempDir(), "ritueel")
		if out, err := run(goBin, "build", "-tags", tc.tags, "-o", exe, "ritueel.id/ritueel/cmd/ritueel"); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		out, err := run(exe, "keys", "publish", "--servers")
		if (err == nil) != tc.has || strings.Contains(out, "keyserver.ubuntu.com") != tc.has {
			t.Errorf("tags %q: keys publish --servers: %v\n%s", tc.tags, err, out)
		}
		if !tc.has && !strings.Contains(out, "built without the network") {
			t.Errorf("tags %q: the word is absent, and the text does not say so:\n%s", tc.tags, out)
		}
	}
}
