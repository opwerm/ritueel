//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// A root in AWS KMS at a terminal, stopped in each of its goals: the program ends, and the same command goes on from the
// plan file. The names start with mg.
func TestARootInAWSAtATerminalGoesOnAfterAStop(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	w := mgCloud()

	// run types "stop" at the first prompt that starts with at, and expects the command to go on with goal when it is typed
	// again. An empty at stops nowhere.
	run := func(step, at string, say func(string) (string, bool), args ...string) {
		t.Helper()
		stopped := false
		r, p := mgRunCloud(t, m, w, func(news string) (string, bool) {
			if !stopped && strings.HasPrefix(mgLast(news), at) {
				stopped = true
				return "stop", true
			}
			if say != nil {
				return say(news)
			}
			return "", false
		}, args...)
		if !stopped || r.code == ExitOK {
			t.Fatalf("%s: not stopped at %q: (%d, %q)\n%s", step, at, int(r.code), r.stderr, p.all.String())
		}
		r, p = mgRunCloud(t, m, w, say, args...)
		if r.code != ExitOK || !strings.Contains(r.stderr, "You have a goal that is not finished") {
			t.Fatalf("%s: does not go on: (%d, %q)\n%s", step, int(r.code), r.stderr, p.all.String())
		}
	}

	run("make", "Type the name of your profile for the admin role", nil, "keys", "make", "root", "--place", "cloud")
	keys := len(w.ARNs())
	if keys == 0 {
		t.Fatal("no key was made")
	}

	m.now = m.now.AddDate(0, 10, 0)
	// A renewal and a signature keep their plan from the page before the signature on, as with root cards.
	const beforeSignature = "Next the plan of this step is shown."
	run("renew", beforeSignature, nil, "keys", "renew")

	csr := ""
	for path, data := range requesttest.NewPlain(t, "mesh").Files() {
		to := filepath.Join(m.dir, "documents", filepath.Base(path))
		if err := os.WriteFile(to, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(to, ".csr.pem") {
			csr = to
		}
	}
	run("sign", beforeSignature, func(news string) (string, bool) {
		switch last := mgLast(news); {
		case strings.Contains(news, "Which program holds the key") && strings.HasPrefix(last, "Type a number from 1 to 3"):
			return "2", true
		case strings.HasPrefix(last, "Type the path of the request file"):
			return csr, true
		case strings.HasPrefix(last, "Type the names, such as"):
			return "mesh.example.org", true
		case strings.HasPrefix(last, "Is it for servers"):
			return "servers", true
		case strings.HasPrefix(last, "Does the service show the same?"):
			return "yes", true
		}
		return "", false
	}, "keys", "sign", "intermediate")

	if n := len(w.ARNs()); n != keys {
		t.Errorf("keys: %d, then %d", keys, n)
	}
}
