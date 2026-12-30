//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// mgSign runs `ritueel keys sign intermediate` with a person who has the plain request of OpenBao in the file csr. same is
// what they say about the fingerprint.
func mgSign(t *testing.T, m *mgComputer, csr, same string) (result, *mgPerson) {
	t.Helper()
	p := &mgPerson{t: t, m: m, say: func(news string) (string, bool) {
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
			return same, true
		}
		return "", false
	}}
	return mgRun(t, m, p, &mgTerm{p: p}, []string{"keys", "sign", "intermediate"}), p
}

func TestSignIntermediateWithoutARootSaysSo(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	r, _ := mgSign(t, m, "", "yes")
	if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "ritueel keys make root") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
}

func TestSignIntermediateFromStartToEnd(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if r, _, _ := mgMakeRoot(t, m, nil); r.code != ExitOK {
		t.Fatalf("the root: (%d, %q)", int(r.code), r.stderr)
	}
	csr := filepath.Join(m.dir, "documents", "mesh.csr.pem")
	for path, data := range requesttest.NewPlain(t, "mesh").Files() {
		if err := os.WriteFile(filepath.Join(m.dir, "documents", filepath.Base(path)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// a no signs nothing
	r, _ := mgSign(t, m, csr, "no")
	if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "nothing was signed") {
		t.Fatalf("after a no: (%d, %q)", int(r.code), r.stderr)
	}

	r, p := mgSign(t, m, csr, "yes")
	if r.code != ExitOK {
		t.Fatalf("(%d, %q, %q)", int(r.code), r.stderr, r.stdout)
	}
	all := p.all.String()
	for _, want := range []string{
		testOnlySignWords, "Fingerprint of the key in the request:", "Your root signed the certificate of mesh.", "Same as:", " apply",
	} {
		if !strings.Contains(all+r.stdout, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(r.stderr, mgRootPIN) || strings.Contains(r.stdout, mgRootPIN) {
		t.Error("the PIN was shown")
	}
	if _, err := os.Stat(filepath.Join(m.sticks[0], "mesh.cert.pem")); err != nil {
		t.Error(err)
	}
}

const testOnlySignWords = "This version signs with test keys on test cards only."
