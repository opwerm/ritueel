//go:build linux

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// `ritueel keys make root --place cloud`, `keys sign intermediate` and `keys renew` for a root in AWS KMS, on a made-up
// service and the made-up computer of `keys make gpg`. The names start with mg.

// mgCloud is a made-up account of AWS: the profile of each role gives a session of it.
func mgCloud() *kmstest.World {
	w := kmstest.New(clAccount)
	w.Principal(clRole("admin"), "kms:CreateKey", "kms:TagResource")
	for _, name := range []string{"ceremony", "glass", "deletion"} {
		w.Principal(clRole(name))
	}
	return w
}

// mgRunCloud is mgRun with the sessions of the made-up account.
func mgRunCloud(t *testing.T, m *mgComputer, w *kmstest.World, say func(string) (string, bool), args ...string) (result, *mgPerson) {
	t.Helper()
	quick := func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	answers := map[string]string{
		"Type the number of the account": clAccount, "Type the Region of the key": "eu-west-1", "Type the Region of the copy": "eu-central-1",
		"Type the ARN of the admin role": clRole("admin"), "Type the ARN of the ceremony role": clRole("ceremony"),
		"Type the ARN of the break-glass role": clRole("glass"), "Type the ARN of the deletion role": clRole("deletion"),
		"Type the name of your profile for the admin role": "my-admin", "Type the name of your profile for the ceremony role": "my-ceremony",
	}
	p := &mgPerson{t: t, m: m, say: func(news string) (string, bool) {
		if say != nil {
			if line, ok := say(news); ok {
				return line, true
			}
		}
		for prompt, line := range answers {
			if strings.HasPrefix(mgLast(news), prompt) {
				return line, true
			}
		}
		return mgRoot(news)
	}}
	term := &mgTerm{p: p}
	return adRun(t, func(e *Env) {
		e.Goals, e.Home, e.Terminal, e.Stdin, e.StdinIsTerminal, e.Now = m.computer(), m.home, term, p, true, m.clock
		stderr := e.Stderr
		e.Stderr = io.MultiWriter(stderr, p)
		e.CloudPause = quick
		e.CloudAdmin = func(_ context.Context, s cloudkms.Settings, profile string) (cloudkms.Admin, error) {
			if profile != "my-admin" {
				return cloudkms.Admin{}, cloudkms.ErrNoCredentials
			}
			as := clRole("admin")
			return cloudkms.Admin{Settings: s, Key: w.Client(s.Region, as), Replica: w.Client(s.ReplicaRegion, as),
				Identity: w.Client(s.Region, as), Pause: quick}, nil
		}
		e.CloudCeremony = func(_ context.Context, s cloudkms.Settings, profile string) (*cloudkms.Ceremony, error) {
			if profile != "my-ceremony" {
				return nil, cloudkms.ErrNoCredentials
			}
			as := clRole("ceremony")
			return &cloudkms.Ceremony{Settings: s, Key: w.Client(s.Region, as), Replica: w.Client(s.ReplicaRegion, as),
				Identity: w.Client(s.Region, as)}, nil
		}
	}, args...), p
}

func TestARootInAWSAtATerminal(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	w := mgCloud()

	r, p := mgRunCloud(t, m, w, nil, "keys", "make", "root", "--place", "cloud")
	t.Logf("%s\n%s", p.all.String(), r.stdout)
	if r.code != ExitOK {
		t.Fatalf("make: (%d, %q)", int(r.code), r.stderr)
	}
	for _, words := range []string{
		"This version makes a test root only.", "USD 1 a month", "AWS account " + clAccount, "is signed in as", "Your certificate root is made.",
	} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("make: no %q", words)
		}
	}
	for _, words := range []string{" apply --revocation-dir ", "--admin-profile my-admin --ceremony-profile my-ceremony", "costs money"} {
		if !strings.Contains(r.stdout, words) {
			t.Errorf("same as: no %q in %s", words, r.stdout)
		}
	}
	if _, err := os.Stat(filepath.Join(m.sticks[0], "quokka-lab-root.pem")); err != nil {
		t.Error(err)
	}
	keys := len(w.ARNs())

	m.now = m.now.AddDate(0, 10, 0)
	r, p = mgRunCloud(t, m, w, nil, "keys", "renew")
	t.Logf("%s\n%s", p.all.String(), r.stdout)
	if r.code != ExitOK {
		t.Fatalf("renew: (%d, %q)", int(r.code), r.stderr)
	}
	for _, words := range []string{"New last day", "install the new root certificate"} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("renew: no %q", words)
		}
	}
	if strings.Contains(r.stderr, "root card") || !strings.Contains(r.stdout, "--ceremony-profile my-ceremony") {
		t.Errorf("renew: %s\n%s", r.stderr, r.stdout)
	}
	if len(w.ARNs()) != keys {
		t.Errorf("keys: %d, then %d", keys, len(w.ARNs()))
	}

	csr := filepath.Join(m.dir, "documents", "mesh.csr.pem")
	for path, data := range requesttest.NewPlain(t, "mesh").Files() {
		if err := os.WriteFile(filepath.Join(m.dir, "documents", filepath.Base(path)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, p = mgRunCloud(t, m, w, func(news string) (string, bool) {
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
	t.Logf("%s\n%s", p.all.String(), r.stdout)
	if r.code != ExitOK {
		t.Fatalf("sign: (%d, %q)", int(r.code), r.stderr)
	}
	if !strings.Contains(r.stdout, "--ceremony-profile my-ceremony") || strings.Contains(r.stdout, "--admin-profile") || strings.Contains(r.stdout, "root cards") {
		t.Errorf("sign: same as %s", r.stdout)
	}

	// the certificate of the service is due with the root, and no new request came: refused before any sign-in
	m.now = m.now.AddDate(0, 10, 0)
	r, _ = mgRunCloud(t, m, w, nil, "keys", "renew")
	if r.code == ExitOK || !strings.Contains(r.stderr, "--allow-missing") {
		t.Errorf("a renewal without the request: (%d, %q)", int(r.code), r.stderr)
	}
}
