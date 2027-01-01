//go:build linux

package cli

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// The goal of a software key with its signing key in AWS KMS at a terminal, with model cards and the made-up service: the
// account and the roles are asked, the profile is named, and the command says what the release workflow needs. The admin role
// alone is used.
func TestMakeSoftwareWithASigningKeyInAWSAtATerminal(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	w := kmstest.New(clAccount)
	w.Principal(clRole("admin"), "kms:CreateKey", "kms:TagResource")
	for _, name := range []string{"signing", "deletion"} {
		w.Principal(clRole(name))
	}
	answers := map[string]string{
		"Type the number of the account": clAccount, "Type the Region of the key": "eu-west-1",
		"Type the ARN of the admin role": clRole("admin"), "Type the ARN of the signing role": clRole("signing"),
		"Type the ARN of the deletion role": clRole("deletion"), "Type the name of your profile for the admin role": "my-admin",
	}
	p := &mgPerson{t: t, m: m, say: func(news string) (string, bool) {
		for prompt, line := range answers {
			if strings.HasPrefix(mgLast(news), prompt) {
				return line, true
			}
		}
		if strings.HasPrefix(mgLast(news), "Type a number from 1 to 3") {
			return "2", true // the signing key: in a cloud key service
		}
		return mgSoftware(news)
	}}
	term := &mgTerm{p: p}
	quick := func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	r := adRun(t, func(e *Env) {
		e.Goals, e.Home, e.Terminal, e.Stdin, e.StdinIsTerminal, e.Now = m.computer(), m.home, term, p, true, m.clock
		stderr := e.Stderr
		e.Stderr = io.MultiWriter(stderr, p)
		e.CloudPause = quick
		e.CloudSigningAdmin = func(_ context.Context, s cloudkms.SigningSettings, profile string) (cloudkms.SigningAdmin, error) {
			if profile != "my-admin" {
				return cloudkms.SigningAdmin{}, cloudkms.ErrNoCredentials
			}
			client := w.Client(s.Region, clRole("admin"))
			return cloudkms.SigningAdmin{Settings: s, Key: client, Identity: client, Pause: quick}, nil
		}
	}, "keys", "make", "software", "--place", "cards")
	t.Logf("%s\n%s", p.all.String(), r.stdout)
	if r.code != ExitOK {
		t.Fatalf("(%d, %q)", int(r.code), r.stderr)
	}
	mgNoSecret(t, r, term)
	for _, words := range []string{
		"USD 1 a month", "This was never run against the real AWS KMS.", "is signed in as", "Signing role: " + clRole("signing"),
		"audit trail", "Your software key is made.",
	} {
		if !strings.Contains(r.stderr, words) {
			t.Errorf("not said: %q", words)
		}
	}
	if n := len(w.ARNs()); n != 1 {
		t.Errorf("%d keys were made", n)
	}
}
