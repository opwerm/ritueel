//go:build linux

package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// A signing key in AWS KMS of a key for software through the command, with a simulated root card and the made-up service: the flag of the admin role, the
// one question for the PIN, and what the later commands say.
func TestASigningKeyInTheCloudThroughTheCommand(t *testing.T) {
	m := mkbOn(t, swBundle(t))
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	c, world := m.k.c, kmstest.New(clAccount)
	world.Principal(clRole("key-admin"), "kms:CreateKey", "kms:TagResource")
	for _, name := range []string{"key-deletion", "release"} {
		world.Principal(clRole(name))
	}
	var profiles []string
	edit := func(e *Env) {
		m.root(e)
		quick := func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
		e.CloudPause = quick
		e.CloudSigningAdmin = func(_ context.Context, s cloudkms.SigningSettings, profile string) (cloudkms.SigningAdmin, error) {
			profiles = append(profiles, profile)
			client := world.Client(s.Region, clRole("key-admin"))
			return cloudkms.SigningAdmin{Settings: s, Key: client, Identity: client, Pause: quick}, nil
		}
	}
	c.now = c.now.Add(time.Minute)
	if r := m.run(nil, edit, "apply", "--plan-only", "--admin-profile", "makes"); r.code != ExitUsage || !strings.Contains(r.stderr, cloudNoAdmin) {
		t.Errorf("the flag with nothing to make: (%d, %q)", int(r.code), r.stderr)
	}

	toReplace(c, "ritueel.yaml", "stores: [", "stores: [aws-kms, ")
	toReplace(c, "ritueel.yaml", "policy:\n", "signing_keys:\n  - name: release-2027-01\n    store: aws-kms\n    account: \""+clAccount+"\"\n    region: eu-west-1\n    admin_role: "+
		clRole("key-admin")+"\n    signing_role: "+clRole("release")+"\n    deletion_role: "+clRole("key-deletion")+"\npolicy:\n")
	if r := m.run(nil, edit, "apply", "--plan-only", "--admin-profile", "makes"); r.code != ExitUsage || !strings.Contains(r.stderr, cloudSignAsks) {
		t.Errorf("the plan with the admin role: (%d, %q)", int(r.code), r.stderr)
	}
	p := m.run(nil, edit, "--output", "json", "apply", "--plan-only")
	if p.code != ExitOK {
		t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	if len(world.Calls()) != 0 || len(profiles) != 0 {
		t.Errorf("the plan asked the service: %q", profiles)
	}
	plan := apObject(t, p.stdout)["plan"].(map[string]any)
	run := []string{"apply", plan["path"].(string), "--confirm", plan["sha256"].(string)}
	if r := m.run(nil, edit, append(run, "--ceremony-profile", "signs")...); r.code != ExitUsage || !strings.Contains(r.stderr, cloudNoCeremony) {
		t.Errorf("the flag of a cloud root: (%d, %q)", int(r.code), r.stderr)
	}

	term := crTerm(rcaPIN)
	r := m.run(term, edit, append(run, "--admin-profile", "makes")...)
	if r.code != ExitOK || term.asked != 1 {
		t.Fatalf("the ceremony: (%d, %q, %q)", int(r.code), r.stderr, term.written)
	}
	for _, profile := range profiles {
		if profile != "makes" {
			t.Errorf("a session of the profile %q", profile)
		}
	}
	if len(profiles) == 0 || len(world.ARNs()) != 1 {
		t.Fatalf("the sessions %q made the keys %v", profiles, world.ARNs())
	}
	c.now = c.now.Add(time.Minute)
	asked := len(world.Calls())
	for _, args := range [][]string{{"status"}, {"check", "history"}, {"apply"}} {
		r := m.run(crTerm(), edit, args...)
		if r.code != ExitOK {
			t.Errorf("%v: (%d, %q, %q)", args, int(r.code), r.stdout, r.stderr)
		}
		neWords(t, strings.Join(args, " "), r.stdout+r.stderr)
		if args[0] == "status" && (!strings.Contains(r.stdout, "its key is in AWS KMS: "+world.ARNs()[0]) || !strings.Contains(r.stdout, softwareNotBuilt)) {
			t.Errorf("status: %q", r.stdout)
		}
	}
	if len(world.Calls()) != asked {
		t.Error("a later command asked the service")
	}
}
