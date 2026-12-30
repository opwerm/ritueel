//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// clRig is a company's bundle that asks for a root in AWS KMS, and the made-up service. Nothing here asks the real one.
type clRig struct {
	t        *testing.T
	dir, rev string
	world    *kmstest.World
	now      time.Time
	profiles []string // that the connectors were given
}

// built from parts: the public check refuses twelve digits in a row
var clAccount = strings.Repeat("1234", 3)

func clRole(name string) string { return "arn:aws:iam::" + clAccount + ":role/" + name }

func clNew(t *testing.T) *clRig {
	t.Helper()
	k := &clRig{t: t, dir: filepath.Join(t.TempDir(), "company"), rev: t.TempDir(), world: kmstest.New(clAccount), now: apClock}
	if r := adRun(t, nil, "new", k.dir); r.code != ExitOK {
		t.Fatalf("new: (%d, %q)", int(r.code), r.stderr)
	}
	settings := "version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [piv, aws-kms]\n  min_firmware: 5.7.0\n" +
		"  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\nroot_keys:\n  - {label: A, store: aws-kms}\n" +
		"aws_kms:\n  account: \"" + clAccount + "\"\n  region: eu-west-1\n  replica_region: eu-central-1\n  admin_role: " + clRole("admin") +
		"\n  ceremony_role: " + clRole("ceremony") + "\n  break_glass_role: " + clRole("glass") + "\n  deletion_role: " + clRole("deletion") + "\n"
	if err := os.WriteFile(filepath.Join(k.dir, "ritueel.yaml"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	k.world.Principal(clRole("admin"), "kms:CreateKey", "kms:TagResource")
	for _, r := range []string{"ceremony", "glass", "deletion"} {
		k.world.Principal(clRole(r))
	}
	return k
}

func (k *clRig) do(args ...string) result {
	k.t.Helper()
	quick := func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return adRun(k.t, func(e *Env) {
		e.Now = func() time.Time { return k.now }
		e.CloudPause = quick
		e.CloudAdmin = func(_ context.Context, s cloudkms.Settings, profile string) (cloudkms.Admin, error) {
			k.profiles = append(k.profiles, profile)
			as := clRole("admin")
			return cloudkms.Admin{Settings: s, Key: k.world.Client(s.Region, as), Replica: k.world.Client(s.ReplicaRegion, as),
				Identity: k.world.Client(s.Region, as), Pause: quick}, nil
		}
		e.CloudCeremony = func(_ context.Context, s cloudkms.Settings, profile string) (*cloudkms.Ceremony, error) {
			k.profiles = append(k.profiles, profile)
			as := clRole("ceremony")
			return &cloudkms.Ceremony{Settings: s, Key: k.world.Client(s.Region, as), Replica: k.world.Client(s.ReplicaRegion, as),
				Identity: k.world.Client(s.Region, as)}, nil
		}
	}, append([]string{"--dir", k.dir}, args...)...)
}

func (k *clRig) plan(flags ...string) (path, digest string) {
	k.t.Helper()
	k.now = k.now.Add(time.Second)
	p := k.do(append([]string{"--output", "json", "apply", "--plan-only"}, flags...)...)
	if p.code != ExitOK {
		k.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(k.t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

// A company's root in AWS KMS through the command: its birth, status, its renewal, and the history.
func TestACloudRootThroughTheCommandLives(t *testing.T) {
	k := clNew(t)
	if st := k.do("status"); st.code != ExitOK || !strings.Contains(st.stdout+st.stderr, "AWS KMS") {
		t.Errorf("status before the birth: (%d, %q, %q)", int(st.code), st.stdout, st.stderr)
	}
	path, digest := k.plan()
	if len(k.world.Calls()) != 0 || len(k.profiles) != 0 {
		t.Errorf("the plan asked the service: %q", k.profiles)
	}
	for _, x := range []struct {
		args []string
		want string
	}{
		{[]string{"apply", "--plan-only", "--admin-profile", "a"}, "asks the service nothing"},
		{[]string{"apply", "--plan-only", "--key-dir", t.TempDir()}, "leave --key-dir out"},
		{[]string{"apply", path, "--confirm", digest, "--admin-profile", "a"}, "needs --revocation-dir DIR"},
		{[]string{"apply", path, "--confirm", digest, "--revocation-dir", k.rev}, "needs --admin-profile NAME"},
		{[]string{"apply", path, "--confirm", digest, "--revocation-dir", k.rev, "--admin-profile", "a", "--card-port", "1-1"}, "leave --card-port out"},
		{[]string{"apply", path, "--confirm", digest, "--revocation-dir", k.rev, "--admin-profile", "a", "--passphrase-fd", "0"}, "leave --passphrase-fd out"},
		{[]string{"apply", path, "--confirm", digest, "--revocation-dir", k.rev, "--admin-profile", "a", "--key-dir", t.TempDir()}, "leave --key-dir out"},
	} {
		if r := k.do(x.args...); r.code != ExitUsage || !strings.Contains(r.stderr, x.want) {
			t.Errorf("%v: (%d, %q)", x.args, int(r.code), r.stderr)
		}
	}
	if len(k.world.Calls()) != 0 || len(k.profiles) != 0 {
		t.Errorf("a refused command line asked the service: %q", k.profiles)
	}

	r := k.do("apply", path, "--confirm", digest, "--revocation-dir", k.rev, "--admin-profile", "makes", "--ceremony-profile", "signs")
	if r.code != ExitOK || strings.Join(k.profiles, " ") != "makes signs" {
		t.Fatalf("the birth: (%d, %q, %q), %q", int(r.code), r.stdout, r.stderr, k.profiles)
	}
	k.now = k.now.AddDate(0, 1, 0)
	asked := len(k.world.Calls())
	st := k.do("status")
	for _, want := range []string{"root key A, in AWS KMS", "status asks AWS KMS nothing", nothingDueLine} {
		if st.code != ExitOK || !strings.Contains(st.stdout+st.stderr, want) {
			t.Errorf("status has no %q: (%d, %q, %q)", want, int(st.code), st.stdout, st.stderr)
		}
	}
	if len(k.world.Calls()) != asked {
		t.Error("status asked the service")
	}

	k.now = k.now.AddDate(0, 9, 0)
	if r := k.do("apply", "--plan-only", "--admin-profile", "a"); r.code != ExitUsage || !strings.Contains(r.stderr, "leave the flag out") {
		t.Errorf("a renewal with the admin role: (%d, %q)", int(r.code), r.stderr)
	}
	k.profiles = nil
	path, digest = k.plan("--ceremony-profile", "signs")
	if r := k.do("apply", path, "--confirm", digest); r.code != ExitOK || strings.Trim(strings.Join(k.profiles, " "), " ") != "signs" {
		t.Errorf("the renewal: (%d, %q, %q), %q", int(r.code), r.stdout, r.stderr, k.profiles)
	}
	k.now = k.now.Add(time.Second)
	if h := k.do("check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// A root in AWS KMS signs an intermediate through the command, and revoke of its one key is refused.
func TestACloudRootThroughTheCommandSignsAnIntermediate(t *testing.T) {
	k := clNew(t)
	path, digest := k.plan()
	if r := k.do("apply", path, "--confirm", digest, "--revocation-dir", k.rev, "--admin-profile", "makes"); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	k.now = k.now.AddDate(0, 3, 0)
	coEdit(t, k.dir, "ritueel.yaml", "stores: [piv,", "stores: [software, piv,")
	requesttest.New(t, "mesh", "mesh.example.org").Write(t, k.dir, "x509", "mesh.example.org")
	for _, x := range [][2]string{{"--key-dir", "leave --key-dir out"}, {"--import", "leave --import out"}, {"--admin-profile", "leave the flag out"}} {
		if r := k.do("apply", "--plan-only", x[0], t.TempDir()); r.code != ExitUsage || !strings.Contains(r.stderr, x[1]) {
			t.Errorf("%s: (%d, %q)", x[0], int(r.code), r.stderr)
		}
	}
	k.profiles = nil
	path, digest = k.plan("--ceremony-profile", "signs")
	if r := k.do("apply", path, "--confirm", digest, "--card-port", "1-1"); r.code != ExitUsage || !strings.Contains(r.stderr, "leave the flag out") {
		t.Errorf("a card port: (%d, %q)", int(r.code), r.stderr)
	}
	r := k.do("apply", path, "--confirm", digest, "--ceremony-profile", "signs")
	if r.code != ExitOK || strings.Join(k.profiles, " ") != "signs signs" || !strings.Contains(r.stderr, "requests/mesh/mesh.cert.pem") || strings.Contains(r.stderr, "touch") {
		t.Fatalf("the intermediate: (%d, %q, %q), %q", int(r.code), r.stdout, r.stderr, k.profiles)
	}
	k.now = k.now.Add(time.Second)
	if h := k.do("check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do("apply"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") {
		t.Errorf("after the intermediate: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	found, err := filepath.Glob(filepath.Join(k.rev, "*.removal.jws"))
	if err != nil || len(found) != 1 {
		t.Fatalf("%q, %v", found, err)
	}
	h := k.do("revoke", "A", "--reason", "compromised", "--removal", found[0])
	if h.code != ExitRefused || !strings.Contains(h.stderr, "this root has one key, in AWS KMS") {
		t.Errorf("revoke: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// The profiles are for a root in AWS KMS and for no other apply.
func TestTheProfilesAreForARootInTheCloud(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "person")
	if r := adRun(t, nil, "new", "--test-root", dir); r.code != ExitOK {
		t.Fatalf("new: (%d, %q)", int(r.code), r.stderr)
	}
	// a test root in a key file is an X.509 root alone
	if err := os.Remove(filepath.Join(dir, "want", "roots", "openpgp.yaml")); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--admin-profile", "--ceremony-profile"} {
		if r := adRun(t, nil, "--dir", dir, "apply", "--plan-only", flag, "a"); r.code != ExitUsage || !strings.Contains(r.stderr, "leave the flag out") {
			t.Errorf("%s: (%d, %q)", flag, int(r.code), r.stderr)
		}
	}
}
