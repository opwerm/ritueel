package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// The test of sign release: a main key and a signing key made here, the signing key in the made-up service, and a
// folder with the file and the public key file.

var sgAccount = strings.Repeat("0123", 3) // not a real account

const (
	sgRegion  = "eu-central-1"
	sgFile    = "SHA256SUMS"
	sgPublic  = "release.asc"
	sgContent = "a digest  a file\n"
)

// digestSigner answers with r and s, as a card does.
type digestSigner struct{ key *ecdsa.PrivateKey }

func (s digestSigner) Sign(digest []byte) ([]byte, error) {
	r, v, err := ecdsa.Sign(rand.Reader, s.key, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	v.FillBytes(out[48:])
	return out, nil
}

type sgWorld struct {
	dir                string
	world              *kmstest.World
	role, arn          string
	ring               []byte // the public key file, binary
	main, signing      string // the fingerprints
	now, ends          time.Time
	connected          int
	regionOfConnection string
}

func sgMust[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func newSgWorld(t *testing.T) *sgWorld {
	t.Helper()
	w := &sgWorld{dir: t.TempDir(), now: time.Now().UTC().Truncate(time.Second)}
	ceremony := w.now.Add(-24 * time.Hour)
	born := ceremony.Add(-time.Hour)
	w.ends = ceremony.AddDate(1, 0, 0)
	mainKey, signing := kmstest.NewPrivate(), kmstest.NewPrivate()
	params := openpgp.PrimaryParams{
		Key: mainKey, CreationTime: born, CeremonyTime: ceremony, ExpiresAt: ceremony.AddDate(3, 0, 0),
		UserID: sgMust(openpgp.UserID("Example Test", "A", "release@example.org", true))(t),
	}
	cert := sgMust(openpgp.NewPrimary(nil, params))(t)
	primary := sgMust(openpgp.NewPrimaryKey(&mainKey.PublicKey, born))(t)
	sub := sgMust(openpgp.NewSubkey(&signing.PublicKey, born))(t)
	back := sgMust(openpgp.BackSign(digestSigner{signing}, sub, []*openpgp.PrimaryKey{primary}, born))(t)
	bound := sgMust(openpgp.BindSubkey(nil, openpgp.BindParams{Primary: params, Subkey: sub.Packet(), BackSig: back[0], Capability: "sign", ExpiresAt: w.ends}))(t)
	w.ring, w.main, w.signing = slices.Concat(cert, bound), primary.Fingerprint(), sub.Fingerprint()

	w.world = kmstest.New(sgAccount)
	w.role = "arn:aws:iam::" + sgAccount + ":role/release-sign"
	w.world.Principal(w.role)
	w.arn = w.world.Add(kmstest.Key{ID: "0a1b2c3d-1111-2222-3333-444455556666", Region: sgRegion, Private: signing, Policy: `{"Version":"2012-10-17","Statement":[
{"Effect":"Allow","Principal":{"AWS":"` + w.role + `"},"Action":["kms:DescribeKey","kms:GetPublicKey"],"Resource":"*"},
{"Effect":"Allow","Principal":{"AWS":"` + w.role + `"},"Action":"kms:Sign","Resource":"*","Condition":{"StringEquals":{"kms:SigningAlgorithm":"ECDSA_SHA_384","kms:MessageType":"DIGEST"}}}]}`})

	w.write(t, sgFile, []byte(sgContent))
	w.write(t, sgPublic, sgMust(openpgp.ArmourPublicKey(w.ring))(t))
	return w
}

func (w *sgWorld) path(name string) string { return filepath.Join(w.dir, name) }

func (w *sgWorld) write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(w.path(name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// files are the names and the contents of the folder.
func (w *sgWorld) files(t *testing.T) map[string]string {
	t.Helper()
	entries := sgMust(os.ReadDir(w.dir))(t)
	out := map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(w.path(e.Name()))
		if err != nil {
			data = []byte(err.Error())
		}
		out[e.Name()] = string(data)
	}
	return out
}

func (w *sgWorld) env(stdout, stderr *bytes.Buffer) Env {
	return Env{
		Stdout: stdout, Stderr: stderr, Build: testBuild, Now: func() time.Time { return w.now },
		SigningService: func(_ context.Context, region string) (cloudkms.SigningAPI, error) {
			w.connected++
			w.regionOfConnection = region
			return w.world.Client(region, w.role), nil
		},
	}
}

// args are the arguments of a right run, without the words.
func (w *sgWorld) args(more ...string) []string {
	return append([]string{w.path(sgFile), "--public", w.path(sgPublic), "--signing-key", w.signing, "--kms-key", w.arn}, more...)
}

func (w *sgWorld) run(t *testing.T, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env, p := guarded(t, w.env(&stdout, &stderr))
	args = append([]string{"sign", "release"}, args...)
	code := Run(t.Context(), args, env)
	p.ran(args, code)
	r := result{code: code, stdout: stdout.String(), stderr: stderr.String()}
	if strings.Contains(r.stdout+r.stderr, sgAccount) {
		t.Errorf("the output names the account: %s%s", r.stdout, r.stderr)
	}
	return r
}

// verifies holds a signature file to GnuPG and to sqv.
func (w *sgWorld) verifies(t *testing.T, name, content string) {
	t.Helper()
	sig := sgMust(os.ReadFile(w.path(name)))(t)
	if err := verifier.GPGVVerify(t, w.ring, sig, []byte(content), w.main); err != nil {
		t.Errorf("gpgv refuses %s: %v", name, err)
	}
	if err := verifier.SQVVerify(t, w.ring, sig, []byte(content), w.main, w.now.Add(time.Second)); err != nil {
		t.Errorf("sqv refuses %s: %v", name, err)
	}
}

func TestSignReleaseWritesASignatureThatGnuPGAndSqvVerify(t *testing.T) {
	w := newSgWorld(t)
	r := w.run(t, w.args()...)
	if r.code != ExitOK || r.stderr != "" {
		t.Fatalf("%d %q", r.code, r.stderr)
	}
	w.verifies(t, sgFile+".asc", sgContent)
	for _, want := range []string{"signed: " + sgFile + "\n", "signing key: " + w.signing + "\n", "main key: " + w.main + "\n", digest([]byte(sgContent)) + "  " + sgFile + "\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the output has no %q:\n%s", want, r.stdout)
		}
	}
	if got := w.files(t); len(got) != 3 {
		t.Errorf("the folder has %d files, want the file, the public key and the signature", len(got))
	}
	if info := sgMust(os.Stat(w.path(sgFile + ".asc")))(t); info.Mode().Perm()&0o600 != 0o600 || info.Mode().Perm()&0o022 != 0 {
		t.Errorf("the mode of the signature is %v", info.Mode())
	}
	if w.regionOfConnection != sgRegion || w.world.Count("Sign") != 1 {
		t.Errorf("Region %q, %d signatures", w.regionOfConnection, w.world.Count("Sign"))
	}
	for _, c := range w.world.Calls() {
		if !slices.Contains([]string{"DescribeKey", "GetPublicKey", "Sign"}, c.Action) {
			t.Errorf("the call %s", c.Action)
		}
	}
}

func TestSignReleaseGivesOneObjectAndTakesAnotherNameAndABigFile(t *testing.T) {
	w := newSgWorld(t)
	big := strings.Repeat("0123456789abcdef", 600_000) // longer than the files of a bundle may be
	w.write(t, sgFile, []byte(big))
	w.write(t, sgPublic, w.ring)
	r := w.run(t, w.args("--out", w.path("sums.sig"), "--output", "json")...)
	if r.code != ExitOK {
		t.Fatalf("%d %q", r.code, r.stderr)
	}
	w.verifies(t, "sums.sig", big)
	var got struct {
		Command     string        `json:"command"`
		Outcome     string        `json:"outcome"`
		Checked     []CheckedFile `json:"checked"`
		Artifacts   []ArtifactRef `json:"artifacts"`
		Fingerprint string        `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatal(err)
	}
	files := w.files(t)
	if got.Command != "sign" || got.Outcome != "done" || got.Fingerprint != w.signing ||
		!slices.Equal(got.Checked, []CheckedFile{{Name: sgFile, SHA256: digest([]byte(big))}, {Name: sgPublic, SHA256: digest(w.ring)}}) ||
		!slices.Equal(got.Artifacts, []ArtifactRef{{Path: w.path("sums.sig"), SHA256: digest([]byte(files["sums.sig"]))}}) {
		t.Errorf("the object is %s", r.stdout)
	}
}

func TestSignReleaseReplacesAFileOnlyWhenItIsAsked(t *testing.T) {
	w := newSgWorld(t)
	out := sgFile + ".asc"
	w.write(t, out, []byte("the signature of last week\n"))
	before := w.files(t)
	r := w.run(t, w.args()...)
	if r.code != ExitRefused || !strings.Contains(r.stderr, "--replace") {
		t.Errorf("%d %q, want a refusal that names --replace", r.code, r.stderr)
	}
	if got := w.files(t); !mapsEqual(got, before) || w.connected != 0 {
		t.Errorf("files %v, %d connections", got, w.connected)
	}
	if r := w.run(t, w.args("--replace")...); r.code != ExitOK {
		t.Fatalf("%d %q", r.code, r.stderr)
	}
	w.verifies(t, out, sgContent)
	if got := w.files(t); len(got) != 3 {
		t.Errorf("the folder has %d files", len(got))
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Every refusal and every fault ends with its code, and the folder is as it was.
func TestSignReleaseLeavesTheFolderAsItWasWhenItEndsWithAFault(t *testing.T) {
	swap := func(args []string, flag, value string) []string {
		args = slices.Clone(args)
		args[slices.Index(args, flag)+1] = value
		return args
	}
	for _, c := range []struct {
		name   string
		change func(*testing.T, *sgWorld)
		args   func(*sgWorld) []string
		code   ExitCode
		reason string
		asked  bool // the service was asked
	}{
		{name: "the public key file is not one", change: func(t *testing.T, w *sgWorld) { w.write(t, sgPublic, []byte("no key\n")) }, code: ExitRefused, reason: "public-key-file"},
		{name: "the public key file is a link", change: func(t *testing.T, w *sgWorld) {
			_ = os.Remove(w.path(sgPublic))
			_ = os.Symlink(sgFile, w.path(sgPublic))
		}, code: ExitRefused, reason: "public-key-file"},
		{name: "no public key file", change: func(_ *testing.T, w *sgWorld) { _ = os.Remove(w.path(sgPublic)) }, code: ExitFailure},
		{name: "a main key", args: func(w *sgWorld) []string { return swap(w.args(), "--signing-key", w.main) }, code: ExitRefused, reason: "main-key"},
		{name: "a key that is not in the file", args: func(w *sgWorld) []string { return swap(w.args(), "--signing-key", strings.Repeat("ab", 20)) }, code: ExitRefused, reason: "signing-key-missing"},
		{name: "a key that has ended", change: func(_ *testing.T, w *sgWorld) { w.now = w.ends }, code: ExitRefused, reason: "signing-key-ended"},
		{name: "a clock that is behind", change: func(_ *testing.T, w *sgWorld) { w.now = w.now.Add(-48 * time.Hour) }, code: ExitRefused, reason: "clock-behind"},

		{name: "no file", change: func(_ *testing.T, w *sgWorld) { _ = os.Remove(w.path(sgFile)) }, code: ExitFailure},
		{name: "the file is a link", change: func(_ *testing.T, w *sgWorld) {
			_ = os.Remove(w.path(sgFile))
			_ = os.Symlink(sgPublic, w.path(sgFile))
		}, code: ExitRefused, reason: "release-file"},
		{name: "the file is a folder", change: func(_ *testing.T, w *sgWorld) {
			_ = os.Remove(w.path(sgFile))
			_ = os.Mkdir(w.path(sgFile), 0o700)
		}, code: ExitRefused, reason: "release-file"},
		{name: "the output is the file", args: func(w *sgWorld) []string { return w.args("--replace", "--out", w.path(sgFile)) }, code: ExitRefused, reason: "output-file"},
		{name: "the output is the public key", args: func(w *sgWorld) []string { return w.args("--replace", "--out", w.path(sgPublic)) }, code: ExitRefused, reason: "output-file"},
		{name: "the output is a folder", change: func(_ *testing.T, w *sgWorld) { _ = os.Mkdir(w.path("d"), 0o700) },
			args: func(w *sgWorld) []string { return w.args("--replace", "--out", w.path("d")) }, code: ExitRefused, reason: "output-file"},
		{name: "the output is a link", change: func(_ *testing.T, w *sgWorld) { _ = os.Symlink(sgFile, w.path("l")) },
			args: func(w *sgWorld) []string { return w.args("--replace", "--out", w.path("l")) }, code: ExitRefused, reason: "output-file"},
		{name: "no folder for the output", args: func(w *sgWorld) []string { return w.args("--out", w.path("none/x.asc")) }, code: ExitFailure},

		{name: "a key as a root key is", args: func(w *sgWorld) []string {
			return swap(w.args(), "--kms-key", strings.Replace(w.arn, ":key/0a1b2c3d-1111-2222-3333-444455556666", ":key/mrk-"+strings.Repeat("ab", 16), 1))
		}, code: ExitRefused, reason: "kms-multi-region"},
		{name: "another key in the service", args: func(w *sgWorld) []string {
			other := w.world.Add(kmstest.Key{ID: "0a1b2c3d-1111-2222-3333-444455557777", Region: sgRegion, Policy: strings.ReplaceAll(sgPolicyAll, "ROLE", w.role)})
			return swap(w.args(), "--kms-key", other)
		}, code: ExitRefused, reason: "kms-key-mismatch", asked: true},
		{name: "no right to read the key", change: func(_ *testing.T, w *sgWorld) {
			w.world.Fail(kmstest.Fault{Action: "DescribeKey", Code: "AccessDeniedException"})
		}, code: ExitBackend, reason: "kms-access-denied", asked: true},
		{name: "no right to sign", change: func(_ *testing.T, w *sgWorld) {
			w.world.Fail(kmstest.Fault{Action: "Sign", Code: "AccessDeniedException"})
		}, code: ExitBackend, reason: "kms-access-denied", asked: true},
		{name: "a key that was switched off", change: func(_ *testing.T, w *sgWorld) { w.world.Fail(kmstest.Fault{Action: "Sign", Code: "DisabledException"}) }, code: ExitBackend, reason: "kms-state", asked: true},
		{name: "the service is away", change: func(_ *testing.T, w *sgWorld) { w.world.Fail(kmstest.Fault{Action: "Sign"}) }, code: ExitFailure, asked: true},
		{name: "no such key in the service", args: func(w *sgWorld) []string {
			return swap(w.args(), "--kms-key", strings.Replace(w.arn, "3333-444455556666", "3334-444455556666", 1))
		}, code: ExitFailure, asked: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newSgWorld(t)
			if c.change != nil {
				c.change(t, w)
			}
			args := w.args()
			if c.args != nil {
				args = c.args(w)
			}
			before := w.files(t)
			r := w.run(t, append(args, "--output", "json")...)
			var got struct {
				Reasons []string `json:"reasons"`
			}
			if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
				t.Fatal(err)
			}
			var want []string
			if c.reason != "" {
				want = []string{c.reason}
			}
			if r.code != c.code || !slices.Equal(got.Reasons, want) {
				t.Errorf("exit code %d, reasons %q, %q; want %d and %q", r.code, got.Reasons, r.stderr, c.code, want)
			}
			if after := w.files(t); !mapsEqual(after, before) {
				t.Errorf("the folder changed: %v, before %v", after, before)
			}
			if (w.connected > 0) != c.asked {
				t.Errorf("%d connections", w.connected)
			}
		})
	}
}

// sgPolicyAll lets ROLE read and sign, with no condition.
const sgPolicyAll = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"ROLE"},"Action":["kms:DescribeKey","kms:GetPublicKey","kms:Sign"],"Resource":"*"}]}`

func TestSignReleaseUsage(t *testing.T) {
	w := newSgWorld(t)
	right := w.args()
	without := func(flag string) []string {
		i := slices.Index(right, flag)
		return slices.Concat(right[:i], right[i+2:])
	}
	before := w.files(t)
	for name, args := range map[string][]string{
		"no file":                  right[1:],
		"two files":                w.args(w.path(sgPublic)),
		"no public key":            without("--public"),
		"no signing key":           without("--signing-key"),
		"no key in the service":    without("--kms-key"),
		"the public key twice":     w.args("--public", w.path(sgPublic)),
		"the output twice":         w.args("--out", "a", "--out", "b"),
		"an empty output":          w.args("--out", ""),
		"an output with no name":   w.args("--out", w.dir+"/"),
		"a short fingerprint":      append(without("--signing-key"), "--signing-key", w.signing[24:]),
		"an alias":                 append(without("--kms-key"), "--kms-key", "alias/release"),
		"a bundle":                 w.args("--dir", w.dir),
		"a name with a line break": append(slices.Clone(right[1:]), w.path("a\nb")),
	} {
		t.Run(name, func(t *testing.T) {
			if r := w.run(t, args...); r.code != ExitUsage {
				t.Errorf("exit code %d, %q; want a usage error", r.code, r.stderr)
			}
		})
	}
	if got := w.files(t); !mapsEqual(got, before) || w.connected != 0 {
		t.Errorf("files %v, %d connections", got, w.connected)
	}
}

// Without a service of its own a test reaches none: the program's own way refuses a test binary.
func TestSignReleaseReachesNoServiceInATest(t *testing.T) {
	w := newSgWorld(t)
	var stdout, stderr bytes.Buffer
	env := w.env(&stdout, &stderr)
	env.SigningService = nil
	before := w.files(t)
	if code := Run(t.Context(), append([]string{"sign", "release"}, w.args()...), env); code != ExitFailure || !strings.Contains(stderr.String(), "a test does not connect") {
		t.Errorf("%d %q", code, stderr.String())
	}
	env.SigningService = func(context.Context, string) (cloudkms.SigningAPI, error) { return nil, cloudkms.ErrNoCredentials }
	stderr.Reset()
	if code := Run(t.Context(), append([]string{"sign", "release"}, w.args()...), env); code != ExitFailure || !strings.Contains(stderr.String(), "no AWS credentials") {
		t.Errorf("%d %q", code, stderr.String())
	}
	env.SigningService = func(context.Context, string) (cloudkms.SigningAPI, error) {
		return nil, &cloudkms.AddressError{Where: "a setting"}
	}
	stderr.Reset()
	if code := Run(t.Context(), append([]string{"sign", "release"}, w.args()...), env); code != ExitBackend || !strings.Contains(stderr.String(), "refused (kms-address): a setting sends the calls") {
		t.Errorf("%d %q", code, stderr.String())
	}
	if got := w.files(t); !mapsEqual(got, before) {
		t.Errorf("files %v", got)
	}
}

// A signature file is there whole or not at all, also when the last step fails.
func TestASignatureFileIsWrittenWholeOrNotAtAll(t *testing.T) {
	dir := t.TempDir()
	f, err := nameFile(filepath.Join(dir, "x.asc"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	if err := f.write([]byte("one"), false); err != nil {
		t.Fatal(err)
	}
	// Another program made the file after the first look: it stays.
	if err := f.write([]byte("two"), false); !errors.Is(err, os.ErrExist) {
		t.Errorf("a file that is there gives %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := nameFile(filepath.Join(dir, "d"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if err := d.write([]byte("two"), true); err == nil {
		t.Error("a folder was replaced")
	}
	if got := sgMust(os.ReadFile(filepath.Join(dir, "x.asc")))(t); string(got) != "one" {
		t.Errorf("the file holds %q", got)
	}
	if entries := sgMust(os.ReadDir(dir))(t); len(entries) != 2 {
		t.Errorf("a temporary file is left: %v", entries)
	}
}
