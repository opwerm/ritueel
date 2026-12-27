//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The run of an adoption through the command, with the real key store: the saved form with a descriptor, the direct form
// at a pseudo-terminal, and each refusal on its way. The names start with ad.

const (
	adExportPass = "the passphrase of the exported file of the test"
	adNewPass    = "a new passphrase for the key file of the test"
)

// adLocked is a stream that is safe to read while the command writes to it.
type adLocked struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *adLocked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *adLocked) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// adKey makes a key that its export protects with adExportPass, and the bundle that adopts it.
func adKey(t testing.TB) (*exporttest.Key, string) {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
		Passphrase: adExportPass,
	})
	dir := apBundle(t, map[string]string{
		"ritueel.yaml":            aiSettings,
		"want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1),
	})
	return k, dir
}

// adPipe gives the lines to a descriptor and returns its number; the file is closed by the command.
func adPipe(t testing.TB, lines ...string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	t.Cleanup(func() { _ = r.Close() })
	return strconv.Itoa(int(r.Fd()))
}

// adPlan makes the plan of the bundle and returns its path in the bundle and its digest.
func adPlan(t testing.TB, dir, file string) (path, digest string) {
	t.Helper()
	r := apPlanOnly(t, apClock, dir, "--import", file, "--output", "json")
	if r.code != ExitOK {
		t.Fatalf("the plan: (%d, %q)", int(r.code), r.stderr)
	}
	obj := apObject(t, r.stdout)
	plan := obj["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

// adRun runs the command with the environment that edit changes.
func adRun(t testing.TB, edit func(e *Env), args ...string) result {
	t.Helper()
	var stdout bytes.Buffer
	stderr := &adLocked{}
	env := Env{Harden: hardenOK, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: stderr, Build: testBuild, Now: func() time.Time { return apClock }}
	if edit != nil {
		edit(&env)
	}
	env, p := guarded(t, env)
	code := Run(context.Background(), args, env)
	p.ran(args, code)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// adNoSecrets fails when a passphrase is in the output or in any file of the bundle.
func adNoSecrets(t testing.TB, dir string, r result) {
	t.Helper()
	for _, secret := range []string{adExportPass, adNewPass} {
		if strings.Contains(r.stdout, secret) || strings.Contains(r.stderr, secret) {
			t.Errorf("a passphrase is in the output")
		}
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
			if d != nil && d.Type().IsRegular() {
				if b, _ := os.ReadFile(p); strings.Contains(string(b), secret) {
					t.Errorf("a passphrase is in %s", p)
				}
			}
			return nil
		})
	}
}

func TestApplyOfASavedPlanOfAnAdoptionRunsItWithTheDescriptor(t *testing.T) {
	k, dir := adKey(t)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	keys := apKeys(t)
	r := adRun(t, nil, "--output", "json", "--dir", dir, "apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adExportPass, adNewPass))
	if r.code != ExitOK {
		t.Fatalf("exit code %d; stderr %q", int(r.code), r.stderr)
	}
	obj := apObject(t, r.stdout)
	roots, _ := obj["roots"].([]any)
	if len(roots) != 1 {
		t.Fatalf("the object: %v", obj)
	}
	root := roots[0].(map[string]any)
	if root["label"] != "A" || root["store"] != "software" || root["test"] != false || root["openpgp_fingerprint"] != k.Fingerprint || root["not_after"] != "2029-11-20T00:00:00Z" {
		t.Errorf("the root: %v", root)
	}
	if _, has := root["x509_spki_sha256"]; has {
		t.Errorf("an adopted root has an X.509 pin: %v", root)
	}
	if obj["trust_sequence"] == nil || obj["record"] == nil || len(obj["artifacts"].([]any)) != 3 {
		t.Errorf("the object: %v", obj)
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, k.File) {
		t.Error("the exported file was changed")
	}
	if ents, err := os.ReadDir(keys); err != nil || len(ents) != 3 {
		t.Errorf("the key directory holds %d entries: %v", len(ents), err)
	}
	if c := apRun(t, apClock, "--dir", dir, "check", "history"); c.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(c.code), c.stdout, c.stderr)
	}
	adNoSecrets(t, dir, r)
	// a second run of the plan is stale, and writes nothing
	before := crqSnapshot(t, dir)
	again := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", apKeys(t), "--confirm", digest, "--passphrase-fd", adPipe(t, adExportPass, adNewPass))
	if again.code != ExitRefused || !strings.Contains(again.stderr, "the plan was made against a bundle with no ceremony record") {
		t.Errorf("the second run: (%d, %q)", int(again.code), again.stderr)
	}
	crqSame(t, "the second run", before, crqSnapshot(t, dir))
}

// adPty makes a pseudo-terminal: the master is the keyboard of the person, the slave is standard input.
func adPty(t testing.TB) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		_ = m.Close()
		t.Skipf("the pseudo-terminal cannot be unlocked: %v", err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = m.Close()
		t.Skipf("the slave cannot be opened: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(); _ = m.Close() })
	return m, s
}

// adType types each answer at the master when its question has been written to stderr.
func adType(t testing.TB, master *os.File, stderr *adLocked, answers [][2]string) {
	t.Helper()
	go func() {
		for _, a := range answers {
			deadline := time.Now().Add(60 * time.Second)
			for time.Now().Before(deadline) && !strings.Contains(stderr.String(), a[0]) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			_, _ = master.WriteString(a[1] + "\n")
		}
	}()
}

func TestApplyOfAnAdoptionInTheDirectFormAtATerminal(t *testing.T) {
	k, dir := adKey(t)
	file := aiExport(t, "key.gpg", k.File)
	_, digest := adPlan(t, dir, file)
	// the plan folder exists from the plan step; the direct form is run on a bundle that has none: make a second bundle
	_, dir2 := adKey(t)
	_ = dir
	master, slave := adPty(t)
	stderr := &adLocked{}
	keys := apKeys(t)
	adType(t, master, stderr, [][2]string{
		{"press Enter:", digest[:8]},
		{"Passphrase of the exported key file", adExportPass},
		{"A new passphrase for the key file", adNewPass},
		{"Again:", adNewPass},
	})
	var stdout bytes.Buffer
	env, _ := guarded(t, Env{Harden: hardenOK, Stdin: slave, StdinIsTerminal: true, Stdout: &stdout, Stderr: stderr, Build: testBuild, Now: func() time.Time { return apClock }})
	code := Run(context.Background(), []string{"--dir", dir2, "apply", "--import", file, "--key-dir", keys}, env)
	r := result{code: code, stdout: stdout.String(), stderr: stderr.String()}
	if r.code != ExitOK {
		t.Fatalf("exit code %d; stdout %q stderr %q", int(r.code), r.stdout, r.stderr)
	}
	for _, line := range []string{
		"is recorded: history/" + apName + "/record.json, digest ",
		"trust set trust/1-",
		"the key A, fingerprint " + k.Fingerprint + ", now ends 2029-11-20T00:00:00Z",
		"copy the key directory to two places, and keep the revocation files apart from the key file",
		"nothing was published, and the exported file and your own OpenPGP program were not touched",
	} {
		if !strings.Contains(r.stderr, line) {
			t.Errorf("the lines lack %q:\n%s", line, r.stderr)
		}
	}
	if !strings.HasPrefix(r.stdout, "history: 1 ceremony records, end ") {
		t.Errorf("standard output: %q", r.stdout)
	}
	if c := apRun(t, apClock, "--dir", dir2, "check", "history"); c.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(c.code), c.stdout, c.stderr)
	}
	adNoSecrets(t, dir2, r)
}

// The refusals on the way, each with its exit code and nothing written.
func TestApplyOfAnAdoptionRefusalsAndTheirExitCodes(t *testing.T) {
	k, dir := adKey(t)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	other := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning, Passphrase: adExportPass})
	otherFile := aiExport(t, "other.gpg", other.File)
	good := func() string { return adPipe(t, adExportPass, adNewPass) }
	for name, c := range map[string]struct {
		args  func(keys string) []string
		code  ExitCode
		words string
	}{
		"a wrong digest": {func(keys string) []string {
			return []string{"apply", plan, "--import", file, "--key-dir", keys, "--confirm", strings.Repeat("0", 64), "--passphrase-fd", good()}
		}, ExitNotConfirmed, "not confirmed"},
		"another export": {func(keys string) []string {
			return []string{"apply", plan, "--import", otherFile, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", good()}
		}, ExitRefused, "the exported file is not the one that the plan was made from"},
		"a wrong passphrase of the exported file on the descriptor": {func(keys string) []string {
			return []string{"apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "wrong passphrase of the test", adNewPass)}
		}, ExitBackend, "that passphrase did not open the exported file"},
		"no import": {func(keys string) []string {
			return []string{"apply", plan, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", good()}
		}, ExitUsage, "apply needs --import FILE"},
		"descriptor 0 without a confirmation": {func(keys string) []string {
			return []string{"apply", plan, "--import", file, "--key-dir", keys, "--passphrase-fd", "0"}
		}, ExitUsage, "give the confirmation with --confirm DIGEST"},
		"the flag twice": {func(keys string) []string {
			return []string{"apply", plan, "--import", file, "--key-dir", keys, "--passphrase-fd", "5", "--passphrase-fd", "6"}
		}, ExitUsage, "--passphrase-fd is given once"},
		"no terminal and no descriptor": {func(keys string) []string {
			return []string{"apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest}
		}, ExitUsage, "standard input is not a terminal"},
	} {
		t.Run(name, func(t *testing.T) {
			keys := apKeys(t)
			before, keysBefore := crqSnapshot(t, dir), crqSnapshot(t, keys)
			r := adRun(t, nil, append([]string{"--dir", dir}, c.args(keys)...)...)
			if r.code != c.code || !strings.Contains(r.stderr, c.words) {
				t.Errorf("(%d, %q, %q), want %d and %q", int(r.code), r.stdout, r.stderr, int(c.code), c.words)
			}
			crqSame(t, "the bundle", before, crqSnapshot(t, dir))
			crqSame(t, "the key directory", keysBefore, crqSnapshot(t, keys))
			adNoSecrets(t, dir, r)
		})
	}
}

func TestPassphraseFDAndImportAreUsageErrorsForAPlanThatAdoptsNoKey(t *testing.T) {
	dir := apBundle(t, apFiles())
	keys := apKeys(t)
	before := crqSnapshot(t, dir)
	for name, extra := range map[string][]string{"--import": {"--import", "/nowhere/key.gpg"}, "--passphrase-fd": {"--passphrase-fd", "3"}} {
		r := adRun(t, nil, append([]string{"--dir", dir, "apply", "--key-dir", keys}, extra...)...)
		if r.code != ExitUsage || !strings.Contains(r.stderr, "adopts no key") {
			t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
		}
	}
	crqSame(t, "the bundle", before, crqSnapshot(t, dir))
}

// The JSON of the member roots of an X.509 run is what it was: the pin is there and the fingerprint of an adopted key is not.
func TestTheRootsOfAnX509ResultKeepTheirMembers(t *testing.T) {
	b, err := json.Marshal(RootRef{Label: "A", Store: "software", Test: true, X509SPKISHA256: strings.Repeat("a", 64), NotAfter: "2036-11-20T10:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"label":"A","store":"software","test":true,"x509_spki_sha256":"` + strings.Repeat("a", 64) + `","not_after":"2036-11-20T10:00:00Z"}`
	if string(b) != want {
		t.Errorf("the entry is\n%s\nwant\n%s", b, want)
	}
}

// The refusals of the read of the exported file, at the run, are exit code 3 with their reasons, in the JSON too, and nothing is
// written.
func TestApplyOfAnAdoptionRefusesAFileThatIsInTheBundleOrTooLongWithTheirReasons(t *testing.T) {
	k, dir := adKey(t)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	inside := aiExportIn(t, filepath.Join(dir, "keys-here"), "key.gpg", k.File)
	long := aiExport(t, "long.gpg", nil)
	if err := os.Truncate(long, 8<<20+1); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ file, reason string }{
		"a file inside the bundle": {inside, "import-in-bundle"},
		"a file that is too long":  {long, "import-refused"},
	} {
		t.Run(name, func(t *testing.T) {
			keys := apKeys(t)
			before, keysBefore := crqSnapshot(t, dir), crqSnapshot(t, keys)
			r := adRun(t, nil, "--output", "json", "--dir", dir, "apply", plan, "--import", c.file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adExportPass, adNewPass))
			if r.code != ExitRefused || !strings.Contains(r.stdout, `"`+c.reason+`"`) {
				t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			crqSame(t, "the bundle", before, crqSnapshot(t, dir))
			crqSame(t, "the key directory", keysBefore, crqSnapshot(t, keys))
		})
	}
}

// A question that is asked of a root list does not apply to a bundle that an adoption made: check request says so in plain words,
// exit code 1, with no package prefix and no path, and writes nothing.
func TestCheckRequestOnABundleThatAnAdoptionMadeSaysThatTheQuestionDoesNotApply(t *testing.T) {
	k, dir := adKey(t)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	if r := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", apKeys(t), "--confirm", digest, "--passphrase-fd", adPipe(t, adExportPass, adNewPass)); r.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
	}
	before := crqSnapshot(t, dir)
	for _, output := range []string{"text", "json"} {
		args := []string{"--dir", dir, "check", "request", "a-request"}
		if output == "json" {
			args = append([]string{"--output", "json"}, args...)
		}
		r := adRun(t, nil, args...)
		text := r.stderr
		if output == "json" {
			msg, _ := apObject(t, r.stdout)["error"].(string)
			text = msg
		}
		if r.code != ExitFailure || !strings.Contains(text, "request a-request is not judged: the newest trust set 1-") ||
			!strings.Contains(text, "has the two files of a personal set and no root list: a personal bundle has no root list, and this question is asked of one") {
			t.Errorf("%s: (%d, %q, %q)", output, int(r.code), r.stdout, r.stderr)
		}
		for _, bad := range []string{"fsx:", "bundle:", "root-list.json", dir} {
			if strings.Contains(text, bad) {
				t.Errorf("%s: the text shows %q: %s", output, bad, text)
			}
		}
	}
	crqSame(t, "check request", before, crqSnapshot(t, dir))
}
