//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/verifier"
)

// A second and later ceremony of a personal bundle through the command, as a person or a script runs it. The names start with ac.

// acCase is a copy of an adopted bundle whose policy takes a software request too, at a clock of its own.
type acCase struct {
	*rcCase
	now time.Time
}

func acAdopt(t *testing.T, algorithm exporttest.Algorithm) *rcFixture {
	t.Helper()
	return sharedAdopted(t, "ac:"+string(rune('0'+int(algorithm))), func(t *testing.T) *rcFixture {
		k := exporttest.Make(t, exporttest.Spec{Algorithm: algorithm, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning})
		dir, keys := qtBundle(t, k.Fingerprint), apKeys(t)
		file := aiExport(t, "key.gpg", k.File)
		plan, digest := adPlan(t, dir, file)
		r := adRun(t, nil, "--dir", dir, "apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
		if r.code != ExitOK {
			t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
		}
		return &rcFixture{bundle: dir, keys: keys, fingerprint: k.Fingerprint, secret: qtSecret(t, k.File), export: file, plan: plan, planDigest: digest}
	})
}

func acNew(t *testing.T, fx *rcFixture) *acCase {
	t.Helper()
	c := &acCase{rcCase: fx.copy(t), now: apClock.Add(7 * 24 * time.Hour)}
	c.put("ritueel.yaml", strings.Replace(aiSettings, "stores: [openpgp-card]", "stores: [openpgp-card, software]", 1))
	return c
}

func (c *acCase) put(rel, text string) {
	c.t.Helper()
	full := filepath.Join(c.bundle, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		c.t.Fatal(err)
	}
}

// cert is the certificate of the trust set whose number starts the name of its folder.
func (c *acCase) cert(number string) []byte {
	c.t.Helper()
	m, err := filepath.Glob(filepath.Join(c.bundle, "trust", number+"-*", "*.pgp"))
	if err != nil || len(m) != 1 {
		c.t.Fatalf("the certificate of the trust set %s: %v, %v", number, m, err)
	}
	b, err := os.ReadFile(m[0])
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c *acCase) ask(name, capability, serial, number string) *exporttest.SubkeyRequest {
	c.t.Helper()
	c.put("want/cards/day-"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	c.put("want/delegations/"+name+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+capability+"\ncard: day-"+name+"\n")
	r := exporttest.Request(c.t, c.cert(number), capability, c.now.Add(-time.Hour))
	c.put("requests/"+name+"/"+name+".proof.json", string(r.Proof))
	c.put("requests/"+name+"/"+name+".subkey.pgp", string(r.Subkey))
	return r
}

func (c *acCase) do(args ...string) result {
	c.t.Helper()
	return adRun(c.t, func(e *Env) { e.Now = func() time.Time { return c.now } }, append([]string{"--dir", c.bundle}, args...)...)
}

// bind makes the plan with --plan-only and runs it from a script; it returns the object of the run.
func (c *acCase) bind() map[string]any {
	c.t.Helper()
	p := c.do("--output", "json", "apply", "--plan-only", "--key-dir", c.keys)
	if p.code != ExitOK {
		c.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(c.t, p.stdout)["plan"].(map[string]any)
	r := c.do("--output", "json", "apply", plan["path"].(string), "--key-dir", c.keys, "--confirm", plan["sha256"].(string), "--passphrase-fd", adPipe(c.t, adNewPass))
	if r.code != ExitOK {
		c.t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
	}
	adNoSecrets(c.t, c.bundle, r)
	return apObject(c.t, r.stdout)
}

// The whole flow for each kind of adopted key: two ceremonies after the adoption, each planned and run from a script, a clean history, status that shows
// them, and a signature of the new subkey that another program accepts with the certificate that was written.
func TestLaterCeremoniesOfEachKindOfAdoptedKeyThroughTheCommand(t *testing.T) {
	for name, algorithm := range map[string]exporttest.Algorithm{"p384": exporttest.P384, "rsa4096": exporttest.RSA4096, "ed25519": exporttest.Ed25519} {
		t.Run(name, func(t *testing.T) {
			fx := acAdopt(t, algorithm)
			c := acNew(t, fx)
			if r := c.do("apply", "--key-dir", c.keys); r.code != ExitOK || !strings.HasPrefix(r.stdout, nothingToApply) {
				t.Errorf("nothing is wanted yet: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			daily := c.ask("daily", "sign", "1001", "1")
			obj := c.bind()
			if fmt.Sprint(obj["trust_sequence"]) != "2" || len(obj["artifacts"].([]any)) != 2 {
				t.Errorf("the result: %v", obj)
			}
			c.now = c.now.Add(24 * time.Hour)
			ssh := c.ask("ssh", "authenticate", "1002", "2")
			c.bind()
			if h := c.do("check", "history"); h.code != ExitOK || !strings.HasPrefix(h.stdout, "history: 3 ceremony records, end ") {
				t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
			}
			s := c.do("status")
			for _, want := range []string{
				"  subkey " + daily.Fingerprint + ": sign, made 2026-", "  subkey " + ssh.Fingerprint + ": authenticate, made 2026-", ", ends 2027-12-",
				": the adoption of the key, trust set trust/1-", ": an addition of subkeys, trust set trust/2-", ", the one in use\n", "history: 3 ceremony records, end ",
			} {
				if !strings.Contains(s.stdout, want) {
					t.Errorf("status lacks %q:\n%s", want, s.stdout)
				}
			}
			message, at := []byte("a commit"), c.now.Add(time.Hour)
			sig := daily.Sign(t, message, at)
			if err := verifier.SQVVerify(t, c.cert("3"), sig, message, fx.fingerprint, at); err != nil {
				t.Errorf("sqv refuses the new subkey with the new certificate: %v", err)
			}
			if err := verifier.SQVVerify(t, c.cert("1"), sig, message, fx.fingerprint, at); err == nil {
				t.Error("sqv accepts the new subkey with the certificate of the adoption")
			}
			if algorithm == exporttest.P384 {
				t.Logf("status:\n%s", s.stdout)
			}
		})
	}
}

// An RSA-4096 key that has ended is extended by a renewal with its key file, with no request: a key that was brought along is extended at each use
// (record 0008, rule 7), and its own end makes that renewal due. The later ceremony then binds a new subkey under the extended key, and another
// program accepts what the subkey signed after the old end. The plan-only run of the renewal says what it does before anything is signed.
func TestAKeyThatHasEndedIsExtendedByTheLaterCeremonyThroughTheCommand(t *testing.T) {
	fx := acAdopt(t, exporttest.RSA4096)
	c := acNew(t, fx)
	c.now = time.Date(2029, 12, 1, 12, 0, 0, 0, time.UTC) // the key of the fixture ends on 2029-11-20
	const ended = "critical: root key-ended: the adopted key ended on "
	if s := c.do("status"); !strings.Contains(s.stdout, ended) {
		t.Errorf("status of a key that has ended: (%d, %q, %q)", int(s.code), s.stdout, s.stderr)
	}
	// the renewal asks for the passphrase of the key file, which this run cannot give
	if r := c.do("apply", "--key-dir", c.keys); r.code != ExitUsage || !strings.Contains(r.stderr, "standard input is not a terminal") {
		t.Errorf("a key that has ended and no request: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	p := c.do("apply", "--plan-only", "--key-dir", c.keys)
	if p.code != ExitOK || !strings.Contains(p.stderr, "renews your key A itself, which has ended: ended 2029-11-20T00:00:00Z, then ends 2031-01-02T00:00:00Z") {
		t.Errorf("the plan of the renewal: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
	c.now = c.now.Add(time.Minute)
	c.bind() // the renewal: planned, and run with the passphrase
	if s := c.do("status"); strings.Contains(s.stdout, ended) || !strings.Contains(s.stdout, ", ends 2031-01-02T00:00:00Z\n") {
		t.Errorf("status after the renewal: (%d)\n%s", int(s.code), s.stdout)
	}
	c.now = c.now.Add(2 * time.Hour)
	daily := c.ask("daily", "sign", "1001", "2")
	p = c.do("apply", "--plan-only", "--key-dir", c.keys)
	if p.code != ExitOK || strings.Contains(p.stderr, "the key ended") || strings.Contains(p.stderr, "extends the key first") {
		t.Errorf("the plan of the binding: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
	c.now = c.now.Add(time.Minute)
	c.bind()
	if h := c.do("check", "history"); h.code != ExitOK || !strings.HasPrefix(h.stdout, "history: 3 ceremony records, end ") {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if s := c.do("status"); strings.Contains(s.stdout, ended) || !strings.Contains(s.stdout, ", ends 2031-01-02T00:00:00Z\n") || !strings.Contains(s.stdout, "  subkey "+daily.Fingerprint+": sign, made 2029-") {
		t.Errorf("status: (%d)\n%s", int(s.code), s.stdout)
	}
	message, at := []byte("a commit"), c.now.Add(time.Hour)
	if err := verifier.SQVVerify(t, c.cert("3"), daily.Sign(t, message, at), message, fx.fingerprint, at); err != nil {
		t.Errorf("sqv refuses the new subkey under the extended key: %v", err)
	}
}

// What the command line of a later ceremony refuses, with the exit code of each, and nothing written.
func TestTheCommandLineOfALaterCeremony(t *testing.T) {
	c := acNew(t, crSetUp(t, stPass)) // the card day is set up, so that nothing is due
	c.now = c.now.Add(time.Minute)
	importFile := aiExport(t, "key.gpg", []byte("not read"))
	if r := c.do("apply", "--plan-only", "--import", importFile); r.code != ExitUsage || !strings.Contains(r.stderr, "holds its adopted key already") {
		t.Errorf("--import with nothing to do: (%d, %q)", int(r.code), r.stderr)
	}
	// a delegation with no request is left out, and the command says why
	c.put("want/delegations/later.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day\n")
	if r := c.do("apply", "--plan-only"); r.code != ExitOK || r.stdout != nothingToApply+"left out delegations/later: no request with the name of this delegation stands in requests/, so there is no subkey to bind\n"+
		"no key will be made on the card day for want/delegations/later.yaml: this file has no touch line. For the card to make the key, add the line \"touch: on\" (or off, or cached) to this file, and run apply again. For a key that is made elsewhere, put its request in requests/later/ instead\n" {
		t.Errorf("a delegation with no request: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	c.now = c.now.Add(time.Second)
	c.ask("daily", "sign", "1001", "1")
	empty := apKeys(t)
	before := sharedMustTree(t, c.bundle)
	for name, k := range map[string]struct {
		args  []string
		code  ExitCode
		words string
	}{
		"--import":                           {[]string{"apply", "--key-dir", c.keys, "--import", importFile}, ExitUsage, "holds its adopted key already"},
		"no key directory":                   {[]string{"apply"}, ExitUsage, "--key-dir DIR"},
		"no terminal and no descriptor":      {[]string{"apply", "--key-dir", c.keys}, ExitUsage, "standard input is not a terminal"},
		"standard input with no digest":      {[]string{"apply", "--key-dir", c.keys, "--passphrase-fd", "0"}, ExitUsage, "--confirm DIGEST"},
		"a plan with an empty key directory": {[]string{"apply", "--plan-only", "--key-dir", empty}, ExitBackend, "does not hold the key file A.openpgp.key.age"},
		"a run with an empty key directory":  {[]string{"apply", "--key-dir", empty, "--confirm", strings.Repeat("0", 64), "--passphrase-fd", adPipe(t, adNewPass)}, ExitBackend, "does not hold the key file A.openpgp.key.age"},
		"another digest":                     {[]string{"apply", "--key-dir", c.keys, "--confirm", strings.Repeat("0", 64), "--passphrase-fd", adPipe(t, adNewPass)}, ExitNotConfirmed, "--confirm is not the digest of this plan"},
	} {
		r := c.do(k.args...)
		if r.code != k.code || !strings.Contains(r.stderr, k.words) {
			t.Errorf("%s: (%d, %q), want %d and %q", name, int(r.code), r.stderr, int(k.code), k.words)
		}
	}
	if d := sharedDifference(before, sharedMustTree(t, c.bundle)); d != "" {
		t.Errorf("a refused command changed the bundle: %s", d)
	}
	plan := apObject(t, c.do("--output", "json", "apply", "--plan-only").stdout)["plan"].(map[string]any)
	path, digest := plan["path"].(string), plan["sha256"].(string)
	if r := c.do("apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "a wrong passphrase of the file")); r.code != ExitBackend || strings.Contains(r.stderr, "a wrong passphrase") {
		t.Errorf("a wrong passphrase: (%d, %q)", int(r.code), r.stderr)
	}
	if r := c.do("apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adNewPass, "one line too many")); r.code == ExitOK {
		t.Error("two lines were taken for one passphrase")
	}
	if r := c.do("apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adNewPass)); r.code != ExitOK {
		t.Errorf("the plan after the refusals: (%d, %q)", int(r.code), r.stderr)
	}
}

func sharedMustTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m, err := sharedTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
