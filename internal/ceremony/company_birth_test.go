//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the plan of a company's birth on two root cards. The names start with cb.

const cbSettings = `version: 1
name: Example
release_address: release@example.org
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
root_keys:
  - {label: B, card: root-b}
  - {label: A, card: root-a}
backup_recovery: true
`

const (
	cbRequestA = "requests/card-secrets-root-a/card-secrets-root-a.card-secrets.json"
	cbAnswerA  = "requests/card-secrets-root-a/card-secrets-root-a.card-secrets.age"
	cbRequestB = "requests/card-secrets-root-b/card-secrets-root-b.card-secrets.json"
	cbAnswerB  = "requests/card-secrets-root-b/card-secrets-root-b.card-secrets.age"
)

func cbFiles() map[string]string {
	card := func(serial string) string {
		return "version: 1\nserial: \"" + serial + "\"\nkind: rehearsal\napplications: [piv]\nother_rows: [2]\n"
	}
	return map[string]string{
		"ritueel.yaml":            cbSettings,
		"want/roots/x509.yaml":    "version: 1\nkind: x509\ntest: true\n",
		"want/roots/openpgp.yaml": "version: 1\nkind: openpgp\ntest: true\nrevocation_reasons: [retired]\n",
		"want/cards/root-a.yaml":  card("101"),
		"want/cards/root-b.yaml":  card("202"),
	}
}

// cbNew is a company bundle that asks for its birth, with the switch on. answered puts both requests and their answers in it.
func cbNew(t *testing.T, answered bool, change func(map[string]string)) string {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	dir := pfWrite(t, cbFiles())
	if answered {
		if out := cbApply(t, dir); out.code != 0 {
			t.Fatalf("the requests: %d %s", out.code, out.stderr)
		}
		cbWrite(t, dir, cbAnswerA, "answer of a")
		cbWrite(t, dir, cbAnswerB, "answer of b")
	}
	if change != nil {
		m := map[string]string{}
		change(m)
		for p, text := range m {
			cbWrite(t, dir, p, text)
		}
	}
	return dir
}

func cbWrite(t *testing.T, dir, rel, text string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func cbApply(t *testing.T, dir string, args ...string) qwOut {
	t.Helper()
	return qwCLI(t, qwCall{now: aoClock}, append([]string{"--dir", dir, "apply"}, args...)...)
}

func cbFind(t *testing.T, dir string) (*ceremony.Found, error) {
	t.Helper()
	return ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, dir), Now: aoClockEnv().Now})
}

func cbPlan(t *testing.T, dir string) (*ceremony.PlanOut, *ceremony.Found) {
	t.Helper()
	found, err := cbFind(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ceremony.MakeCompanyPlan(found, aoClockEnv())
	if err != nil {
		t.Fatal(err)
	}
	return p, found
}

func TestCompanyBirthAsksForTheCardSecretsAndWritesEachRequestOnce(t *testing.T) {
	dir := cbNew(t, false, nil)
	before := tree(t, dir)
	out := cbApply(t, dir, "--plan-only")
	sameTree(t, "apply --plan-only", before, tree(t, dir))
	for _, want := range []string{"request for the card root-a: " + cbRequestA + ", would be written", "request for the card root-b: " + cbRequestB + ", would be written"} {
		if out.code != 0 || !strings.Contains(out.stdout, want) {
			t.Errorf("plan-only: %d %q %q", out.code, out.stdout, out.stderr)
		}
	}
	out = cbApply(t, dir)
	for _, want := range []string{cbRequestA + ", written", "copy the folder requests/card-secrets-root-a into the requests/ folder of the bundle that adopted the card",
		"run ritueel apply there, then copy the folder back here: it then holds " + cbAnswerB, "then run ritueel apply here again"} {
		if out.code != 0 || !strings.Contains(out.stdout, want) {
			t.Errorf("apply: %d, no %q in %q %q", out.code, want, out.stdout, out.stderr)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, cbRequestA))
	if want := `{"card":"root-a","generation":1,"name":"card-secrets-root-a","serial":"101","type":"card-secrets-request","version":1}`; err != nil || string(data) != want {
		t.Errorf("the request is %q, %v", data, err)
	}
	if info, err := os.Stat(filepath.Join(dir, cbRequestA)); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("%v %v", info, err)
	}
	// one answer: only the other card is asked for, and nothing is written again
	cbWrite(t, dir, cbAnswerA, "answer of a")
	before = tree(t, dir)
	out = cbApply(t, dir)
	sameTree(t, "apply again", before, tree(t, dir))
	if out.code != 0 || !strings.Contains(out.stdout, cbRequestB+", stands already") || strings.Contains(out.stdout, "card root-a") {
		t.Errorf("%d %q %q", out.code, out.stdout, out.stderr)
	}
	if found, err := cbFind(t, dir); err != nil || !found.Nothing() || found.BearsCompanyBirth() || len(found.CardSecretsAsks()) != 1 {
		t.Errorf("%+v %v", found, err)
	}
}

func TestCompanyBirthRefusals(t *testing.T) {
	file := func(path, old, to string) func(map[string]string) {
		return func(m map[string]string) { m[path] = strings.Replace(cbFiles()[path], old, to, 1) }
	}
	long := strings.Repeat("a", 51)
	for name, c := range map[string]struct {
		change func(map[string]string)
		want   string
	}{
		"not a company birth": {file("ritueel.yaml", "  - {label: B, card: root-b}\n", ""), "root_keys holds 1 entries"},
		"no piv":              {file("ritueel.yaml", "[piv, ", "["), "policy.stores does not hold piv"},
		"no other_rows":       {file("want/cards/root-a.yaml", "other_rows: [2]\n", ""), "want/cards/root-a.yaml: write other_rows"},
		"row 2 is free":       {file("want/cards/root-b.yaml", "[2]", "[3]"), "other_rows leaves row 2 free"},
		"two rows":            {file("want/cards/root-b.yaml", "[2]", "[2, 3]"), "is 3 and that of want/cards/root-b.yaml is 4"},
		"a long card name": {func(m map[string]string) {
			m["ritueel.yaml"] = strings.Replace(cbSettings, "root-a", long, 1)
			m["want/cards/"+long+".yaml"] = strings.Replace(cbFiles()["want/cards/root-a.yaml"], "101", "303", 1)
		}, "at most 50 characters"},
		"a file under a label": {func(m map[string]string) { m["roots/A/root.json"] = "{}" }, "a birth replaces nothing"},
		"other request bytes":  {func(m map[string]string) { m[cbRequestA] = "{}" }, "is not the request that the card file asks for now"},
		"a long request":       {func(m map[string]string) { m[cbRequestA] = strings.Repeat("x", 2000) }, "is not the request that the card file asks for now"},
		"a new generation": {func(m map[string]string) {
			m["want/cards/root-a.yaml"] = cbFiles()["want/cards/root-a.yaml"] + "admin_pin_generation: 2\n"
		}, "is not the request"},
		"another file beside": {func(m map[string]string) { m["requests/card-secrets-root-a/note.txt"] = "x" }, "neither the request for card secrets nor its answer"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := cbNew(t, true, c.change)
			before := tree(t, dir)
			out := cbApply(t, dir)
			sameTree(t, name, before, tree(t, dir))
			if _, err := cbFind(t, dir); err == nil || out.code == 0 || !strings.Contains(out.stderr, c.want) {
				t.Errorf("%d %v %q", out.code, err, out.stderr)
			}
		})
	}
}

// A request is written only when every file of both cards is good.
func TestCompanyBirthWritesNoRequestWhenACardIsRefused(t *testing.T) {
	dir := cbNew(t, false, func(m map[string]string) { m["requests/card-secrets-root-b/note.txt"] = "x" })
	before := tree(t, dir)
	if out := cbApply(t, dir); out.code == 0 {
		t.Errorf("%q", out.stdout)
	}
	sameTree(t, "a refused card", before, tree(t, dir))
}

func TestCompanyBirthWithTheSwitchOff(t *testing.T) {
	dir := cbNew(t, true, nil)
	p, _ := cbPlan(t, dir)
	wanted.SetCardBornKeys(false)
	if _, err := cbFind(t, dir); err == nil {
		t.Error("root_keys is read")
	}
	if _, err := ceremony.ReadPlanOut(p.JSON); err == nil || !strings.Contains(err.Error(), "company_birth") {
		t.Errorf("the plan is read: %v", err)
	}
}

func TestCompanyBirthPlanIsSavedReadAndNotRun(t *testing.T) {
	dir := cbNew(t, true, func(m map[string]string) {
		m["requests/acme/acme.csr.pem"] = "x"
	})
	before := tree(t, dir)
	out := cbApply(t, dir, "--plan-only")
	if out.code != 0 || !strings.Contains(out.stderr, "THIS IS A TEST ROOT") {
		t.Fatalf("%d %q %q", out.code, out.stdout, out.stderr)
	}
	name := "history/" + aoClock.UTC().Format("20060102T150405Z") + "-apply/plan.json"
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ceremony.ReadPlanOut(b)
	if err != nil || !p.BearsCompanyBirth() || p.BearsMainKeys() {
		t.Fatalf("%v", err)
	}
	k := p.CompanyBirth.Keys
	if len(k) != 2 || k[0].Label != "A" || k[0].Card != "root-a" || k[0].Row != 3 || k[0].Slots.BackupRecovery != "89" || k[1].Serial != "202" ||
		p.Touches != 27 || len(p.CompanySignatures) != 11 || len(p.Births) != 6 || p.Births[0].Label != "B" || p.Births[0].Place != "202/86" ||
		len(p.LeavesOut) != 1 || p.Plan.TrustSequence == nil || *p.Plan.TrustSequence != 1 || p.Plan.LastRecordSHA256 != "" {
		t.Errorf("%s", p.JSON)
	}
	cbGolden(t, p)
	// with the switch off a saved plan and a direct apply are refused as not built, and nothing changes
	on := wanted.SetCardBornKeys(false)
	for _, args := range [][]string{{name}, nil} {
		now := tree(t, dir)
		out := cbApply(t, dir, args...)
		sameTree(t, "apply", now, tree(t, dir))
		if out.code == 0 {
			t.Errorf("apply %v: %d %q", args, out.code, out.stderr)
		}
	}
	on()
	if len(tree(t, dir)) == len(before) {
		t.Error("no plan was written")
	}
	// Run refuses it too
	w, err := fsx.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if _, err := ceremony.Run(context.Background(), ceremony.RunIn{Writer: w, Env: aoClockEnv(), Plan: p, Saved: true}); !errors.Is(err, ceremony.ErrNotBuilt) {
		t.Errorf("Run: %v", err)
	}
}

func TestCompanyBirthWithoutRecoveryKeys(t *testing.T) {
	dir := cbNew(t, true, func(m map[string]string) {
		m["ritueel.yaml"] = strings.Replace(cbSettings, "backup_recovery: true\n", "", 1)
	})
	p, _ := cbPlan(t, dir)
	if p.Touches != 21 || len(p.Births) != 4 || p.CompanyBirth.Keys[0].Slots.BackupRecovery != "" {
		t.Errorf("%s", p.JSON)
	}
	words := strings.Join(p.Words(), "\n")
	if strings.Contains(words, "backup recovery") || strings.Contains(words, "slot-89") {
		t.Error(words)
	}
}

func TestCompanyBirthPlanGoesStale(t *testing.T) {
	for name, change := range map[string][2]string{
		"another answer":  {cbAnswerA, "a new answer of a"},
		"a root file":     {"want/roots/x509.yaml", "version: 1\nkind: x509\ntest: true\n# changed\n"},
		"a request stays": {"requests/acme/acme.csr.pem", "x"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := cbNew(t, true, nil)
			p, _ := cbPlan(t, dir)
			err := ceremony.RefuseCompanyBirth(context.Background(), pfOpen(t, dir), aoClockEnv(), p)
			if !errors.Is(err, ceremony.ErrNotBuilt) {
				t.Fatal(err)
			}
			cbWrite(t, dir, change[0], change[1])
			err = ceremony.RefuseCompanyBirth(context.Background(), pfOpen(t, dir), aoClockEnv(), p)
			var r *ceremony.RefusedError
			if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonPlanStale}) {
				t.Errorf("%v", err)
			}
		})
	}
}

// cbOpen is a company bundle with an open attempt of its birth, and the plan of it.
func cbOpen(t *testing.T, births string) (string, *ceremony.PlanOut) {
	t.Helper()
	dir := cbNew(t, true, nil)
	p, found := cbPlan(t, dir)
	w, err := fsx.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := ceremony.NewFolder(w, p.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := folder.WritePlan(p.JSON, found.Wanted); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: files.FormatVersion, Ceremony: p.Name, PlanSHA256: p.SHA256}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	cbWrite(t, dir, "history/"+p.Name+"/attempt.json", string(attempt))
	cbWrite(t, dir, "history/"+p.Name+"/births.jsonl", births)
	cbWrite(t, dir, "history/"+p.Name+"/signatures.jsonl", "")
	return dir, p
}

// cbClose closes the attempt of the plan an hour after it.
func cbClose(t *testing.T, dir string, p *ceremony.PlanOut) {
	t.Helper()
	out := qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", dir, "close", p.Name, "--reason", "a test stop", "--confirm", p.SHA256)
	if out.code != 0 {
		t.Fatalf("close: %d %q %q", out.code, out.stdout, out.stderr)
	}
}

// A birth that stopped before any file and was closed: the next one is planned after that record.
func TestCompanyBirthAfterAClosedOne(t *testing.T) {
	dir, p := cbOpen(t, "")
	cbClose(t, dir, p)
	later := aoClock.Add(time.Hour)
	found, err := cbFind(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	env := aoClockEnv()
	env.Now = func() time.Time { return later.Add(time.Hour) }
	next, err := ceremony.MakeCompanyPlan(found, env)
	if err != nil {
		t.Fatal(err)
	}
	if next.Plan.LastRecordSHA256 == "" || *next.Plan.TrustSequence != 1 {
		t.Errorf("%s", next.JSON)
	}
}

// A closed birth whose journal of births holds a line, also a cut one, may have made any key of its plan: the next one
// plans to delete each.
func TestCompanyBirthAfterAClosedOneWithAKeyDeletesEveryKey(t *testing.T) {
	line := `{"at":"2026-11-26T12:00:00Z","label":"B","place":"202/86","public_key_sha256":"` + strings.Repeat("a", 64) + `","purpose":"x509-root","store":"piv"}`
	for name, births := range map[string]string{"a line": line + "\n", "a cut line": line[:20]} {
		t.Run(name, func(t *testing.T) {
			dir, p := cbOpen(t, births)
			cbClose(t, dir, p)
			found, err := cbFind(t, dir)
			if err != nil {
				t.Fatal(err)
			}
			env := aoClockEnv()
			env.Now = func() time.Time { return aoClock.Add(2 * time.Hour) }
			next, err := ceremony.MakeCompanyPlan(found, env)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range next.CompanyBirth.Keys {
				if h := k.HalfBorn; h == nil || h.X509Root == nil || h.OpenPGPPrimary == nil || h.BackupRecovery == nil {
					t.Errorf("%s: %+v", k.Label, k.HalfBorn)
				}
			}
		})
	}
}

// The next birth after a closed one, in the same row and in another row, with and without a sign that a key was made.
func TestCompanyBirthInARowAfterAClosedOne(t *testing.T) {
	line := `{"at":"2026-11-26T12:00:00Z","label":"B","place":"202/86","public_key_sha256":"` + strings.Repeat("a", 64) + `","purpose":"x509-root","store":"piv"}` + "\n"
	const said = "another bundle may use that row now, so delete nothing there by hand"
	for name, c := range map[string]struct {
		births  string
		taken   bool
		refusal string
	}{
		"no sign, the same row":   {"", false, ""},
		"no sign, another row":    {"", true, ""},
		"a key line, another row": {line, true, "add a row that is missing in other_rows"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, p := cbOpen(t, c.births)
			cbClose(t, dir, p)
			if c.taken {
				for card, serial := range map[string]string{"root-a": "101", "root-b": "202"} {
					cbWrite(t, dir, "want/cards/"+card+".yaml",
						"version: 1\nserial: \""+serial+"\"\nkind: rehearsal\napplications: [piv]\nother_rows: [2, 3]\n")
				}
			}
			out := qwCLI(t, qwCall{now: aoClock.Add(2 * time.Hour)}, "--dir", dir, "apply", "--plan-only")
			found, err := cbFind(t, dir)
			if c.refusal != "" {
				var r *ceremony.RefusedError
				if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBirthStopped}) || !strings.Contains(err.Error(), c.refusal) {
					t.Fatalf("%v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			env := aoClockEnv()
			env.Now = func() time.Time { return aoClock.Add(2 * time.Hour) }
			next, err := ceremony.MakeCompanyPlan(found, env)
			if err != nil || out.code != 0 {
				t.Fatal(err, out.stderr)
			}
			left := next.CompanyBirth.LeftBehind
			all := out.stdout + out.stderr
			if !c.taken {
				if len(left) != 0 || next.CompanyBirth.Keys[0].HalfBorn == nil || strings.Contains(all, said) || !strings.Contains(all, "touches: at most 33;") {
					t.Errorf("%+v %s", left, all)
				}
				return
			}
			if len(left) != 6 || next.CompanyBirth.Keys[0].Row != 4 || next.CompanyBirth.Keys[0].HalfBorn != nil || next.CompanyBirth.Keys[1].HalfBorn != nil ||
				!strings.Contains(all, said) || !strings.Contains(all, "not deleted: slot 86 of the card root-b, serial 202") || strings.Contains(all, "at most") {
				t.Errorf("%+v %s", left, all)
			}
		})
	}
}

func TestCompanyBirthWithAnOpenAttemptIsRefused(t *testing.T) {
	dir, _ := cbOpen(t, "")
	before := tree(t, dir)
	out := cbApply(t, dir)
	sameTree(t, "apply", before, tree(t, dir))
	_, err := cbFind(t, dir)
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonUnfinishedCeremony}) || out.code == 0 {
		t.Errorf("%d %v %q", out.code, err, out.stderr)
	}
}

// An answer that the program cannot use is never to be deleted: it is moved out and kept.
func TestCompanyBirthRefusesAnAnswerWithoutItsRequestAndAnEmptyOne(t *testing.T) {
	for name, c := range map[string]struct {
		change func(dir string)
		want   string
	}{
		"no request": {func(dir string) {
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(cbRequestA))); err != nil {
				t.Fatal(err)
			}
		}, cbAnswerA + " is an answer that has no request: move it out of the bundle and keep it"},
		"empty": {func(dir string) { cbWrite(t, dir, cbAnswerB, "") }, cbAnswerB + " is empty, so it is no answer: move it out of the bundle and keep it"},
		"another request": {func(dir string) { cbWrite(t, dir, cbRequestA, "{}") },
			"move the folder requests/card-secrets-root-a out of the bundle and keep it"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := cbNew(t, true, nil)
			c.change(dir)
			before := tree(t, dir)
			out := cbApply(t, dir)
			sameTree(t, name, before, tree(t, dir))
			if out.code == 0 || !strings.Contains(out.stderr, c.want) || strings.Contains(out.stderr, "delete") {
				t.Errorf("%d %q", out.code, out.stderr)
			}
		})
	}
}

// What the plan shows of the signed texts and ends is what the signing puts into the certificates and keys.
func TestCompanyBirthPlanShowsWhatIsSigned(t *testing.T) {
	p, _ := cbPlan(t, cbNew(t, true, nil))
	b := p.CompanyBirth
	if b.Name != "Example" || b.ReleaseAddress != "release@example.org" || !b.Test || b.Ends != "2029-11-26T12:00:00Z" {
		t.Fatalf("%s", p.JSON)
	}
	in := ceremony.CompanyMakeIn{Name: b.Name, Address: b.ReleaseAddress, Test: b.Test, Time: p.Time, Sequence: 1,
		Labels: [2]string{b.Keys[0].Label, b.Keys[1].Label}, Serials: map[string]*big.Int{}, Attested: map[ceremony.CompanyKey][]byte{}}
	signers := map[ceremony.CompanyKey]crypto.Signer{}
	for _, k := range b.Keys {
		serial, ok := new(big.Int).SetString(k.CertificateSerial, 16)
		if !ok {
			t.Fatal(k.CertificateSerial)
		}
		in.Serials[k.Label] = serial
		for _, purpose := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			id := ceremony.CompanyKey{Label: k.Label, Purpose: purpose}
			signers[id] = key
			if in.Attested[id], err = x509.MarshalPKIXPublicKey(key.Public()); err != nil {
				t.Fatal(err)
			}
		}
	}
	in.Signer = func(_ context.Context, id ceremony.CompanyKey) (crypto.Signer, error) { return signers[id], nil }
	made, err := ceremony.MakeCompany(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range made.Files {
		switch {
		case strings.HasSuffix(f.Path, "/ca-bundle.pem"):
			for block, rest := pem.Decode(f.Data); block != nil; block, rest = pem.Decode(rest) {
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				i := slices.IndexFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.CertificateName == cert.Subject.CommonName })
				if i < 0 || cert.NotAfter.UTC().Format(time.RFC3339) != b.Ends {
					t.Errorf("certificate %q ends %v", cert.Subject.CommonName, cert.NotAfter)
				}
				seen++
			}
		case strings.HasSuffix(f.Path, "/keyring.gpg"):
			keys, err := pgp.ReadKeyRing(bytes.NewReader(f.Data))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range keys {
				for id, identity := range e.Identities {
					life := identity.SelfSignature.KeyLifetimeSecs
					if !slices.ContainsFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.UserID == id }) || life == nil ||
						e.PrimaryKey.CreationTime.Add(time.Duration(*life)*time.Second).UTC().Format(time.RFC3339) != b.Ends {
						t.Errorf("user ID %q, lifetime %v", id, life)
					}
					seen++
				}
			}
		}
	}
	if seen != 4 {
		t.Errorf("%d certificates and user IDs", seen)
	}
}

// A real root has no test mark, and the firmware that is asked for is that of the policy when it is higher.
func TestCompanyBirthPlanOfARealRoot(t *testing.T) {
	dir := cbNew(t, false, nil)
	for p, text := range cbFiles() {
		text = strings.Replace(text, "kind: rehearsal", "kind: root", 1)
		text = strings.Replace(text, "test: true\n", "", 1)
		cbWrite(t, dir, p, strings.Replace(text, "min_firmware: 5.7.0", "min_firmware: 5.8.0", 1))
	}
	if out := cbApply(t, dir); out.code != 0 {
		t.Fatalf("the requests: %d %s", out.code, out.stderr)
	}
	cbWrite(t, dir, cbAnswerA, "answer of a")
	cbWrite(t, dir, cbAnswerB, "answer of b")
	p, _ := cbPlan(t, dir)
	words := strings.Join(p.Words(), "\n")
	if p.CompanyBirth.Test || p.CompanyBirth.Keys[1].Needs.Firmware != "5.8.0" || strings.Contains(words, "TEST ONLY") ||
		!strings.Contains(words, "THIS IS A REAL ROOT") || !strings.Contains(words, "a real root is made once") ||
		!strings.Contains(words, "firmware 5.8.0 or later") || !strings.Contains(words, "certificate name: Example Root A\n") {
		t.Errorf("%s\n%s", p.JSON, words)
	}
}

// Every member that the format reader does not judge, changed by hand.
func TestCompanyBirthPlanIsReadStrictly(t *testing.T) {
	p, _ := cbPlan(t, cbNew(t, true, nil))
	list := func(v any) []any { return v.([]any) }
	obj := func(v any) map[string]any { return v.(map[string]any) }
	birth := func(m map[string]any) map[string]any { return obj(m["company_birth"]) }
	left := func(serial, slot string) []any {
		return []any{map[string]any{"ceremony": "20260101T000000Z-apply", "label": "C", "card": "root-c", "serial": serial, "slot": slot}}
	}
	swap := func(v []any) { v[0], v[1] = v[1], v[0] }
	for name, change := range map[string]func(map[string]any){
		"a write less":          func(m map[string]any) { birth(m)["writes"] = list(birth(m)["writes"])[1:] },
		"a write more":          func(m map[string]any) { birth(m)["writes"] = append(list(birth(m)["writes"]), "roots/C/root.json") },
		"outside files":         func(m map[string]any) { swap(list(birth(m)["outside_files"])) },
		"births":                func(m map[string]any) { swap(list(m["births"])) },
		"a birth's place":       func(m map[string]any) { obj(list(m["births"])[0])["place"] = "202/9a" },
		"a birth less":          func(m map[string]any) { m["births"] = list(m["births"])[1:] },
		"signatures":            func(m map[string]any) { swap(list(m["signatures"])) },
		"a signature's key":     func(m map[string]any) { obj(list(m["signatures"])[10])["key"] = "A" },
		"a signature less":      func(m map[string]any) { m["signatures"] = list(m["signatures"])[1:] },
		"touches":               func(m map[string]any) { m["touches"] = 26 },
		"left behind, our card": func(m map[string]any) { birth(m)["left_behind"] = left("101", "86") },
		"left behind, no slot":  func(m map[string]any) { birth(m)["left_behind"] = left("303", "zz") },
		"left behind, twice":    func(m map[string]any) { birth(m)["left_behind"] = append(left("303", "86"), left("303", "86")...) },
		"number without record": func(m map[string]any) { m["trust_sequence"] = 2 },
		"number 0":              func(m map[string]any) { m["trust_sequence"] = 0 },
		"another number":        func(m map[string]any) { m["last_record_sha256"], m["trust_sequence"] = strings.Repeat("a", 64), 2 },
		"two rows": func(m map[string]any) {
			k := obj(list(birth(m)["keys"])[1])
			k["row"], k["slots"] = 4, map[string]any{"x509_root": "8a", "openpgp_primary": "8b", "backup_recovery": "8d"}
		},
		"a wanted file less": func(m map[string]any) { m["wanted"] = list(m["wanted"])[1:] },
		"another leaves out": func(m map[string]any) {
			m["leaves_out"] = []any{map[string]any{"object": "requests/x", "reason": "no"}}
		},
		"made_at":           func(m map[string]any) { m["made_at"] = "2026-01-01T00:00:00Z" },
		"ceremony":          func(m map[string]any) { m["ceremony"] = "20260101T000000Z-apply" },
		"an unknown member": func(m map[string]any) { m["base_sequence"] = 1 },
		"another name":      func(m map[string]any) { birth(m)["name"] = "Other" },
		"another address":   func(m map[string]any) { birth(m)["release_address"] = "other@example.org" },
		"no test mark":      func(m map[string]any) { birth(m)["test"] = false },
		"test left out":     func(m map[string]any) { delete(birth(m), "test") },
		"another end":       func(m map[string]any) { birth(m)["ends"] = "2030-11-26T12:00:00Z" },
		"another certificate name": func(m map[string]any) {
			obj(list(birth(m)["keys"])[1])["certificate_name"] = "Example Root A (TEST ONLY)"
		},
		"another user ID": func(m map[string]any) {
			obj(list(birth(m)["keys"])[0])["user_id"] = "Example Release Root A <release@example.org>"
		},
	} {
		var m map[string]any
		if err := json.Unmarshal(p.JSON, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		b, err := canonjson.Marshal(mkyInts(m))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ceremony.ReadPlanOut(b); err == nil {
			t.Errorf("%s: the plan is read", name)
		}
	}
}

// cbGolden holds the words to cbCompanyWords, with the values that differ from run to run written as names.
func cbGolden(t *testing.T, p *ceremony.PlanOut) {
	t.Helper()
	replace := []string{p.SHA256, "PLAN-DIGEST"}
	for _, f := range p.Wanted {
		replace = append(replace, f.SHA256[:8], "DIGEST")
	}
	if got := strings.NewReplacer(replace...).Replace(strings.Join(p.Words(), "\n") + "\n"); got != cbCompanyWords {
		t.Errorf("the words are:\n%s", got)
	}
}

const cbCompanyWords = `ceremony 20261126T120000Z-apply, made at 2026-11-26T12:00:00Z, by ritueel dev (linux/amd64)
makes the company's root on two root cards: the keys A and B, in row 3 of each card
THIS IS A TEST ROOT (TEST ONLY): its names, certificates and armoured files say so; name rehearsal cards only, never the serial of a real card
signed into the certificates and keys: the company's name Example and the release address release@example.org
apply runs it at a terminal, with --revocation-dir
have ready:
  the root card root-a, serial 101, row 3, with its PIN
  its answer requests/card-secrets-root-a/card-secrets-root-a.card-secrets.age and the hand-over passphrase of that answer
  the root card root-b, serial 202, row 3, with its PIN
  its answer requests/card-secrets-root-b/card-secrets-root-b.card-secrets.age and the hand-over passphrase of that answer
  two sheets of paper for each recovery key and a pen, and about 10 minutes for each key: you write each paper by hand, two copies, and type both back
  a place for each copy: one copy of each paper goes to each of the two places where the cards are kept
  a new passphrase for the sealed file of each card: one may serve both cards, and it is not a hand-over passphrase
  a passphrase for the file of the backup recovery pair in software, not used elsewhere in this run: write it on paper, never in the password manager that holds the file
  an empty folder outside the bundle for --revocation-dir
the factory PIN is never sent; the answer files are deleted by hand after the birth
key A: card root-a, serial 101, row 3
  certificate name: Example Root A (TEST ONLY)
  user ID: Example Release Root A (TEST ONLY) <release@example.org>
  made at 2026-11-26T12:00:00Z, which fixes the fingerprint; the certificate and the primary end 2029-11-26T12:00:00Z
  slot 86: the X.509 root, ECDSA P-384, PIN always, touch always; it signs its certificate, its removal authorisation and root lists
  slot 87: the OpenPGP release primary, ECDSA P-384, PIN always, touch always; it signs itself and its revocations
  slot 89: the backup recovery key, ECDH P-384, PIN always, touch always; it signs nothing and is for an emergency only
  the card needs 3 tries left of its PIN, a PIN that you set, the slots of row 3 empty, and firmware 5.7.4 or later
  OTP, the one-time password application, must be off on the card
  the PUK of the answer is proven on the card; a wrong PUK costs one of its tries
key B: card root-b, serial 202, row 3
  certificate name: Example Root B (TEST ONLY)
  user ID: Example Release Root B (TEST ONLY) <release@example.org>
  made at 2026-11-26T12:00:00Z, which fixes the fingerprint; the certificate and the primary end 2029-11-26T12:00:00Z
  slot 86: the X.509 root, ECDSA P-384, PIN always, touch always; it signs its certificate, its removal authorisation and root lists
  slot 87: the OpenPGP release primary, ECDSA P-384, PIN always, touch always; it signs itself and its revocations
  slot 89: the backup recovery key, ECDH P-384, PIN always, touch always; it signs nothing and is for an emergency only
  the card needs 3 tries left of its PIN, a PIN that you set, the slots of row 3 empty, and firmware 5.7.4 or later
  OTP, the one-time password application, must be off on the card
  the PUK of the answer is proven on the card; a wrong PUK costs one of its tries
the order of the cards, with one card reader:
  1. put in root-a: it is proven, and nothing is changed
  2. swap to root-b: it is proven; then you write and type back the papers; both sealed files are written; then its keys are born
  3. swap to root-a: its keys are born, you compare the fingerprints, and it signs
  4. swap to root-b: it signs, the root list last
  with both cards plugged in there is no swap
signatures: 11; none can be fixed before the keys are born, so each is derived from a key made in this ceremony
  1: primary-self-signature of A by key A
  2: primary-revocation of A (compromised) by key A
  3: primary-revocation of A (superseded) by key A
  4: root-certificate of A by key A
  5: root-removal of A by key A
  6: primary-self-signature of B by key B
  7: primary-revocation of B (compromised) by key B
  8: primary-revocation of B (superseded) by key B
  9: root-certificate of B by key B
  10: root-removal of B by key B
  11: root-list of both keys by key B
touches: 27; a card blinks while it waits for your touch
  card root-a: 13, of them 8 to set up the keys (check-management-key, write-placeholder, make-key, write-placeholder, make-key, write-placeholder, make-key, prove-recovery-key) and 5 for signatures
  card root-b: 14, of them 8 to set up the keys (check-management-key, write-placeholder, make-key, write-placeholder, make-key, write-placeholder, make-key, prove-recovery-key) and 6 for signatures
a birth that stopped is never resumed: close it, and then plan the birth again
writes into the bundle:
  roots/A/root.json
  roots/A/attestation/slot-86.pem
  roots/A/attestation/slot-87.pem
  roots/A/attestation/slot-89.pem
  roots/A/attestation/card.pem
  roots/A/attestation/result.json
  roots/A/recovery.pub.pem
  roots/A/recovery-pair.json
  roots/A/recovery-software-pair.json
  roots/B/root.json
  roots/B/attestation/slot-86.pem
  roots/B/attestation/slot-87.pem
  roots/B/attestation/slot-89.pem
  roots/B/attestation/card.pem
  roots/B/attestation/result.json
  roots/B/recovery.pub.pem
  roots/B/recovery-pair.json
  sealed/cards/root-a-*.age
  sealed/cards/root-b-*.age
  trust/1-*/root-list.json
  trust/1-*/root-list.jws
  trust/1-*/ca-bundle.pem
  trust/1-*/keyring.gpg
writes these files to the folder outside the bundle, and to no other place:
  <fingerprint of A>.compromised.asc
  <fingerprint of A>.superseded.asc
  <pin of A>.removal.jws
  <fingerprint of B>.compromised.asc
  <fingerprint of B>.superseded.asc
  <pin of B>.removal.jws
  recovery-software.age
  recovery-software.age is the backup recovery pair in software: keep it as the guide says, apart from its passphrase; the two lines below are of the other files
  keep two copies, apart from the cards; they cannot sign, and whoever has one can end a key
  if they are lost and a card or its PIN is lost too, you cannot revoke that key, nor take it out of the root list without its own signature
leaves out requests/acme: a change of the root keys runs alone (record 0007, rule 9)
wanted file ritueel.yaml, digest DIGEST
wanted file want/cards/root-a.yaml, digest DIGEST
wanted file want/cards/root-b.yaml, digest DIGEST
wanted file want/roots/openpgp.yaml, digest DIGEST
wanted file want/roots/x509.yaml, digest DIGEST
plan digest PLAN-DIGEST
`
