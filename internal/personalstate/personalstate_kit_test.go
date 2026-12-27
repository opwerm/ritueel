package personalstate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
)

// The builders of the tests of package personalstate: a bundle that a real adoption made with the real key store, copies of it to
// change, and a few ways to change a bundle so that the history stays clean and only the files that this package reads disagree.
// Every name starts with qu.

const (
	quSettings = "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: quokka@example.org\npolicy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	quRootFmt  = "version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: \"2029-11-20\"}\n"
	quPass     = "a new passphrase for the key file of the test"
	quEnd      = "2029-11-20T00:00:00Z"
)

var quClock = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

// quRun runs the command line with the clock of the test and returns the exit code and what it wrote.
func quRun(t testing.TB, now time.Time, args ...string) (cli.ExitCode, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), args, cli.Env{
		Harden: func(func(error)) error { return nil }, // the protection of the program, which a test does without
		Stdin:  strings.NewReader(""), Stdout: &stdout, Stderr: &stderr,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return now },
	})
	return code, stdout.String(), stderr.String()
}

// quPipe gives the lines to a descriptor and returns its number; the command closes it.
func quPipe(t testing.TB, lines ...string) string {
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

// quKeyOf makes the exported key of the variant.
func quKeyOf(t testing.TB, variant int, identities ...exporttest.Identity) *exporttest.Key {
	t.Helper()
	if len(identities) == 0 {
		identities = []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}
	}
	return exporttest.Make(t, exporttest.Spec{Variant: variant, Identities: identities, Subkeys: exporttest.EncryptionAndSigning})
}

// quAdopt adopts the key in a bundle of the test with the real key store, and returns the bundle.
func quAdopt(t testing.TB, k *exporttest.Key) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"ritueel.yaml":            quSettings,
		"want/roots/openpgp.yaml": strings.Replace(quRootFmt, "%q", `"`+k.Fingerprint+`"`, 1),
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	export := filepath.Join(t.TempDir(), "key.gpg")
	if err := os.WriteFile(export, k.File, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := quRun(t, quClock, "--dir", dir, "--output", "json", "apply", "--plan-only", "--import", export)
	if code != cli.ExitOK {
		t.Fatalf("the plan: (%d) %s %s", int(code), out, errText)
	}
	var plan struct {
		Plan struct{ Path, SHA256 string }
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil || plan.Plan.Path == "" {
		t.Fatalf("the plan: %v %s", err, out)
	}
	keys := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, errText = quRun(t, quClock, "--dir", dir, "apply", plan.Plan.Path, "--import", export, "--key-dir", keys, "--confirm", plan.Plan.SHA256, "--passphrase-fd", quPipe(t, "", quPass))
	if code != cli.ExitOK {
		t.Fatalf("the adoption: (%d) %s %s", int(code), out, errText)
	}
	return dir
}

// quCompany makes a bundle that is not personal: the one that new --test-root makes, applied once.
func quCompany(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	dir, keys := filepath.Join(root, "ca"), filepath.Join(root, "keys")
	if code, out, e := quRun(t, quClock, "new", "--test-root", dir); code != cli.ExitOK {
		t.Fatalf("new: %d %s %s", int(code), out, e)
	}
	if err := os.Remove(filepath.Join(dir, "want", "roots", "openpgp.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, e := quRun(t, quClock, "--dir", dir, "--output", "json", "apply", "--plan-only", "--key-dir", keys)
	if code != cli.ExitOK {
		t.Fatalf("the plan: %d %s %s", int(code), out, e)
	}
	var plan struct {
		Plan struct{ Path, SHA256 string }
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatal(err)
	}
	tick := quClock
	n := 0
	var stdout, stderr bytes.Buffer
	c := cli.Run(context.Background(), []string{"--dir", dir, "apply", plan.Plan.Path, "--key-dir", keys, "--confirm", plan.Plan.SHA256}, cli.Env{
		Harden: func(func(error)) error { return nil },
		Stdin:  strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"},
		Now: func() time.Time { n++; return tick.Add(time.Duration(n) * time.Second) },
	})
	if c != cli.ExitOK {
		t.Fatalf("the apply: %d %s", int(c), stderr.String())
	}
	return dir
}

// quCopy copies a folder with the modes of its files and folders, into a new folder of the test.
func quCopy(t testing.TB, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "bundle")
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(to, info.Mode().Perm()|0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func quRead(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func quWrite(t testing.TB, p string, b []byte) {
	t.Helper()
	_ = os.RemoveAll(p)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func quSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// quRecordPath is the path of the record.json of the folder of the first ceremony, and the folder.
func quRecordPath(t testing.TB, bundle string) (record, folder string) {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil || len(ents) == 0 {
		t.Fatalf("no history: %v", err)
	}
	folder = filepath.Join(bundle, "history", ents[0].Name())
	return filepath.Join(folder, "record.json"), folder
}

// quTrust is the folder of the trust set, the certificate and the armoured file.
func quTrust(t testing.TB, bundle string) (dir, pgp, asc string) {
	t.Helper()
	sets, err := os.ReadDir(filepath.Join(bundle, "trust"))
	if err != nil || len(sets) != 1 {
		t.Fatalf("the trust sets: %v %v", sets, err)
	}
	dir = filepath.Join(bundle, "trust", sets[0].Name())
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		switch filepath.Ext(e.Name()) {
		case ".pgp":
			pgp = filepath.Join(dir, e.Name())
		case ".asc":
			asc = filepath.Join(dir, e.Name())
		}
	}
	return dir, pgp, asc
}

// quEditRecord changes the record of the first ceremony with edit and writes it back in its canonical form.
func quEditRecord(t testing.TB, bundle string, edit func(*files.Record)) {
	t.Helper()
	p, _ := quRecordPath(t, bundle)
	rec, err := files.ReadRecord(quRead(t, p))
	if err != nil {
		t.Fatal(err)
	}
	edit(rec)
	b, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, p, b)
}

// quSetListed writes into the record the digest of b for the artifact at the path, or drops the artifact when drop is set.
func quSetListed(t testing.TB, bundle, path string, b []byte, drop bool) {
	t.Helper()
	quEditRecord(t, bundle, func(rec *files.Record) {
		var keep []files.FileRef
		found := false
		for _, a := range rec.Artifacts {
			if a.Path == path {
				found = true
				if drop {
					continue
				}
				a.SHA256 = files.Digest(b)
			}
			keep = append(keep, a)
		}
		if !found {
			t.Fatalf("the record lists no %s", path)
		}
		rec.Artifacts = keep
	})
}

// quRootMap changes the members of root.json as a JSON object and writes the digest of the new bytes in the record.
func quRootMap(t testing.TB, bundle string, edit func(m map[string]any)) {
	t.Helper()
	p := filepath.Join(bundle, "roots", "A", "root.json")
	var m map[string]any
	if err := json.Unmarshal(quRead(t, p), &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, p, b)
	quSetListed(t, bundle, "roots/A/root.json", b, false)
}

// quSwapCertificate puts another certificate of the same key, as the reader writes it from an export of the Spec, into the trust set
// with the armoured form, the folder name and the record agreeing, so that the history is clean.
func quSwapCertificate(t testing.TB, bundle string, spec exporttest.Spec) {
	t.Helper()
	spec.Variant = 0
	if len(spec.Identities) == 0 {
		spec.Identities = []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}
	}
	spec.Subkeys = exporttest.EncryptionAndSigning
	k := exporttest.Make(t, spec)
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	cert := fk.Certificate()
	fk.Wipe()
	quPutCertificate(t, bundle, k.Fingerprint, cert)
}

// quCertificateOf is the certificate of the key of the variant 0 that the reader writes from an export of the Spec.
func quCertificateOf(t testing.TB, spec exporttest.Spec) []byte {
	t.Helper()
	spec.Variant = 0
	if len(spec.Identities) == 0 {
		spec.Identities = []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}
	}
	spec.Subkeys = exporttest.EncryptionAndSigning
	fk, err := openpgp.ReadForeignKey(exporttest.Make(t, spec).File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	return fk.Certificate()
}

// quPutCertificate writes the certificate as the one of the trust set, under the names of the fingerprint.
func quPutCertificate(t testing.TB, bundle, fp string, cert []byte) {
	t.Helper()
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	oldDir, oldPGP, _ := quTrust(t, bundle)
	d := quSum(cert)
	newDir := filepath.Join(filepath.Dir(oldDir), "1-"+d[:8])
	if err := os.Rename(oldDir, newDir); err != nil {
		t.Fatal(err)
	}
	oldName := strings.TrimSuffix(filepath.Base(oldPGP), ".pgp")
	_ = os.Remove(filepath.Join(newDir, oldName+".pgp"))
	_ = os.Remove(filepath.Join(newDir, oldName+".asc"))
	quWrite(t, filepath.Join(newDir, fp+".pgp"), cert)
	quWrite(t, filepath.Join(newDir, fp+".asc"), armoured)
	quEditRecord(t, bundle, func(rec *files.Record) {
		for i, a := range rec.Artifacts {
			switch {
			case strings.HasPrefix(a.Path, "trust/") && strings.HasSuffix(a.Path, ".pgp"):
				rec.Artifacts[i].Path, rec.Artifacts[i].SHA256 = "trust/1-"+d[:8]+"/"+fp+".pgp", d
			case strings.HasPrefix(a.Path, "trust/") && strings.HasSuffix(a.Path, ".asc"):
				rec.Artifacts[i].Path, rec.Artifacts[i].SHA256 = "trust/1-"+d[:8]+"/"+fp+".asc", quSum(armoured)
			}
		}
	})
}

// quSecondRecord adds a second record that is a copy of the first, chained to it, and returns the digests of the two.
func quSecondRecord(t testing.TB, bundle string) (first, second, folder string) {
	t.Helper()
	rp, src := quRecordPath(t, bundle)
	name := "20261121T100000Z-apply"
	dst := filepath.Join(bundle, "history", name)
	quCopyTo(t, src, dst)
	b1 := quRead(t, rp)
	rec, err := files.ReadRecord(b1)
	if err != nil {
		t.Fatal(err)
	}
	rec.Ceremony, rec.PrevRecordSHA256 = name, files.Digest(b1)
	nb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "record.json"), nb)
	return files.Digest(b1), files.Digest(nb), name
}

func quCopyTo(t testing.TB, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// quFS opens the bundle for reading.
func quFS(t testing.TB, dir string) fsx.FS {
	t.Helper()
	f, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// quChangingFS is a folder of a bundle that gives other bytes for one file from its n-th read on, as a folder that is changed while
// it is read does: the history has read the file by then, and the package under test reads it again.
type quChangingFS struct {
	fsx.FS
	state *quChange
	path  string
}

type quChange struct {
	target string
	from   int
	reads  int
	served bool
	change func([]byte) []byte
}

func (c *quChangingFS) OpenDir(name string) (fsx.FS, error) {
	d, err := c.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &quChangingFS{FS: d, state: c.state, path: strings.TrimPrefix(c.path+"/"+name, "/")}, nil
}

func (c *quChangingFS) ReadFile(name string) ([]byte, error) {
	b, err := c.FS.ReadFile(name)
	if err != nil {
		return nil, err
	}
	if full := strings.TrimPrefix(c.path+"/"+name, "/"); full == c.state.target {
		c.state.reads++
		if c.state.reads >= c.state.from {
			c.state.served = true
			return c.state.change(b), nil
		}
	}
	return b, nil
}

var _ io.Reader = (*bytes.Reader)(nil)

// quListing is every entry of the folder, with its mode, size, modification time and the digest of a file.
func quListing(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		line := rel + " " + info.Mode().String() + " " + strconv.FormatInt(info.Size(), 10) + " " + strconv.FormatInt(info.ModTime().UnixNano(), 10)
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			line += " " + quSum(b)
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// quStop makes the newest ceremony of the bundle look like a run that stopped after its signatures: its record, its root file and its trust set are taken
// away, and the attempt, the plan and the journals stand. It returns the name of the ceremony.
func quStop(t testing.TB, bundle string) string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "-apply") && e.Name() > name {
			name = e.Name()
		}
	}
	if name == "" {
		t.Fatal("no ceremony folder")
	}
	if err := os.Remove(filepath.Join(bundle, "history", name, "record.json")); err != nil {
		t.Fatal(err)
	}
	labels, _ := os.ReadDir(filepath.Join(bundle, "roots"))
	for _, l := range labels {
		if err := os.RemoveAll(filepath.Join(bundle, "roots", l.Name(), "root.json")); err != nil {
			t.Fatal(err)
		}
	}
	sets, _ := os.ReadDir(filepath.Join(bundle, "trust"))
	for _, s := range sets {
		if err := os.RemoveAll(filepath.Join(bundle, "trust", s.Name())); err != nil {
			t.Fatal(err)
		}
	}
	return name
}

// quFolderDigest is the digest of a file of the bundle.
func quFolderDigest(t testing.TB, path string) string {
	t.Helper()
	return files.Digest(quRead(t, path))
}

// quNewest is the name of the newest folder of history/ whose name has the part, and the digest of its record.
func quNewest(t testing.TB, bundle, part string) (name, record string) {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), part) && e.Name() > name {
			if _, err := os.Stat(filepath.Join(bundle, "history", e.Name(), "record.json")); err == nil {
				name = e.Name()
			}
		}
	}
	if name == "" {
		t.Fatalf("no folder with %q and a record", part)
	}
	return name, quFolderDigest(t, filepath.Join(bundle, "history", name, "record.json"))
}

// quCloseAndAdoptAgain makes the bundle hold a real chain of two records that this version judges: the adoption is made to look like a run that stopped, its
// attempt is closed with the command, and the key is adopted again in the same bundle under a fresh key directory. The chain is a closing record and then one
// completed adoption. It returns the digest of the closing record, and the folder and the digest of the adoption record.
func quCloseAndAdoptAgain(t testing.TB, bundle string, k *exporttest.Key) (closing, folder, adoption string) {
	t.Helper()
	name := quStop(t, bundle)
	code, out, e := quRun(t, quClock.Add(10*time.Second), "--dir", bundle, "--output", "json", "close", name, "--reason", "the run was stopped", "--confirm", quFolderDigest(t, filepath.Join(bundle, "history", name, "plan.json")))
	if code != cli.ExitOK {
		t.Fatalf("the close: (%d) %s %s", int(code), out, e)
	}
	_, closing = quNewest(t, bundle, "-close-")
	export := filepath.Join(t.TempDir(), "key.gpg")
	if err := os.WriteFile(export, k.File, 0o600); err != nil {
		t.Fatal(err)
	}
	at := quClock.Add(20 * time.Second)
	code, out, e = quRun(t, at, "--dir", bundle, "--output", "json", "apply", "--plan-only", "--import", export)
	if code != cli.ExitOK {
		t.Fatalf("the plan: (%d) %s %s", int(code), out, e)
	}
	var plan struct {
		Plan struct{ Path, SHA256 string }
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil || plan.Plan.Path == "" {
		t.Fatalf("the plan: %v %s", err, out)
	}
	keys := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, e = quRun(t, at, "--dir", bundle, "apply", plan.Plan.Path, "--import", export, "--key-dir", keys, "--confirm", plan.Plan.SHA256, "--passphrase-fd", quPipe(t, "", quPass))
	if code != cli.ExitOK {
		t.Fatalf("the second adoption: (%d) %s %s", int(code), out, e)
	}
	folder, adoption = quNewest(t, bundle, "-apply")
	return closing, folder, adoption
}

// quSecondAdoption adds a second record of an adoption that lists a set of its own: the files of the first set again, at the next trust number in a folder of
// their own, with the plan and the attempt of its own ceremony; chained to the first record. It returns the digests of the two records, the folder of the
// second and the name of its set.
func quSecondAdoption(t testing.TB, bundle string) (first, second, folder, set string) {
	t.Helper()
	rp, src := quRecordPath(t, bundle)
	name := "20261121T100000Z-apply"
	dst := filepath.Join(bundle, "history", name)
	quCopyTo(t, src, dst)
	b1 := quRead(t, rp)
	rec, err := files.ReadRecord(b1)
	if err != nil {
		t.Fatal(err)
	}
	dir, pgp, _ := quTrust(t, bundle)
	cert := quRead(t, pgp)
	set = personalset.SetName(rec.TrustSequence+1, files.Digest(cert))
	if err := os.MkdirAll(filepath.Join(bundle, "trust", set), 0o755); err != nil {
		t.Fatal(err)
	}
	oldSet := "trust/" + filepath.Base(dir) + "/"
	for i, a := range rec.Artifacts {
		if rest, ok := strings.CutPrefix(a.Path, oldSet); ok {
			rec.Artifacts[i].Path = "trust/" + set + "/" + rest
			quWrite(t, filepath.Join(bundle, rec.Artifacts[i].Path), quRead(t, filepath.Join(bundle, a.Path)))
		}
	}
	slices.SortFunc(rec.Artifacts, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	// the plan and the attempt of the ceremony name their own ceremony and trust number
	plan, err := files.ReadPlan(quRead(t, filepath.Join(dst, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	seq := rec.TrustSequence + 1
	plan.Ceremony, plan.TrustSequence = name, &seq
	pb, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "plan.json"), pb)
	att, err := files.ReadAttempt(quRead(t, filepath.Join(dst, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	att.Ceremony, att.PlanSHA256 = name, files.Digest(pb)
	ab, err := att.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "attempt.json"), ab)
	rec.Ceremony, rec.PrevRecordSHA256, rec.TrustSequence = name, files.Digest(b1), seq
	rec.PlanSHA256, rec.AttemptSHA256 = files.Digest(pb), files.Digest(ab)
	nb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, filepath.Join(dst, "record.json"), nb)
	return files.Digest(b1), files.Digest(nb), name, set
}
