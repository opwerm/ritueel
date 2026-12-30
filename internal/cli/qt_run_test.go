//go:build linux

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"ritueel.id/ritueel/internal/testrepo"
)

// Whole runs of an adoption through the command, with the real key store: the saved form with a descriptor and the direct form at a
// terminal, for an export that is protected and for one that is not. Each run is held to what it wrote.

func qtSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func qtRead(t testing.TB, root, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// qtDecrypt opens an age file of the key directory with a passphrase.
func qtDecrypt(p, pass string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(f, id)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// qtDone is what a finished adoption left, found on the disk and not in the output.
type qtDone struct {
	recordSum string
	planSum   string
	set       string // trust/1-xxxxxxxx
	artifacts []string
	keyFiles  []string
}

// qtVerifyDone holds a run that ended well to the disk: the files that stand (exactly), the key directory (exactly), the lines for a
// person, the object of the result when the run was in JSON (byte for byte), the key files (they open with the new passphrase and not
// with the old one), and the commands that read the bundle.
func qtVerifyDone(t *testing.T, rig *qtRig, res result, asJSON bool, by string, before qtState) qtDone {
	deep := by == "flag" // the revocation files are opened once in each form: opening a key file takes a second
	t.Helper()
	if res.code != ExitOK {
		t.Fatalf("exit code %d; stderr %q", int(res.code), res.stderr)
	}
	name := apName
	base := "history/" + name + "/"
	fp := rig.plain.Fingerprint
	record, plan := qtRead(t, rig.bundle, base+"record.json"), qtRead(t, rig.bundle, base+"plan.json")
	d := qtDone{recordSum: qtSum(record), planSum: qtSum(plan)}
	if d.planSum != rig.digest {
		t.Errorf("the plan file has the digest %s, the plan said %s", d.planSum, rig.digest)
	}
	// The files of the bundle, exactly.
	files := qtFiles(t, rig.bundle)
	for _, f := range files {
		if strings.HasPrefix(f, "trust/") {
			d.set = path.Dir(f)
		}
	}
	pgp, asc := d.set+"/"+fp+".pgp", d.set+"/"+fp+".asc"
	if !regexp.MustCompile(`^trust/1-[0-9a-f]{8}$`).MatchString(d.set) || d.set != "trust/1-"+qtSum(qtRead(t, rig.bundle, pgp))[:8] {
		t.Errorf("the trust set is %q: it is not named by its sequence and the digest of the certificate", d.set)
	}
	want := []string{base + "attempt.json", base + "births.jsonl", base + "plan.json", base + "record.json", base + "signatures.jsonl", base + "transcript.txt",
		base + "wanted/ritueel.yaml", base + "wanted/want/roots/openpgp.yaml", "ritueel.yaml", "roots/A/root.json", asc, pgp, "want/roots/openpgp.yaml"}
	slices.Sort(want)
	if !slices.Equal(files, want) {
		t.Errorf("the bundle holds\n%s\nwant\n%s", strings.Join(files, "\n"), strings.Join(want, "\n"))
	}
	d.artifacts = []string{"roots/A/root.json", asc, pgp}
	// The key directory, exactly: the key file and one revocation file for each reason of the plan.
	d.keyFiles = []string{"A.openpgp.key.age", "A.revocation.compromised.pgp.age", "A.revocation.superseded.pgp.age"}
	ents, err := os.ReadDir(rig.keys)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
		if fi, err := os.Lstat(filepath.Join(rig.keys, e.Name())); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", e.Name(), fi, err)
		}
	}
	if !slices.Equal(got, d.keyFiles) {
		t.Errorf("the key directory holds %v, want %v", got, d.keyFiles)
	}
	// The lines for a person: the last thirteen lines of standard error, each true against the disk: the five lines of what was made, and the
	// block of the next steps that follows them.
	lines := strings.Split(strings.TrimSuffix(res.stderr, "\n"), "\n")
	if len(lines) < 13 {
		t.Fatalf("standard error: %q", res.stderr)
	}
	last := lines[len(lines)-13:]
	exp := []string{
		fmt.Sprintf("ceremony %s is recorded: history/%s/record.json, digest %s", name, name, d.recordSum),
		fmt.Sprintf("trust set %s, sequence 1: the certificate of the key and its armoured form", d.set),
		fmt.Sprintf("the key A, fingerprint %s, now ends %s", fp, qtValidUntil),
		"the key file and the revocation files are in the key directory: " + strings.Join(d.keyFiles, ", ") + "; copy the key directory to two places, and keep the revocation files apart from the key file",
		"nothing was published, and the exported file and your own OpenPGP program were not touched",
		"next steps:",
		"1. Import the public certificate into your own OpenPGP program: " + asc + " in the bundle.",
		"2. Keep the key directory safe: make two copies of it, in different places.",
		"3. Check each copy: ritueel check restore --key-dir <the copy> --expect-last " + d.recordSum + " --accept-not-run 3 --dir <the bundle> (the 3 is accepted because the check of signed commits is not built yet). Write this digest down apart from the bundle (a password manager or paper), not in the bundle's repository. It is the end of the history now and changes with each later ceremony; use the newest one.",
		"4. Keep the original key in your own OpenPGP program until a copy has passed the restore check.",
		"5. Copy the bundle to another disk or stick now; commit it when you are at a computer with git, in your own repository.",
		"6. ritueel status shows when the key ends and when a copy was last checked.",
		"7. Publishing is optional, and ritueel keys publish does it: you can also upload the certificate file by hand.",
	}
	if !slices.Equal(last, exp) {
		t.Errorf("the lines for a person are\n%s\nwant\n%s", strings.Join(last, "\n"), strings.Join(exp, "\n"))
	}
	rig.exportUntouched(t, "a run that ended well", before)
	// Standard output: the end line of the history, in text; the object alone in JSON.
	endLine := "history: 1 ceremony records, end " + d.recordSum[:8] + "\n"
	if !asJSON && res.stdout != endLine {
		t.Errorf("standard output %q, want %q", res.stdout, endLine)
	}
	if asJSON {
		var arts []string
		for _, a := range d.artifacts {
			arts = append(arts, fmt.Sprintf(`{"path":%q,"sha256":%q}`, a, qtSum(qtRead(t, rig.bundle, a))))
		}
		wantJSON := fmt.Sprintf(`{"output":1,"command":"apply","exit_code":0,"outcome":"done","warnings":[],"ceremony":%q,"plan":{"path":%q,"sha256":%q,"prefix":%q},"record":{"path":%q,"sha256":%q},"artifacts":[%s],"trust_sequence":1,"roots":[{"label":"A","store":"software","test":false,"openpgp_fingerprint":%q,"not_after":%q}],`+
			`"next_steps":["import-certificate","copy-key-directory","check-each-copy","keep-original","commit-bundle","run-status","publish-optional"]}`+"\n",
			name, base+"plan.json", d.planSum, d.planSum[:8], base+"record.json", d.recordSum, strings.Join(arts, ","), fp, qtValidUntil)
		if res.stdout != wantJSON {
			t.Errorf("the object is\n%s\nwant\n%s", res.stdout, wantJSON)
		}
	}
	// The record, the root file and the key files.
	var rec map[string]any
	if err := json.Unmarshal(record, &rec); err != nil {
		t.Fatal(err)
	}
	if rec["command"] != "apply" || rec["outcome"] != "completed" {
		t.Errorf("the record: %v", rec)
	}
	if conf, _ := rec["confirmation"].(map[string]any); conf["by"] != by {
		t.Errorf("the confirmation of the record: %v, want by %s", conf, by)
	}
	var root map[string]any
	if err := json.Unmarshal(qtRead(t, rig.bundle, "roots/A/root.json"), &root); err != nil {
		t.Fatal(err)
	}
	if root["openpgp_fingerprint"] != fp || root["label"] != "A" || root["store"] != "software" || root["adopted"] != true || root["openpgp_created"] != rig.plain.Created.UTC().Format(time.RFC3339) {
		t.Errorf("roots/A/root.json: %v", root)
	}
	plainKey, err := qtDecrypt(filepath.Join(rig.keys, d.keyFiles[0]), qtNewPass)
	if err != nil {
		t.Errorf("the key file does not open with the new passphrase: %v", err)
	}
	if !bytes.Contains(plainKey, qtSecret(t, rig.plain.File)) {
		t.Error("the key file does not hold the secret of the key")
	}
	if _, err := qtDecrypt(filepath.Join(rig.keys, d.keyFiles[0]), qtExportPass); err == nil {
		t.Error("the key file opens with the passphrase of the export")
	}
	for _, r := range []string{"compromised", "superseded"} {
		if !deep {
			break
		}
		p := filepath.Join(rig.keys, "A.revocation."+r+".pgp.age")
		b, err := qtDecrypt(p, qtNewPass)
		if err != nil || len(b) == 0 {
			t.Errorf("the revocation %s does not open with the new passphrase: %v", r, err)
		}
		if revs, _ := root["revocations"].(map[string]any); revs[r] != qtSum(b) {
			t.Errorf("the digest of the revocation %s in root.json is %v, the digest of the kept file's content is %s", r, revs[r], qtSum(b))
		}
	}
	// The commands that read the bundle: check history is clean and ends where the run said.
	if c := qtDo(t, nil, "--dir", rig.bundle, "check", "history"); c.code != ExitOK || c.stdout != endLine {
		t.Errorf("check history: (%d, %q, %q)", int(c.code), c.stdout, c.stderr)
	}
	return d
}

// qtWords is the plan in words that a run showed: from the line of the ceremony to the line of the digest.
func qtWords(t testing.TB, stderr string) []string {
	t.Helper()
	lines := strings.Split(stderr, "\n")
	from, to := -1, -1
	for i, l := range lines {
		if from < 0 && strings.HasPrefix(l, "ceremony ") {
			from = i
		}
		if strings.HasPrefix(l, "plan digest ") {
			to = i
		}
	}
	if from < 0 || to < from {
		t.Fatalf("no plan in words in %q", stderr)
	}
	return lines[from : to+1]
}

// qtHeld holds the words of a plan to what the run did, for the sentences that say what running does. The words are those of the run
// and of the plan that was shown.
func qtHeld(t *testing.T, rig *qtRig, words []string, d qtDone) {
	t.Helper()
	text := strings.Join(words, "\n")
	want := "the secret in the exported file is " + map[bool]string{true: "protected by a passphrase", false: "not protected by a passphrase"}[rig.protected]
	if !strings.Contains(text, want) {
		t.Errorf("the words do not say %q", want)
	}
	export := rig.key.File
	if !strings.Contains(text, "the exported file has the digest "+qtSum(export)[:8]+" (the plan holds all of it)") {
		t.Errorf("the digest of the exported file in the words is not the digest of the file, %s", qtSum(export)[:8])
	}
	if plan := qtRead(t, rig.bundle, "history/"+apName+"/plan.json"); !bytes.Contains(plan, []byte(qtSum(export))) {
		t.Error("the plan does not hold all of the digest of the exported file")
	}
	for _, w := range []string{"ritueel.yaml", "want/roots/openpgp.yaml"} {
		if !strings.Contains(text, "wanted file "+w+", digest "+qtSum(qtRead(t, rig.bundle, w))[:8]) {
			t.Errorf("the words do not name the wanted file %s with its digest", w)
		}
	}
	if !strings.Contains(text, "the new end of the key is "+qtValidUntil+",") || !strings.Contains(text, "the key has no end today") {
		t.Error("the end of the key in the words is not the end of the key")
	}
	if !strings.Contains(text, "revocations of the whole key, made now and stored by ritueel in the key directory, never published: compromised, superseded;") {
		t.Error("the revocations in the words are not the ones that were made")
	}
	if sigs := bytes.Count(qtRead(t, rig.bundle, "history/"+apName+"/signatures.jsonl"), []byte("\n")); !strings.Contains(text, fmt.Sprintf("signatures: %d, each fixed now", sigs)) {
		t.Errorf("the words do not say that there are %d signatures", sigs)
	}
	// "a run writes": the files that it names are the files that stand, with key-dir for the key directory and 1-* for the trust set.
	var writes string
	for _, w := range words {
		if v, ok := strings.CutPrefix(w, "a run writes: "); ok {
			writes = v
		}
	}
	var named []string
	for _, f := range strings.Split(writes, ", ") {
		f = strings.Replace(f, "1-*", strings.TrimPrefix(d.set, "trust/"), 1)
		if k, ok := strings.CutPrefix(f, "key-dir/"); ok {
			if _, err := os.Lstat(filepath.Join(rig.keys, k)); err != nil {
				t.Errorf("the words name %s of the key directory: %v", f, err)
			}
			named = append(named, k)
			continue
		}
		if _, err := os.Lstat(filepath.Join(rig.bundle, filepath.FromSlash(f))); err != nil {
			t.Errorf("the words name %s of the bundle: %v", f, err)
		}
		named = append(named, f)
	}
	all := append(slices.Clone(d.artifacts), d.keyFiles...)
	slices.Sort(all)
	slices.Sort(named)
	if !slices.Equal(all, named) {
		t.Errorf("the words say that a run writes %v, and it wrote %v", named, all)
	}
	// The sentences about what running does are there, each held above or in the tests of the stops, the descriptors and the terminal:
	// the passphrases that are asked, the files that are written, the open attempt after a stop, the export that is not touched, and
	// that a run writes nothing before the confirmation.
	// What running asks of the person depends on the export: a protected one is asked for its passphrase, and the secret is opened to try it and
	// again to keep the key; one that is not protected is asked for nothing and its secret is read as it stands.
	runWords := "running it asks for no passphrase of the file, reads the secret as it stands, and keeps the key in a new encrypted key file under a new passphrase that you give (typed twice at a terminal)"
	if rig.protected {
		runWords = "running it asks for that passphrase, opens the secret to try it and again to keep the key, and keeps the key in a new encrypted key file under a new passphrase that you give (typed twice at a terminal)"
	}
	for _, sentence := range []string{
		"making this plan opened no secret and asked for no passphrase; " + runWords,
		"not done: the exported file and your own OpenPGP keyring are not changed",
	} {
		if !strings.Contains(text, sentence) {
			t.Errorf("the words lack the sentence %q", sentence)
		}
	}
	// These stand as lines of their own, word for word.
	for _, line := range []string{
		"the key file that ritueel keeps is encrypted, and it can be copied",
		"running this plan signs with your key and writes the files listed above",
		"if a run stops after its attempt was opened and before its record was written, this bundle keeps an open attempt until you close it with ritueel close and its name, and you then run apply again in this bundle with a fresh key directory, which makes a new plan; the same plan is never run again; the key directory of the stopped run may hold an encrypted copy of the key under the passphrase chosen then and revocation files that no record lists, and is not to be used as the copy for the restore check; if a root file or a trust set stands from the stopped run, closing that case is not built yet, ritueel close refuses it, and you then start again with a new bundle and a fresh key directory",
		"the exported file is never touched",
		"to stop here, do not confirm: a run writes nothing before the confirmation",
	} {
		if !slices.Contains(words, line) {
			t.Errorf("the words lack the line %q", line)
		}
	}
	// Nothing of the sentences about what running does is in a plan document.
	for _, f := range []string{"plan.json", "wanted/ritueel.yaml", "wanted/want/roots/openpgp.yaml"} {
		doc := string(qtRead(t, rig.bundle, "history/"+apName+"/"+f))
		for _, sentence := range []string{"to stop here, do not confirm", "running this plan signs with your key", "keeps an open attempt", "the exported file is never touched", "asks for the passphrase of the exported file"} {
			if strings.Contains(doc, sentence) {
				t.Errorf("%s holds the sentence %q of the words", f, sentence)
			}
		}
	}
}

// A protected export: the plan is made without a passphrase; a saved plan with a wrong passphrase on the descriptor is refused with nothing
// written, and the same plan then runs with the right one; the direct form at a terminal is then run on a new bundle, with the confirmation
// typed in capitals, the export's passphrase wrong twice and right the third time, and the two entries of the new passphrase differing once.
// The words of the plan are the same in the three places.
func TestAProtectedExportIsAdoptedInTheSavedFormAndInTheDirectFormAndTheWordsAreTheSame(t *testing.T) {
	rig := qtNewRig(t, true)
	// the plan is made with no source of passphrases: a terminal that fails if it is asked, and no descriptor.
	term := &qtFakeTerm{is: false}
	call := qtNewCall()
	call.Terminal = term
	planned := qtDo(t, call, "--dir", rig.bundle, "apply", "--plan-only", "--import", rig.file)
	if planned.code != ExitOK || term.calls.Load() != 0 {
		t.Fatalf("the plan: (%d, %q), terminal asked %d times", int(planned.code), planned.stderr, term.calls.Load())
	}
	planWords := qtWords(t, planned.stderr)
	plan := "history/" + apName + "/plan.json"
	before := rig.take(t)
	saved := []string{"--output", "json", "--dir", rig.bundle, "apply", plan, "--import", rig.file, "--key-dir", rig.keys, "--confirm", rig.digest}
	// A wrong passphrase of the export is a refusal before the attempt: nothing is written, and the same plan runs when the passphrase is right.
	bad := qtPipeFD(t, false, qtLines("qt a wrong passphrase of the exported file", qtNewPass))
	res := rig.run(t, nil, append(slices.Clone(saved), "--passphrase-fd", bad.arg())...)
	if res.code != ExitBackend {
		t.Fatalf("(%d, %q)", int(res.code), res.stderr)
	}
	rig.same(t, "the wrong passphrase", before)
	if _, err := os.Stat(filepath.Join(rig.bundle, "history", apName, "attempt.json")); err == nil {
		t.Error("a refusal before the attempt left an attempt")
	}
	good := qtPipeFD(t, false, qtLines(qtExportPass, qtNewPass))
	res = rig.run(t, nil, append(slices.Clone(saved), "--passphrase-fd", good.arg())...)
	done := qtVerifyDone(t, rig, res, true, "flag", before)
	if good.open() {
		t.Error("the descriptor was not closed")
	}
	savedWords := qtWords(t, res.stderr)
	qtHeld(t, rig, savedWords, done)
	if !slices.Equal(planWords, savedWords) {
		t.Errorf("the words of the plan and of the saved run differ:\n%s\n%s", strings.Join(planWords, "\n"), strings.Join(savedWords, "\n"))
	}
	// The direct form, on a new bundle and a new key directory, at a terminal.
	rig.renew(t)
	before = rig.take(t)
	const wrong = "qt a wrong passphrase of the exported file"
	res2, p, n := rig.atTerminal(t, []qtStep{
		{ask: qtAskConfirm, send: strings.ToUpper(rig.digest[:8])},
		{ask: qtAskExport, send: wrong}, {ask: qtAskExport, send: wrong + " 2"}, {ask: qtAskExport, send: qtExportPass},
		{ask: qtAskNew, send: qtNewPass + " one"}, {ask: qtAskAgain, send: qtNewPass + " two"},
		{ask: qtAskNew, send: qtNewPass}, {ask: qtAskAgain, send: qtNewPass},
	}, "--output", "json")
	if n != 8 {
		t.Errorf("the person did %d of 8 steps", n)
	}
	done = qtVerifyDone(t, rig, res2, true, "typed", before)
	for _, w := range []string{"that passphrase did not open the exported file; 2 tries left", "that passphrase did not open the exported file; 1 try left", "the two entries of the new passphrase differ; 2 tries left", "confirmed by typing the first 8 characters of the plan digest"} {
		if !strings.Contains(res2.stderr, w) {
			t.Errorf("the lines lack %q", w)
		}
	}
	if !p.echo(t) {
		t.Error("the echo of the terminal is off")
	}
	// What the person saw is the echo of the confirmation and nothing else: the screen holds the capitals and no passphrase (scanned).
	if !strings.Contains(p.screen.String(), strings.ToUpper(rig.digest[:8])) {
		t.Error("the screen does not show the typed confirmation: the capture is empty")
	}
	directWords := qtWords(t, res2.stderr)
	qtHeld(t, rig, directWords, done)
	if !slices.Equal(planWords, directWords) {
		t.Errorf("the words of the plan and of the direct run differ:\n%s\n%s", strings.Join(planWords, "\n"), strings.Join(directWords, "\n"))
	}
	// Two runs make two keys files of one key under two passphrases: the key is the same key.
	if len(done.keyFiles) != 3 {
		t.Errorf("key files: %v", done.keyFiles)
	}
}

// An export that is not protected: the saved form with the descriptor a private file (the first line empty), and the direct form at a
// terminal that is never asked for the export's passphrase.
func TestAnExportThatIsNotProtectedIsAdoptedWithAPrivateFileAndAtATerminalAndIsNeverAskedForItsPassphrase(t *testing.T) {
	rig := qtNewRig(t, false)
	plan := rig.savePlan(t)
	before := rig.take(t)
	file := qtFileFD(t, 0o600, qtLines("", qtNewPass))
	res := rig.run(t, nil, "--dir", rig.bundle, "apply", plan, "--import", rig.file, "--key-dir", rig.keys, "--confirm", rig.digest, "--passphrase-fd", file.arg())
	done := qtVerifyDone(t, rig, res, false, "flag", before)
	if file.open() {
		t.Error("the descriptor was not closed")
	}
	qtHeld(t, rig, qtWords(t, res.stderr), done)
	// The direct form at a terminal: the person is asked for the new passphrase twice and for nothing else.
	rig.renew(t)
	before = rig.take(t)
	res2, _, n := rig.atTerminal(t, []qtStep{
		{ask: qtAskConfirm, send: rig.digest[:8]},
		{ask: qtAskNew, send: qtNewPass}, {ask: qtAskAgain, send: qtNewPass},
	}, "--output", "json")
	if n != 3 {
		t.Errorf("the person did %d of 3 steps", n)
	}
	qtVerifyDone(t, rig, res2, true, "typed", before)
	if strings.Contains(res2.stderr, qtAskExport) {
		t.Error("the person was asked for the passphrase of an export that is not protected")
	}
	// The commands that read a personal bundle, as they are now: check history is clean (held above), verify root-list has no list to
	// read and a request is not a request of a personal bundle.
	root := filepath.Join(rig.bundle, done.set, "root-list.json")
	v := qtDo(t, nil, "--dir", rig.bundle, "verify", "root-list", root, "--pin", strings.Repeat("a", 64))
	if v.code != ExitFailure || !strings.Contains(v.stderr, "cannot read the root list") {
		t.Errorf("verify root-list: (%d, %q)", int(v.code), v.stderr)
	}
	crBefore := crqSnapshot(t, rig.bundle)
	cr := qtDo(t, nil, "--dir", rig.bundle, "check", "request", "x")
	crqSame(t, "check request", crBefore, crqSnapshot(t, rig.bundle))
	// A request is not judged: a personal bundle has no root list. Plain words, no package prefix and no path; nothing is written.
	if cr.code != ExitFailure || !strings.Contains(cr.stderr, "request x is not judged: the newest trust set 1-") || !strings.Contains(cr.stderr, "has the two files of a personal set and no root list: a personal bundle has no root list") ||
		strings.Contains(cr.stderr, "fsx") || strings.Contains(cr.stderr, rig.bundle) {
		t.Errorf("check request: (%d, %q)", int(cr.code), cr.stderr)
	}
}

// The result of an X.509 apply is what it was: the object of a run is the object that the recorded bundle (made before the adoption was
// built) says it would be, byte for byte once the numbers that come from random keys are masked (the digests, the pins, the prefix and the
// name of the trust set), and a root of it has no member of an adopted key.
func TestTheJSONOfAnX509ApplyIsByteForByteWhatTheRecordedBundleSays(t *testing.T) {
	recorded := testrepo.Path(t, "testdata", "recorded-bundles", "first-apply-x509-test-root")
	var rec struct {
		Ceremony   string `json:"ceremony"`
		Trust      int    `json:"trust_sequence"`
		Artifacts  []struct{ Path string }
		Signatures []struct {
			Kind     string
			Subject  string
			NotAfter string `json:"not_after"`
		}
	}
	const recordedName = "20261120T100000Z-apply"
	if err := json.Unmarshal(qtRead(t, recorded, "history/"+recordedName+"/record.json"), &rec); err != nil {
		t.Fatal(err)
	}
	var arts, roots []string
	for _, a := range rec.Artifacts {
		arts = append(arts, fmt.Sprintf(`{"path":%q,"sha256":"<D>"}`, qtMaskSet(a.Path)))
	}
	for _, s := range rec.Signatures {
		if s.Kind == "root-certificate" {
			roots = append(roots, fmt.Sprintf(`{"label":%q,"store":"software","test":true,"x509_spki_sha256":"<D>","not_after":%q}`, s.Subject, s.NotAfter))
		}
	}
	want := fmt.Sprintf(`{"output":1,"command":"apply","exit_code":0,"outcome":"done","warnings":[],"ceremony":%q,"plan":{"path":"history/%s/plan.json","sha256":"<D>","prefix":"<P>"},"record":{"path":"history/%s/record.json","sha256":"<D>"},"artifacts":[%s],"trust_sequence":%d,"roots":[%s]}`+"\n",
		recordedName, recordedName, recordedName, strings.Join(arts, ","), rec.Trust, strings.Join(roots, ","))
	for _, form := range []string{"saved", "direct"} {
		dir, keys := arBundle(t)
		var r result
		if form == "saved" {
			r, _, _ = akApply(t, dir, keys)
		} else {
			// The plan of the first apply of a test root holds what no one can know before (its digest differs from run to run), so a person
			// types the first eight characters of the digest that the run shows.
			p := qtNewPty(t)
			call := qtNewCall()
			call.Stdin, call.StdinIsTerminal = p.slave, true
			finish := p.person(t, call.Stderr, qtStep{ask: qtAskConfirm, do: func() {
				if m := regexp.MustCompile(`plan digest ([0-9a-f]{64})`).FindStringSubmatch(call.Stderr.String()); m != nil {
					_, _ = p.master.WriteString(m[1][:8] + "\n")
				}
			}})
			r = qtDo(t, call, "--dir", dir, "--output", "json", "apply", "--key-dir", keys)
			finish()
		}
		if r.code != ExitOK {
			t.Fatalf("%s: exit %d: %s", form, int(r.code), r.stderr)
		}
		got := regexp.MustCompile(`"prefix":"[0-9a-f]{8}"`).ReplaceAllString(qtMaskSet(regexp.MustCompile(`[0-9a-f]{64}`).ReplaceAllString(r.stdout, "<D>")), `"prefix":"<P>"`)
		if got != want {
			t.Errorf("%s: the object is\n%s\nwant\n%s", form, got, want)
		}
	}
}

// qtMaskSet hides the digest in the name of a trust set.
func qtMaskSet(s string) string {
	return regexp.MustCompile(`/1-[0-9a-f]{8}/`).ReplaceAllString(s, "/1-<S>/")
}
