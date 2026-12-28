//go:build linux

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const quAdvice = "Keep the original key in your own OpenPGP program until a copy has passed the restore check."

var quStepNames = [7]string{"The ceremony records", "The last digest", "The signed commits", "The key and what expires", "The key file", "The revocation files", "The trust files"}

// quLines is the seven lines of the steps as a person reads them: a number, the name, and the result with its words.
func quLines(words [7]string) string {
	var b strings.Builder
	for i, w := range words {
		fmt.Fprintf(&b, "%d. %s: %s\n", i+1, quStepNames[i], w)
	}
	return b.String()
}

const (
	quWordsNotBuilt = "not run, accepted (the check of signed commits is not built yet)"
	quWordsNoLast   = "not run, accepted (--expect-last was not given)"
	quCopyPassed    = "\nThe copy passed the restore check.\n"
)

// quRecordDigest is the SHA-256 of the one record.json of the bundle.
func quRecordDigest(t *testing.T, c *quCase) string {
	t.Helper()
	sum := sha256.Sum256(quRead(t, quRecordPath(t, c.bundle)))
	return hex.EncodeToString(sum[:])
}

// G. The output, against the facts: the lines of a pass and of each way not to pass, the fingerprint, the three sentences, the
// advice to keep the original key, and the object of --output json with its members, its values and the order of the steps.
func quOutput(t *testing.T, fx *quFixtures) {
	fp := fx.main.fingerprint
	t.Run("a pass, in words and as an object", func(t *testing.T) {
		c := fx.main.clone(t)
		res := c.text(adNewPass)
		want := quLines([7]string{"passed", quWordsNoLast, quWordsNotBuilt, "passed", "passed", "passed", "passed"}) + quCopyPassed +
			"It holds the adopted key, fingerprint " + fp + ", and its recorded revocations, and they opened with the passphrase that was typed. Compare that fingerprint with the one you know for your key.\n" +
			"The newest ceremony record of the bundle has the digest " + quRecordDigest(t, c) + ".\n" +
			"The bundle itself was not held to a digest that you kept apart from it (--expect-last), so this shows that the copy matches this bundle, not that the bundle is the one you made.\n" +
			"It does not show that another copy is the same: run this check on each copy.\n" +
			"It does not decide whether the original key may be removed from your own OpenPGP program.\n" +
			"\nReport written: " + c.reports[0] + "\n"
		if res.code != ExitOK || res.stdout != want || res.stderr != "" {
			t.Errorf("(%d)\n%q\nwant\n%q\nstderr %q", int(res.code), res.stdout, want, res.stderr)
		}
		if strings.Contains(res.stdout, "Keep the original") || strings.Contains(res.stdout, "did not pass") {
			t.Errorf("a pass says it did not pass or advises to keep the original")
		}
		last := quRecordDigest(t, c)
		j := c.do(nil, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
		wantJSON := `{"output":1,"command":"check","exit_code":0,"outcome":"done","warnings":[],"steps":[` +
			`{"n":1,"name":"The ceremony records","result":"passed"},` +
			`{"n":2,"name":"The last digest","result":"not-run","reason":"--expect-last was not given","accepted":true},` +
			`{"n":3,"name":"The signed commits","result":"not-run","reason":"the check of signed commits is not built yet","accepted":true},` +
			`{"n":4,"name":"The key and what expires","result":"passed"},` +
			`{"n":5,"name":"The key file","result":"passed"},` +
			`{"n":6,"name":"The revocation files","result":"passed"},` +
			`{"n":7,"name":"The trust files","result":"passed"}],` +
			`"verdict":"passed","report":"` + c.reports[0] + `","fingerprint":"` + fp + `","last_record_sha256":"` + last + `"}` + "\n"
		if j.code != ExitOK || j.stdout != wantJSON || j.stderr != "" {
			t.Errorf("(%d)\n%q\nwant\n%q\nstderr %q", int(j.code), j.stdout, wantJSON, j.stderr)
		}
	})

	t.Run("a step that fails: the lines, the advice, the one line on standard error, and the object", func(t *testing.T) {
		c := fx.main.clone(t)
		if err := os.Remove(filepath.Join(c.keys, quRevComp)); err != nil {
			t.Fatal(err)
		}
		const why = "the revocation file for compromised is not in the copy"
		res := c.text(adNewPass)
		want := quLines([7]string{"passed", quWordsNoLast, quWordsNotBuilt, "passed", "passed", "failed (" + why + ")", "passed"}) +
			"\nThe copy did not pass the restore check. " + quAdvice + "\n" + "\nReport written: " + c.reports[0] + "\n"
		if res.code != ExitRefused || res.stdout != want || res.stderr != "ritueel: refused: the copy did not pass the restore check (step 6, the revocation files). "+quAdvice+"\n" {
			t.Errorf("(%d)\n%q\nwant\n%q\nstderr %q", int(res.code), res.stdout, want, res.stderr)
		}
		if strings.Contains(res.stdout, "It holds the adopted key") || strings.Contains(res.stdout, "The copy passed the restore check") {
			t.Errorf("a copy that did not pass says what a pass shows")
		}
		last := quRecordDigest(t, c)
		j := c.do(nil, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
		wantJSON := `{"output":1,"command":"check","exit_code":3,"outcome":"refused","reasons":["revocation-file"],"warnings":[],"steps":[` +
			`{"n":1,"name":"The ceremony records","result":"passed"},` +
			`{"n":2,"name":"The last digest","result":"not-run","reason":"--expect-last was not given","accepted":true},` +
			`{"n":3,"name":"The signed commits","result":"not-run","reason":"the check of signed commits is not built yet","accepted":true},` +
			`{"n":4,"name":"The key and what expires","result":"passed"},` +
			`{"n":5,"name":"The key file","result":"passed"},` +
			`{"n":6,"name":"The revocation files","result":"failed","reason":"` + why + `"},` +
			`{"n":7,"name":"The trust files","result":"passed"}],` +
			`"verdict":"not-passed","report":"` + c.reports[0] + `","advice":"` + quAdvice + `","fingerprint":"` + fp + `","last_record_sha256":"` + last + `"}` + "\n"
		if j.code != ExitRefused || j.stdout != wantJSON {
			t.Errorf("(%d)\n%q\nwant\n%q", int(j.code), j.stdout, wantJSON)
		}
	})

	t.Run("a history that fails: no fingerprint and no digest, and the steps that did not run say why", func(t *testing.T) {
		c := fx.main.clone(t)
		p, _ := quTrust(t, c.bundle)
		quWrite(t, p, quFlip(quRead(t, p), 300))
		const hist = "the ceremony records are not clean (step 1)"
		res := c.text(adNewPass)
		want := quLines([7]string{
			"failed (the history is not clean: 2 findings fail it; run check history to see them)",
			"not run, accepted (" + hist + ")", quWordsNotBuilt,
			"not run (" + hist + ")", "not run (" + hist + ")", "not run (" + hist + ")", "not run (" + hist + ")",
		}) + "\nThe copy did not pass the restore check. " + quAdvice + "\n" + "\nReport written: " + c.reports[0] + "\n"
		if res.code != ExitRefused || res.stdout != want || res.stderr != "ritueel: refused: the copy did not pass the restore check (step 1, the ceremony records). "+quAdvice+"\n" {
			t.Errorf("(%d)\n%q\nwant\n%q\nstderr %q", int(res.code), res.stdout, want, res.stderr)
		}
		r := c.json(adNewPass)
		if _, has := r.obj["fingerprint"]; has {
			t.Errorf("an object of a history that fails holds a fingerprint: %v", r.obj)
		}
		if _, has := r.obj["last_record_sha256"]; has {
			t.Errorf("an object of a history that fails holds a last digest: %v", r.obj)
		}
		if r.codes != "[history not-run]" {
			t.Errorf("the codes: %s", r.codes)
		}
	})

	t.Run("the first stop on standard error is a failed step before a step that did not run", func(t *testing.T) {
		c := fx.main.clone(t)
		if err := os.Remove(filepath.Join(c.keys, quRevComp)); err != nil {
			t.Fatal(err)
		}
		res := c.do(nil, "--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass), "--accept-not-run", "3")
		if res.code != ExitRefused || !strings.Contains(res.stderr, "(step 6, the revocation files)") {
			t.Errorf("(%d) %q", int(res.code), res.stderr)
		}
		if !strings.Contains(res.stdout, "2. The last digest: not run (--expect-last was not given)\n") {
			t.Errorf("the step that did not run: %q", res.stdout)
		}
		// with nothing failed, the first step that did not run
		d := fx.main.clone(t)
		res = d.do(nil, "--dir", d.bundle, "check", "restore", "--key-dir", d.keys, "--passphrase-fd", adPipe(t, adNewPass), "--accept-not-run", "3")
		if res.code != ExitRefused || !strings.Contains(res.stderr, "is not complete, and nothing wrong was found (step 2, the last digest did not run)") {
			t.Errorf("(%d) %q", int(res.code), res.stderr)
		}
	})

	t.Run("the digest of the object is the digest of the newest record file", func(t *testing.T) {
		c, first, second := fx.twiceCase(t)
		r := c.json(adNewPass)
		if got := r.obj["last_record_sha256"]; got != second || got == first {
			t.Errorf("last_record_sha256 %v, want %s (not %s)", got, second, first)
		}
		if r.obj["fingerprint"] != fp {
			t.Errorf("fingerprint %v", r.obj["fingerprint"])
		}
	})
}
