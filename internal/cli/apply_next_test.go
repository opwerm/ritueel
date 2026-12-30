//go:build linux

package cli

import (
	"regexp"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The next steps that apply prints after an adoption that completed, and after nothing else. The names start with ns.

func TestTheNextStepsAfterAnAdoptionAreFixedWordsWithTheRealDigestOfTheEndOfTheHistory(t *testing.T) {
	k := exporttest.Make(t, exporttest.Spec{
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
	})
	dir := qtBundle(t, k.Fingerprint)
	file := aiExport(t, "key.gpg", k.File)
	plan, digest := adPlan(t, dir, file)
	keys := apKeys(t)
	r := adRun(t, nil, "--dir", dir, "--output", "json", "apply", plan, "--import", file, "--key-dir", keys, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
	if r.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q)", int(r.code), r.stderr)
	}
	obj := apObject(t, r.stdout)
	codes, _ := obj["next_steps"].([]any)
	want := []string{"import-certificate", "copy-key-directory", "check-each-copy", "keep-original", "commit-bundle", "run-status", "publish-optional"}
	if len(codes) != len(want) {
		t.Fatalf("next_steps: %v", obj["next_steps"])
	}
	for i, c := range codes {
		if c != want[i] {
			t.Errorf("code %d: %v, want %s", i+1, c, want[i])
		}
	}
	i := strings.Index(r.stderr, "next steps:\n")
	if i < 0 {
		t.Fatalf("no block:\n%s", r.stderr)
	}
	block := r.stderr[i:]
	rec := obj["record"].(map[string]any)["sha256"].(string)
	var armoured string
	for _, a := range obj["artifacts"].([]any) {
		if p := a.(map[string]any)["path"].(string); strings.HasSuffix(p, ".asc") {
			armoured = p
		}
	}
	wantBlock := "next steps:\n" +
		"1. Import the public certificate into your own OpenPGP program: " + armoured + " in the bundle.\n" +
		"2. Keep the key directory safe: make two copies of it, in different places.\n" +
		"3. Check each copy: ritueel check restore --key-dir <the copy> --expect-last " + rec + " --accept-not-run 3 --dir <the bundle> (the 3 is accepted because the check of signed commits is not built yet). " +
		"Write this digest down apart from the bundle (a password manager or paper), not in the bundle's repository. " +
		"It is the end of the history now and changes with each later ceremony; use the newest one.\n" +
		"4. " + rcKeep + "\n" +
		"5. Copy the bundle to another disk or stick now; commit it when you are at a computer with git, in your own repository.\n" +
		"6. ritueel status shows when the key ends and when a copy was last checked.\n" +
		"7. Publishing is optional, and ritueel keys publish does it: you can also upload the certificate file by hand.\n"
	if !strings.HasPrefix(block, wantBlock) {
		t.Errorf("the block is\n%s\nwant\n%s", block, wantBlock)
	}
	t.Logf("the block as printed:\n%s", wantBlock)
	for _, bad := range []string{keys, dir, adNewPass, file} {
		if strings.Contains(block, bad) {
			t.Errorf("the block holds %q", bad)
		}
	}
	// the digest in the line is the one that --expect-last accepts right after the adoption
	m := regexp.MustCompile(`--expect-last ([0-9a-f]{64}) --accept-not-run 3`).FindStringSubmatch(block)
	if m == nil {
		t.Fatal("no digest in the check line")
	}
	res := qtDo(t, nil, "--dir", dir, "--output", "json", "check", "restore", "--key-dir", keys, "--expect-last", m[1], "--accept-not-run", "3", "--passphrase-fd", adPipe(t, adNewPass))
	if res.code != ExitOK {
		t.Errorf("the check of the line: (%d, %q)", int(res.code), res.stderr)
	}
	// and a second adoption of the same plan, which is refused, prints none
	again := adRun(t, nil, "--dir", dir, "--output", "json", "apply", plan, "--import", file, "--key-dir", apKeys(t), "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
	if again.code != ExitRefused || strings.Contains(again.stderr, "next steps:") || strings.Contains(again.stdout, "next_steps") {
		t.Errorf("a refused run: (%d, %q)", int(again.code), again.stderr)
	}
}

// No next steps after a plan, and none after the first apply of a test root.
func TestNoNextStepsAfterAPlanOrAnApplyThatIsNotAnAdoption(t *testing.T) {
	k := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}})
	dir := qtBundle(t, k.Fingerprint)
	file := aiExport(t, "key.gpg", k.File)
	r := adRun(t, nil, "--dir", dir, "--output", "json", "apply", "--plan-only", "--import", file)
	if r.code != ExitOK || strings.Contains(r.stderr, "next steps") || strings.Contains(r.stdout, "next_steps") {
		t.Errorf("a plan: (%d, %q)", int(r.code), r.stderr)
	}
	d, keys := arBundle(t)
	path, digest := arPlan(t, apClock, d, "--key-dir", keys)
	x := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", d, "--output", "json", "apply", path, "--key-dir", keys, "--confirm", digest)
	if x.code != ExitOK || strings.Contains(x.stderr, "next steps") || strings.Contains(x.stdout, "next_steps") {
		t.Errorf("a test root: (%d, %q)", int(x.code), x.stderr)
	}
}
