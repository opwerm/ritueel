//go:build linux

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The block of the next steps that apply prints after an adoption that completed, and after nothing else.

var qvNextCodes = []string{"import-certificate", "copy-key-directory", "check-each-copy", "keep-original", "commit-bundle", "run-status", "publish-optional"}

// qvBlock is the block, as it stands: the digest of the newest record and the name of the armoured certificate are the two things of the
// bundle that it holds.
func qvBlock(digest, armoured string) string {
	return "next steps:\n" +
		"1. Import the public certificate into your own OpenPGP program: " + armoured + " in the bundle.\n" +
		"2. Keep the key directory safe: make two copies of it, in different places.\n" +
		"3. Check each copy: ritueel check restore --key-dir <the copy> --expect-last " + digest + " --accept-not-run 3 --dir <the bundle> (the 3 is accepted because the check of signed commits is not built yet). " +
		"Write this digest down apart from the bundle (a password manager or paper), not in the bundle's repository. " +
		"It is the end of the history now and changes with each later ceremony; use the newest one.\n" +
		"4. Keep the original key in your own OpenPGP program until a copy has passed the restore check.\n" +
		"5. Copy the bundle to another disk or stick now; commit it when you are at a computer with git, in your own repository.\n" +
		"6. ritueel status shows when the key ends and when a copy was last checked.\n" +
		"7. Publishing is optional, and ritueel keys publish does it: you can also upload the certificate file by hand.\n"
}

const qvSummaryEnd = "nothing was published, and the exported file and your own OpenPGP program were not touched\n"

func qvNoNext(t *testing.T, what string, res result) {
	t.Helper()
	for _, bad := range []string{"next steps", "next_steps", "import the public certificate", "Import the public certificate", "--expect-last"} {
		if strings.Contains(res.stderr, bad) || strings.Contains(res.stdout, bad) {
			t.Errorf("%s: %q is printed:\n%s%s", what, bad, res.stderr, res.stdout)
		}
	}
}

func TestQvNextSteps(t *testing.T) {
	rig := qtNewRig(t, false)
	plan := rig.savePlan(t)

	t.Run("a plan prints none", func(t *testing.T) {
		for _, mode := range [][]string{{}, {"--output", "json"}} {
			res := rig.run(t, nil, append(append([]string{"--dir", rig.bundle}, mode...), "apply", "--plan-only", "--import", rig.file)...)
			if res.code != ExitFailure && res.code != ExitOK {
				t.Errorf("(%d) %q", int(res.code), res.stderr)
			}
			qvNoNext(t, "plan-only", res)
		}
		// on a twin, which has no plan folder yet
		twin := qtBundle(t, rig.plain.Fingerprint)
		for _, mode := range [][]string{{}, {"--output", "json"}} {
			res := rig.run(t, nil, append(append([]string{"--dir", twin}, mode...), "apply", "--plan-only", "--import", rig.file)...)
			if res.code != ExitOK {
				t.Errorf("(%d) %q", int(res.code), res.stderr)
			}
			qvNoNext(t, "plan-only on a twin", res)
			twin = qtBundle(t, rig.plain.Fingerprint)
		}
	})

	t.Run("a refusal prints none", func(t *testing.T) {
		before := rig.take(t)
		// a wrong confirmation, a missing key directory, a plan that is not there, an export that is not there
		for name, args := range map[string][]string{
			"a wrong digest":  {"--output", "json", "--dir", rig.bundle, "apply", plan, "--import", rig.file, "--key-dir", rig.keys, "--confirm", strings.Repeat("0", 64), "--passphrase-fd", qtPipeFD(t, false, rig.good()).arg()},
			"no key dir":      {"--dir", rig.bundle, "apply", plan, "--import", rig.file, "--confirm", rig.digest},
			"no such plan":    {"--output", "json", "--dir", rig.bundle, "apply", "history/none/plan.json", "--import", rig.file, "--key-dir", rig.keys, "--confirm", rig.digest},
			"no such export":  {"--dir", rig.bundle, "apply", plan, "--import", filepath.Join(rig.folder, "nowhere.gpg"), "--key-dir", rig.keys, "--confirm", rig.digest},
			"a short confirm": {"--output", "json", "--dir", rig.bundle, "apply", plan, "--import", rig.file, "--key-dir", rig.keys, "--confirm", rig.digest[:8], "--passphrase-fd", qtPipeFD(t, false, rig.good()).arg()},
		} {
			res := rig.run(t, nil, args...)
			if res.code == ExitOK {
				t.Errorf("%s: it ran", name)
			}
			qvNoNext(t, name, res)
		}
		rig.same(t, "the refusals", before)
	})

	var digest, armoured string
	t.Run("the block after an adoption that completed, in the object and in the text", func(t *testing.T) {
		fd := qtPipeFD(t, false, rig.good())
		res := rig.run(t, nil, rig.savedArgs(plan, fd.arg())...)
		if res.code != ExitOK {
			t.Fatalf("(%d) %q", int(res.code), res.stderr)
		}
		obj := qtObject(t, res)
		digest = obj["record"].(map[string]any)["sha256"].(string)
		for _, a := range obj["artifacts"].([]any) {
			if p := a.(map[string]any)["path"].(string); strings.HasSuffix(p, ".asc") {
				armoured = p
			}
		}
		var codes []string
		for _, c := range obj["next_steps"].([]any) {
			codes = append(codes, c.(string))
		}
		if strings.Join(codes, ",") != strings.Join(qvNextCodes, ",") {
			t.Errorf("next_steps %v", codes)
		}
		// the object holds nothing of the words: only the codes
		if strings.Contains(res.stdout, "Import") || strings.Contains(res.stdout, "--expect-last") {
			t.Errorf("words in the object: %s", res.stdout)
		}
		// exactly the five lines of what was made, then the block, and nothing after it
		want := qvSummaryEnd + qvBlock(digest, armoured)
		if !strings.HasSuffix(res.stderr, want) {
			t.Errorf("standard error ends\n%s\nwant\n%s", res.stderr[max(0, len(res.stderr)-len(want)-200):], want)
		}
		if strings.Count(res.stderr, "next steps:") != 1 || strings.Count(res.stderr, "--expect-last") != 1 {
			t.Errorf("the block is not once: %q", res.stderr)
		}
		qvScanBlock(t, rig, qvBlockOf(t, res.stderr))
		// the file of the bundle that the first step names: the armoured certificate, whole, with the digest that the object gives
		asc, err := os.ReadFile(filepath.Join(rig.bundle, filepath.FromSlash(armoured)))
		if err != nil {
			t.Fatalf("the named certificate: %v", err)
		}
		if files.Digest(asc) != artifactDigest(t, obj, armoured) {
			t.Error("the digest of the named file is not the one of the object")
		}
		blk, err := armor.Decode(bytes.NewReader(asc))
		if err != nil || blk.Type != "PGP PUBLIC KEY BLOCK" {
			t.Fatalf("the named file is not an armoured public key: %v", err)
		}
		bin, _ := io.ReadAll(blk.Body)
		pgp, err := os.ReadFile(filepath.Join(rig.bundle, strings.TrimSuffix(armoured, ".asc")+".pgp"))
		if err != nil || !bytes.Equal(bin, pgp) {
			t.Errorf("the named file is not the armoured form of the certificate of the trust set: %v", err)
		}
		if bytes.Contains(asc, []byte("PRIVATE")) {
			t.Error("the named file holds a private key")
		}
		// the digest in the third line is the digest of the file of the newest record
		rec, _ := os.ReadFile(filepath.Join(rig.bundle, "history", apName, "record.json"))
		if files.Digest(rec) != digest {
			t.Errorf("the digest of the record file is %s, the line has %s", files.Digest(rec), digest)
		}
		// the same adoption again is refused and prints none; the plan is not made again
		again := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		if again.code != ExitRefused {
			t.Errorf("(%d)", int(again.code))
		}
		qvNoNext(t, "the second run", again)
		// check restore of the copy prints none either, and status is not a ceremony
		qvNoNext(t, "the restore check", rig.run(t, nil, "--dir", rig.bundle, "--output", "json", "check", "restore", "--key-dir", rig.keys, "--accept-not-run", "3", "--expect-last", digest, "--passphrase-fd", qtPipeFD(t, false, qtLines(qtNewPass)).arg()))
	})

	t.Run("the digest of the line makes the check pass on a copy, and another digest fails at step 2", func(t *testing.T) {
		if digest == "" {
			t.Skip("no adoption")
		}
		copyDir := filepath.Join(t.TempDir(), "copy")
		rcCopyTree(t, rig.keys, copyDir)
		tick := newTicker(apClock.Add(24 * time.Hour))
		run := func(d string) (result, map[string]any) {
			call := qtNewCall()
			call.NowFunc = tick.now
			res := qtDo(t, call, "--dir", rig.bundle, "--output", "json", "check", "restore", "--key-dir", copyDir, "--expect-last", d, "--accept-not-run", "3", "--passphrase-fd", qtPipeFD(t, false, qtLines(qtNewPass)).arg())
			return res, apObject(t, res.stdout)
		}
		res, obj := run(digest)
		if res.code != ExitOK || obj["verdict"] != "passed" || obj["last_record_sha256"] != digest {
			t.Fatalf("(%d, %q) %v", int(res.code), res.stderr, obj)
		}
		for _, d := range []string{digest[:63] + string("0123456789abcdef"[(strings.IndexByte("0123456789abcdef", digest[63])+1)%16]), strings.Repeat("0", 64), strings.ToUpper(digest)} {
			res, obj := run(d)
			if res.code == ExitOK || obj["verdict"] == "passed" {
				t.Errorf("a changed digest %s passes: (%d)", d, int(res.code))
				continue
			}
			steps, _ := obj["steps"].([]any)
			if len(steps) < 2 {
				continue
			}
			if r := steps[1].(map[string]any)["result"]; d != strings.ToUpper(digest) && r != "failed" {
				t.Errorf("step 2 of %s: %v", d, r)
			}
		}
	})

	t.Run("the text form prints the same block, the end line is the only standard output", func(t *testing.T) {
		rig.renew(t)
		p := rig.savePlan(t)
		fd := qtPipeFD(t, false, rig.good())
		res := rig.run(t, nil, "--dir", rig.bundle, "apply", p, "--import", rig.file, "--key-dir", rig.keys, "--confirm", rig.digest, "--passphrase-fd", fd.arg())
		if res.code != ExitOK {
			t.Fatalf("(%d) %q", int(res.code), res.stderr)
		}
		rec, _ := os.ReadFile(filepath.Join(rig.bundle, "history", apName, "record.json"))
		var asc string
		_ = filepath.WalkDir(filepath.Join(rig.bundle, "trust"), func(p string, d os.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, ".asc") {
				rel, _ := filepath.Rel(rig.bundle, p)
				asc = filepath.ToSlash(rel)
			}
			return nil
		})
		if !strings.HasSuffix(res.stderr, qvSummaryEnd+qvBlock(files.Digest(rec), asc)) {
			t.Errorf("standard error:\n%s", res.stderr)
		}
		if !regexp.MustCompile(`^history: 1 ceremony records, end [0-9a-f]{8}\n$`).MatchString(res.stdout) {
			t.Errorf("standard output %q", res.stdout)
		}
		qvScanBlock(t, rig, qvBlockOf(t, res.stderr))
	})
}

func artifactDigest(t *testing.T, obj map[string]any, path string) string {
	t.Helper()
	for _, a := range obj["artifacts"].([]any) {
		m := a.(map[string]any)
		if m["path"] == path {
			return m["sha256"].(string)
		}
	}
	t.Fatalf("no artifact %s", path)
	return ""
}

// qvScanBlock looks in the block for what it may not hold: the key directory, the export and its folder, the bundle's own folder, the
// passphrases, and any path of the machine.
func qvScanBlock(t *testing.T, rig *qtRig, block string) {
	t.Helper()
	// the name of the command holds the word that the key folder has as its name
	block = strings.ReplaceAll(block, "ritueel keys publish", "")
	for _, bad := range []string{rig.keys, rig.file, rig.folder, rig.bundle, filepath.Dir(rig.bundle), filepath.Base(rig.keys), qtExportName, "qt-private-export", qtExportPass, qtNewPass, os.TempDir(), "/tmp", "/home", "A.openpgp.key", "revocation"} {
		if bad != "" && strings.Contains(block, bad) {
			t.Errorf("the block holds %q", bad)
		}
	}
	for _, l := range strings.Split(strings.TrimSuffix(block, "\n"), "\n")[1:] {
		for _, w := range strings.Fields(l) {
			if strings.HasPrefix(w, "/") {
				t.Errorf("an absolute path in %q", l)
			}
		}
	}
}

// Every stop and every refusal of an adoption that can be provoked with the seams of the tests: no block, no member.
func TestQvNoNextStepsAfterAStopOrARefusal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only folder does not stop the superuser")
	}
	t.Run("a stop at the artifacts: the bundle cannot be written", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		if err := os.Chmod(rig.bundle, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(rig.bundle, 0o755) })
		res := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		if res.code != ExitFailure {
			t.Fatalf("(%d) %q", int(res.code), res.stderr)
		}
		qvNoNext(t, "the stop at the artifacts", res)
	})
	t.Run("a stop at the key store: the key directory cannot be written", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		if err := os.Chmod(rig.keys, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(rig.keys, 0o700) })
		res := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		if res.code != ExitFailure {
			t.Fatalf("(%d) %q", int(res.code), res.stderr)
		}
		qvNoNext(t, "the stop at the key store", res)
		again := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		if again.code != ExitRefused {
			t.Errorf("(%d)", int(again.code))
		}
		qvNoNext(t, "the run after a stop", again)
	})
	t.Run("a stop whose cause is a refusal: the clock jumps", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		attempt := filepath.Join(rig.bundle, "history", apName, "attempt.json")
		call := qtNewCall()
		call.NowFunc = func() time.Time {
			if _, err := os.Lstat(attempt); err == nil {
				return apClock.Add(48 * time.Hour)
			}
			return apClock
		}
		res := rig.run(t, call, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		if res.code != ExitFailure {
			t.Fatalf("(%d) %q", int(res.code), res.stderr)
		}
		qvNoNext(t, "the stop at the input", res)
	})
	t.Run("a wrong passphrase of the export and a plan that is stale", func(t *testing.T) {
		rig, plan := qtPlanned(t, true)
		res := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, qtLines("qt a wrong passphrase of the exported file", qtNewPass)).arg())...)
		if res.code != ExitBackend {
			t.Fatalf("(%d) %q", int(res.code), res.stderr)
		}
		qvNoNext(t, "a wrong passphrase", res)
		// the same run with the right passphrase completes; it prints the block, and the object has the member
		ok := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		if ok.code != ExitOK || !strings.Contains(ok.stdout, `"next_steps":["import-certificate"`) || !strings.Contains(ok.stderr, "\nnext steps:\n") {
			t.Fatalf("(%d) %q", int(ok.code), ok.stderr)
		}
		stale := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		qvNoNext(t, "a stale plan", stale)
	})
	t.Run("the first apply of a test root is not an adoption", func(t *testing.T) {
		d, keys := arBundle(t)
		path, digest := arPlan(t, apClock, d, "--key-dir", keys)
		for _, mode := range [][]string{{}, {"--output", "json"}} {
			x := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, append(append([]string{"--dir", d}, mode...), "apply", path, "--key-dir", keys, "--confirm", digest)...)
			if x.code != ExitOK && x.code != ExitRefused && x.code != ExitFailure {
				t.Errorf("(%d)", int(x.code))
			}
			qvNoNext(t, "a test root", result{code: x.code, stdout: x.stdout, stderr: x.stderr})
			if x.code == ExitOK {
				break
			}
		}
	})
}

// qvBlockOf is the part of standard error from the line "next steps:".
func qvBlockOf(t *testing.T, stderr string) string {
	t.Helper()
	i := strings.Index(stderr, "next steps:")
	if i < 0 {
		t.Fatalf("no block in %q", stderr)
	}
	return stderr[i:]
}
