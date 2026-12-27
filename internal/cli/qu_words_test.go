//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The words and the facts of the fixes: a certificate that states no end does not pass, the attempts agree in number, an acceptance of a
// step that ran is said, a passphrase that opened one file of the copy is not "wrong" for the next, and a key file is judged by its
// size before it is read.
func quWordsGroup(t *testing.T, fx *quFixtures) {
	end := "the certificate states no end: an adopted key always has one"
	t.Run("a certificate that states no end does not pass the step 4", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			revoked, ends  bool
			pass           bool
			words, codes   string
			noEndInReasons bool
		}{
			{"an end", false, true, true, "", quNoCodes, false},
			{"no end", false, false, false, end, "[key-ending]", true},
			{"no end and revoked", true, false, false, "the key is revoked; " + end, "[key-ending]", true},
			{"an end and revoked", true, true, false, "the key is revoked", "[key-ending]", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := fx.main.clone(t)
				quSwapCertificate(t, c, fx.main, tc.revoked, tc.ends)
				r := c.json(adNewPass)
				if tc.pass {
					r.want(t, ExitOK, quAllOK, quNoCodes)
					return
				}
				r.want(t, ExitRefused, quFail(4), tc.codes)
				if r.reasons[3] != tc.words {
					t.Errorf("the words are %q, want %q", r.reasons[3], tc.words)
				}
				// the other steps are not touched by the end
				if r.results[4] != quPassed || r.results[5] != quPassed || r.results[6] != quPassed {
					t.Errorf("the steps 5 to 7: %v", r.results)
				}
				// the words of the line are the words of the step, so the text is read on the copy without its sealed files (no derivation of the passphrase)
				for _, name := range []string{quKeyFile, quRevComp, quRevSupe} {
					_ = os.Remove(filepath.Join(c.keys, name))
				}
				text := c.text(adNewPass)
				if !strings.Contains(text.stdout, "4. The key and what expires: failed ("+tc.words+")\n") || strings.Contains(text.stdout+text.stderr, "0001") {
					t.Errorf("the words: %q", text.stdout)
				}
			})
		}
	})

	t.Run("the attempts agree in number, and none is a pass", func(t *testing.T) {
		for n, words := range map[int]string{
			1: "1 ceremony attempt is open: no record settles it",
			2: "2 ceremony attempts are open: no record settles them",
			3: "3 ceremony attempts are open: no record settles them",
		} {
			c := fx.main.clone(t)
			attempt := quRead(t, filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "attempt.json"))
			for i := 0; i < n; i++ {
				name := "2026112" + string(rune('1'+i)) + "T000000Z-apply"
				if err := os.MkdirAll(filepath.Join(c.bundle, "history", name), 0o755); err != nil {
					t.Fatal(err)
				}
				quWrite(t, filepath.Join(c.bundle, "history", name, "attempt.json"), attempt)
			}
			// the key directory holds no sealed file: the step 4 is held (its result, its code and its words), and no derivation of the passphrase is paid
			quStripSealed(t, c)
			r := c.json(adNewPass)
			r.want(t, ExitRefused, quRes(quPassed, quNotRun, quNotRun, quFailed, quFailed, quFailed, quPassed), "[attempt-open key-file revocation-file]")
			if r.reasons[3] != words {
				t.Errorf("%d attempts: %q, want %q", n, r.reasons[3], words)
			}
		}
		// the same with a bundle whose files do not verify: the attempts are the facts of the history, and are said in the same words
		c := fx.main.clone(t)
		attempt := quRead(t, filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "attempt.json"))
		for _, name := range []string{"20261121T000000Z-apply", "20261122T000000Z-apply"} {
			_ = os.MkdirAll(filepath.Join(c.bundle, "history", name), 0o755)
			quWrite(t, filepath.Join(c.bundle, "history", name, "attempt.json"), attempt)
		}
		quRewriteMap(t, c.bundle, func(m map[string]any) { m["test"] = true }) // the history does not read the test mark
		r := c.json(adNewPass)
		r.want(t, ExitRefused, quRes(quPassed, quNotRun, quNotRun, quFailed, quNotRun, quNotRun, quFailed), "[attempt-open not-run trust-set]")
		if r.reasons[3] != "2 ceremony attempts are open: no record settles them" {
			t.Errorf("%q", r.reasons[3])
		}
	})

	t.Run("an acceptance of a step that ran changes nothing and is said", func(t *testing.T) {
		c := fx.main.clone(t)
		res := c.text(adNewPass, "--accept-not-run", "5")
		res0 := res
		if res.code != ExitOK || !strings.Contains(res.stdout, "5. The key file: passed (accepted, but it ran)\n") || !strings.Contains(res.stdout, "4. The key and what expires: passed\n") {
			t.Errorf("(%d) %q", int(res.code), res.stdout)
		}
		r := c.json(adNewPass, "--accept-not-run", "5")
		if r.accepted[4] || r.results[4] != quPassed {
			t.Errorf("a step that ran is marked accepted: %v %v", r.accepted, r.results)
		}
		// a failed step stays failed, with the same note, and the verdict is not changed by it
		d := fx.main.clone(t)
		_ = os.Remove(filepath.Join(d.keys, quRevComp))
		res = d.text(adNewPass, "--accept-not-run", "6")
		if res.code != ExitRefused || !strings.Contains(res.stdout, "6. The revocation files: failed (the revocation file for compromised is not in the copy) (accepted, but it ran)\n") {
			t.Errorf("(%d) %q", int(res.code), res.stdout)
		}
		// a step that did not run and was accepted has no such note: the first run accepted the steps 2 and 3 as well, and the note is said once
		if strings.Count(res0.stdout, "accepted, but it ran") != 1 {
			t.Errorf("the note is on a step that did not run: %q", res0.stdout)
		}
	})

	t.Run("a passphrase that opened a file of the copy is not wrong for the next file", func(t *testing.T) {
		// the key file is another key under the passphrase typed, so it opened, and a revocation file under another passphrase does not:
		// the step 6 fails, as the passphrase is not the fault
		c := fx.main.clone(t)
		quPlace(t, c, quKeyFile, quRead(t, filepath.Join(fx.other.keys, quKeyFile)))
		quPlace(t, c, quRevComp, quRead(t, filepath.Join(fx.same.keys, quRevComp)))
		r := c.json(adNewPass)
		r.want(t, ExitRefused, quRes(quPassed, quNotRun, quNotRun, quPassed, quFailed, quFailed, quPassed), "[key-file revocation-file]")
		if !strings.Contains(r.reasons[5], "the revocation file for compromised did not open with the passphrase that opened another file of the copy") {
			t.Errorf("%q", r.reasons[5])
		}
		// the neighbour: nothing opens, so it is the passphrase: the key file is of another passphrase too, and the check ends at once
		d := fx.main.clone(t)
		quPlace(t, d, quKeyFile, quRead(t, filepath.Join(fx.same.keys, quKeyFile)))
		quPlace(t, d, quRevComp, quRead(t, filepath.Join(fx.same.keys, quRevComp)))
		quPlace(t, d, quRevSupe, quRead(t, filepath.Join(fx.same.keys, quRevSupe)))
		res := d.jsonRaw(adNewPass, quAccept23...)
		if res.res.code != ExitBackend || res.codes != "[wrong-passphrase]" || !strings.Contains(res.res.stderr, "that passphrase did not open the key file, or the file is damaged; it is not asked again, and nothing was written. "+quAdvice) {
			t.Errorf("(%d) %s %q", int(res.res.code), res.codes, res.res.stderr)
		}
		// the key file is not there, so the first file that is read is a revocation file, and the words name it
		e := fx.main.clone(t)
		_ = os.Remove(filepath.Join(e.keys, quKeyFile))
		for _, name := range []string{quRevComp, quRevSupe} {
			quPlace(t, e, name, quRead(t, filepath.Join(fx.same.keys, name)))
		}
		res = e.jsonRaw(adNewPass, quAccept23...)
		if res.res.code != ExitBackend || !strings.Contains(res.res.stderr, "that passphrase did not open the revocation file for compromised, or the file is damaged; it is not asked again, and nothing was written. "+quAdvice) {
			t.Errorf("(%d) %q", int(res.res.code), res.res.stderr)
		}
		// and with the right passphrase for those files, the missing key file fails the step 5 and the step 6 passes
		f := fx.main.clone(t)
		_ = os.Remove(filepath.Join(f.keys, quKeyFile))
		r = f.json(adNewPass)
		r.want(t, ExitRefused, quRes(quPassed, quNotRun, quNotRun, quPassed, quFailed, quPassed, quPassed), "[key-file]")
	})

	t.Run("a key file is judged by its size before it is read: the limit is read whole, one byte over and more are not read", func(t *testing.T) {
		const limit = 64 << 10
		// bytes that the process asked the kernel to read during one run on a copy whose file is of the size, and the step that the file
		// must fail
		ran := func(name string, size int64) (read int64, r quRun) {
			c := fx.main.clone(t)
			quPlace(t, c, name, nil)
			if err := os.Truncate(filepath.Join(c.keys, name), size); err != nil {
				t.Fatal(err)
			}
			// the other sealed files are not in the copy: what is measured is the read of this file, and the run does not pay a derivation of the
			// passphrase for each of the others (the whole copy below is run with all three)
			for _, other := range []string{quKeyFile, quRevComp, quRevSupe} {
				if other != name {
					if err := os.Remove(filepath.Join(c.keys, other)); err != nil {
						t.Fatal(err)
					}
				}
			}
			// the command is run without the listings that the other cases make, which read every file for its digest
			args := append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)
			before := quReadChars(t)
			res := qtDo(t, nil, args...)
			read = quReadChars(t) - before
			return read, c.decode(res)
		}
		for _, name := range []string{quKeyFile, quRevSupe} {
			step := 5
			if name == quRevSupe {
				step = 6
			}
			atLimit, r := ran(name, limit)
			if r.res.code != ExitRefused || r.results[step-1] != quFailed || !strings.Contains(r.reasons[step-1], quFormWords) {
				t.Errorf("%s at the limit: (%d) %v %q", name, int(r.res.code), r.results, r.reasons[step-1])
			}
			over, r := ran(name, limit+1)
			if r.res.code != ExitRefused || r.results[step-1] != quFailed || !strings.Contains(r.reasons[step-1], quFormWords) {
				t.Errorf("%s one byte over: (%d) %v %q", name, int(r.res.code), r.results, r.reasons[step-1])
			}
			// the file at the limit is read, and the one byte over is not: the difference is the file
			if atLimit-over < limit-4096 {
				t.Errorf("%s: %d bytes were read at the limit and %d one byte over", name, atLimit, over)
			}
			for _, size := range []int64{1 << 20, 7 << 20, 512 << 20} {
				big, r := ran(name, size)
				if r.res.code != ExitRefused || r.results[step-1] != quFailed || !strings.Contains(r.reasons[step-1], quFormWords) {
					t.Errorf("%s of %d bytes: (%d) %v %q", name, size, int(r.res.code), r.results, r.reasons[step-1])
				}
				if big-over > 4096 {
					t.Errorf("%s of %d bytes: %d bytes were read, and %d for one byte over the limit", name, size, big, over)
				}
			}
		}
		// the neighbour: the files as they are, a few hundred bytes, pass
		if r := fx.main.clone(t).json(adNewPass); r.res.code != ExitOK {
			t.Errorf("the whole copy: %v", r.results)
		}
	})
}

// quReadChars is the number of bytes that this process has asked the kernel to read so far (rchar of /proc/self/io).
func quReadChars(t testing.TB) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Skipf("no /proc/self/io: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "rchar: "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Skip("no rchar in /proc/self/io")
	return 0
}
