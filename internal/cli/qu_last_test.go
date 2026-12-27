//go:build linux

package cli

import (
	"slices"
	"strings"
	"testing"
)

// E. --expect-last: the digest of the newest record, 64 lower-case hexadecimal digits. Right passes the step 2; another digest, the
// digest of an older record when there are two, and the digest of the record before a record that was rewritten do not; a value
// that is not in its form is a usage error before anything is opened.
func quExpectLast(t *testing.T, fx *quFixtures) {
	last := quLast
	t.Run("right passes the step 2, and the verdict needs the step 3 accepted only", func(t *testing.T) {
		c := fx.main.clone(t)
		d := last(t, c)
		r := c.jsonRaw(adNewPass, "--expect-last", d, "--accept-not-run", "3")
		r.want(t, ExitOK, quRes(quPassed, quPassed, quNotRun, quPassed, quPassed, quPassed, quPassed), quNoCodes)
		if r.obj["last_record_sha256"] != d {
			t.Errorf("last_record_sha256 %v, want %s", r.obj["last_record_sha256"], d)
		}
		// a pass that was held to the digest does not say that the bundle was not; it still says which digest the bundle has
		held := c.do(nil, "--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass), "--expect-last", d, "--accept-not-run", "3")
		if held.code != ExitOK || strings.Contains(held.stdout, "was not held to a digest") || !strings.Contains(held.stdout, "The newest ceremony record of the bundle has the digest "+d+".\n") ||
			!strings.Contains(held.stdout, "2. The last digest: passed\n") {
			t.Errorf("(%d) %q", int(held.code), held.stdout)
		}
		// the step 2 that ran is not marked accepted, even when its number is given
		r = c.jsonRaw(adNewPass, "--expect-last", d, "--accept-not-run", "2", "--accept-not-run", "3")
		r.want(t, ExitOK, quRes(quPassed, quPassed, quNotRun, quPassed, quPassed, quPassed, quPassed), quNoCodes)
		if r.accepted[1] {
			t.Errorf("a step that passed is marked accepted")
		}
	})
	t.Run("wrong fails the step 2 and no acceptance saves it", func(t *testing.T) {
		c := fx.main.clone(t)
		d := last(t, c)
		other := strings.Repeat("0", 64)
		if d[0] == '0' {
			other = strings.Repeat("1", 64)
		}
		for _, wrong := range []string{other, d[:63] + flipHex(d[63]), flipHex(d[0]) + d[1:]} {
			r := c.json(adNewPass, "--expect-last", wrong, "--accept-not-run", "1", "--accept-not-run", "4")
			r.want(t, ExitRefused, quFail(2), "[last-digest]")
			if r.reasons[1] != "the digest of the newest record is not the one that was given" {
				t.Errorf("the words are %q", r.reasons[1])
			}
			if r.accepted[1] {
				t.Errorf("a failed step is marked accepted")
			}
		}
	})
	t.Run("a value that is not in its form is a usage error before the key directory is opened", func(t *testing.T) {
		c := fx.main.clone(t)
		d := last(t, c)
		quDeadKeyDir(t, c)
		for name, bad := range map[string]string{
			"upper case":        strings.ToUpper(d),
			"mixed case":        quUpperOneLetter(d),
			"63 digits":         d[:63],
			"65 digits":         d + "0",
			"the first 8":       d[:8],
			"empty":             "",
			"spaces around":     " " + d + " ",
			"a line feed":       d + "\n",
			"a prefix":          "sha256:" + d,
			"0x":                "0x" + d[2:],
			"not hexadecimal":   strings.Repeat("g", 64),
			"64 wide digits":    strings.Repeat("０", 64),
			"a sign and digits": "+" + d[1:],
		} {
			r, reads := c.jsonStdin(adNewPass, "--expect-last", bad)
			if r.res.code != ExitUsage || reads != 0 || !strings.Contains(r.res.stderr, "--expect-last needs the whole digest, 64 lower-case hexadecimal digits") {
				t.Errorf("%s: (%d) reads %d %q", name, int(r.res.code), reads, r.res.stderr)
			}
		}
	})
	t.Run("two records, a closing record and then the adoption: the newest passes, the older does not", func(t *testing.T) {
		c, first, second := fx.twiceCase(t)
		if first == second {
			t.Fatal("the two records have the same digest")
		}
		r := c.jsonRaw(adNewPass, "--expect-last", second, "--accept-not-run", "3")
		r.want(t, ExitOK, quRes(quPassed, quPassed, quNotRun, quPassed, quPassed, quPassed, quPassed), quNoCodes)
		if r.obj["last_record_sha256"] != second {
			t.Errorf("last_record_sha256 %v, want %s", r.obj["last_record_sha256"], second)
		}
		r = c.json(adNewPass, "--expect-last", first)
		r.want(t, ExitRefused, quFail(2), "[last-digest]")
		if r.obj["last_record_sha256"] != second {
			t.Errorf("last_record_sha256 %v, want %s", r.obj["last_record_sha256"], second)
		}
	})
	t.Run("two adoption records, made by hand, are not judged: nothing is held to the digest and the key directory is not opened", func(t *testing.T) {
		c := fx.main.clone(t)
		first, second := quSecondRecord(t, c.bundle)
		quDeadKeyDir(t, c)
		before := rcBundleListing(t, c.bundle)
		for _, args := range [][]string{nil, {"--expect-last", second}, {"--expect-last", first}} {
			res := c.do(nil, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, args...)...)
			obj := object(t, res.stdout)
			reasons := agReasons(obj)
			if res.code != ExitRefused || !slices.Equal(reasons, []string{"record-not-judged"}) {
				t.Errorf("%v: (%d) %v", args, int(res.code), reasons)
			}
			if !strings.Contains(res.stderr, "a ceremony record stands that this version does not judge, so there is nothing to restore-check; nothing was read from the key directory") || !strings.Contains(res.stdout, `"advice":"`+rcKeep+`"`) {
				t.Errorf("%v: the words: %q %q", args, res.stderr, res.stdout)
			}
			// no value of the key or of the history is printed, and no step is shown
			for _, member := range []string{"last_record_sha256", "fingerprint", "steps", "report"} {
				if _, has := obj[member]; has {
					t.Errorf("%v: the member %s is printed: %s", args, member, res.stdout)
				}
			}
			for _, d := range []string{first, second} {
				if strings.Contains(res.stdout+res.stderr, d) {
					t.Errorf("%v: a digest of the history is printed", args)
				}
			}
		}
		crqSame(t, "a refusal writes no report and nothing else", before, rcBundleListing(t, c.bundle))
	})
	t.Run("the files of the bundle fail", func(t *testing.T) { quExpectLastWithFilesThatFail(t, fx) })
	t.Run("a record rewritten to match a changed root.json passes every step but the last digest", func(t *testing.T) {
		c := fx.main.clone(t)
		d := last(t, c)
		quRewriteMap(t, c.bundle, func(m map[string]any) { m["created_at"] = "2026-11-21T10:00:00Z" })
		if r := c.json(adNewPass); r.res.code != ExitOK {
			t.Fatalf("the rewritten bundle does not pass without the digest: %v %q", r.results, r.reasons)
		}
		r := c.json(adNewPass, "--expect-last", d)
		r.want(t, ExitRefused, quFail(2), "[last-digest]")
	})
}

func flipHex(b byte) string {
	if b == 'f' {
		return "e"
	}
	return "f"
}

// quLast is the digest of the newest record of the bundle of the case: the digest of its file, which is what the object of a run says (held by
// the test of the output, "the digest of the object is the digest of the newest record file"); no run is made for it.
func quLast(t *testing.T, c *quCase) string {
	t.Helper()
	d := quRecordDigest(t, c)
	if len(d) != 64 {
		t.Fatalf("the digest of the record: %q", d)
	}
	return d
}

// The last digest is a fact of the history, and is held when the files of the bundle do not verify: it is not run only when the
// history fails. Nothing of the key is shown for such a bundle.
func quExpectLastWithFilesThatFail(t *testing.T, fx *quFixtures) {
	c := fx.main.clone(t)
	d := quLast(t, c)
	quRewriteMap(t, c.bundle, func(m map[string]any) { m["test"] = true }) // the history does not read the test mark
	// the digest of the record is that of the file as it was rewritten
	last := quRecordDigest(t, c)
	if last == d {
		t.Fatal("the record was not rewritten")
	}
	for name, tc := range map[string]struct {
		expect string
		res    [7]string
		codes  string
	}{
		"right": {last, quRes(quPassed, quPassed, quNotRun, quNotRun, quNotRun, quNotRun, quFailed), "[not-run trust-set]"},
		"wrong": {d, quRes(quPassed, quFailed, quNotRun, quNotRun, quNotRun, quNotRun, quFailed), "[last-digest not-run trust-set]"},
	} {
		r := c.json(adNewPass, "--expect-last", tc.expect)
		r.want(t, ExitRefused, tc.res, tc.codes)
		if r.obj["fingerprint"] != nil || r.obj["last_record_sha256"] != nil {
			t.Errorf("%s: something of an unverified state is shown: %v", name, r.obj)
		}
	}
}

// quUpperOneLetter is the digest with its first letter (a to f) in upper case and every other character as it is.
func quUpperOneLetter(d string) string {
	i := strings.IndexAny(d, "abcdef")
	if i < 0 {
		return strings.ToUpper(d) + "x"
	}
	return d[:i] + strings.ToUpper(d[i:i+1]) + d[i+1:]
}
