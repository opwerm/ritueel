package ceremony_test

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
)

// G. What close prints, exactly, with digests that the test computes, and what it must not print or store.

const (
	qwWordsStored   = "the reason is stored in the ceremony record of the bundle, and whoever reads the bundle reads it: put no secret and no private detail in it"
	qwWordsShow     = "the journals show what was recorded; a signature that was made just before the stop may have no line"
	qwWordsAdoption = "the signatures of the user IDs of an adoption lived only in the certificate that was never written, so no file of the bundle holds them"
	qwWordsRevoke   = "each revocation signature in the journal may have an encrypted revocation file in the key directory of the stopped run, and the key file there, if it stands, is an encrypted copy of the key under the new passphrase; what to do with them is for you to decide"
	qwWordsNoKeys   = "this command did not look at any key directory"
	qwWordsNever    = "the plan of this ceremony is never run again, and ritueel apply refuses it"
	qwWordsAgain    = "to try again, make a new bundle with the same wanted files and use a fresh key directory; nothing is to be deleted or changed in the history by hand"
	// after the close of the attempt of an adoption in a personal bundle that nothing else stands in the way of
	qwWordsAgainHere = "to try again, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan; nothing is to be deleted or changed in the history by hand"
	qwWordsOldKeyDir = "the key directory of the stopped run may hold an encrypted copy of the key under the passphrase chosen then and revocation files that no record lists; it is not to be used as the copy for the restore check"
)

// qwWantText is the whole text of standard error of a close that went through, built from the files of the bundle as they stood before it.
func qwWantText(t *testing.T, s *qwStop, w *qwWorld, reasonShown, recordDigest string, adoption bool) string {
	t.Helper()
	attempt := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", s.name, "attempt.json")))
	births, sigs, kinds, _, _ := qwWantCounts(t, w.bundle(), s.name)
	bl, _ := qwJournal(t, w.bundle(), s.name, "births.jsonl")
	sl, _ := qwJournal(t, w.bundle(), s.name, "signatures.jsonl")
	plural := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + one + "s"
	}
	var b strings.Builder
	line := func(l string) { b.WriteString(l + "\n") }
	line("closing the attempt of the ceremony history/" + s.name + ": the attempt is " + attempt[:8] + ", written for the plan " + s.plan[:8] + ", and no record settles it")
	line("the reason given: " + reasonShown)
	for _, f := range []string{"births.jsonl", "signatures.jsonl"} {
		path := filepath.Join(w.bundle(), "history", s.name, f)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			line("the closing record says that " + f + " is not there")
		} else {
			line("the closing record holds the digest of " + f + " as it stands: " + qwDigestOf(qwRead(t, path)))
		}
	}
	line("the journal of births lists " + plural(births, "key"))
	for _, l := range bl {
		line("  " + l)
	}
	sline := "the journal of signatures lists " + plural(sigs, "signature")
	if kinds != "" {
		sline += ": " + kinds
	}
	line(sline)
	for _, l := range sl {
		line("  " + l)
	}
	line(qwWordsShow)
	if adoption {
		line(qwWordsAdoption)
	}
	if strings.Contains(kinds, "primary-revocation") {
		line(qwWordsRevoke)
	}
	line(qwWordsNoKeys)
	line(qwWordsStored)
	line("confirmed with --confirm, the whole plan digest")
	line("the closing record is history/" + qwClosingName(s.name, attempt) + "/record.json, digest " + recordDigest)
	line(qwWordsNever)
	if adoption {
		line(qwWordsAgainHere)
		line(qwWordsOldKeyDir)
	} else {
		line(qwWordsAgain)
	}
	return b.String()
}

func TestQwTheTextAndTheObjectOfACloseBeforeAndAfterTheSignaturesAreExactAndAgree(t *testing.T) {
	cases := []struct {
		what      string
		stop      func(t *testing.T) *qwStop
		adoption  bool
		wantSigs  int
		wantBirth int
	}{
		{"an adoption before the first signature", func(t *testing.T) *qwStop { return qwPick(t, "open, no signature", 0) }, true, 0, 0},
		{"an adoption after its signatures", func(t *testing.T) *qwStop { return qwPick(t, "open, signatures", 5) }, true, 5, 0},
		{"a first apply after its births and signatures", func(t *testing.T) *qwStop {
			for _, s := range qwMakeStops(t) {
				if s.attempt && s.disk.births == 2 && s.disk.sigs == 5 && !s.set {
					return s
				}
			}
			t.Fatal("no stop")
			return nil
		}, false, 5, 2},
	}
	const reason = "the stick was lost"
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			s := c.stop(t)
			if s.disk.sigs != c.wantSigs || s.disk.births != c.wantBirth {
				t.Fatalf("the stop holds %d births and %d signatures", s.disk.births, s.disk.sigs)
			}
			w := qwNewWorld(t, s.tree)
			attempt := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", s.name, "attempt.json")))
			folder := qwClosingName(s.name, attempt)
			// the text
			text := qwClose(t, w.root, s.name, s.plan, reason)
			if text.code != cli.ExitOK {
				t.Fatalf("(%d) %s", text.code, text.stderr)
			}
			recDigest := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", folder, "record.json")))
			// the journals are unchanged by the close, so the text can be built from the bundle after it
			if want := qwWantText(t, s, w, reason, recDigest, c.adoption); text.stderr != want {
				t.Errorf("standard error:\n%s\nwant\n%s", text.stderr, want)
			}
			if want := "history: 1 ceremony records, end " + recDigest[:8] + "\n"; text.stdout != want {
				t.Errorf("standard output %q, want %q", text.stdout, want)
			}
			// the object, on another copy
			w2 := qwNewWorld(t, s.tree)
			js := qwClose(t, w2.root, s.name, s.plan, reason, "--output", "json")
			wantObj := `{"output":1,"command":"close","exit_code":0,"outcome":"done","warnings":[],"ceremony":"` + folder + `","record":{"path":"history/` + folder +
				`/record.json","sha256":"` + recDigest + `"},"closes":{"ceremony":"` + s.name + `","attempt_sha256":"` + attempt + `"}}` + "\n"
			if js.code != cli.ExitOK || js.stdout != wantObj {
				t.Errorf("the object:\n%s\nwant\n%s", js.stdout, wantObj)
			}
			if js.stderr != text.stderr {
				t.Errorf("the text of --output json is not the text of the default:\n%s\n%s", js.stderr, text.stderr)
			}
			// the two closes wrote the same bytes
			for _, f := range []string{"record.json", "transcript.txt"} {
				if a, b := qwRead(t, filepath.Join(w.bundle(), "history", folder, f)), qwRead(t, filepath.Join(w2.bundle(), "history", folder, f)); string(a) != string(b) {
					t.Errorf("%s differs between the two forms", f)
				}
			}
			// the transcript is the text, without the last three lines that follow it and the line of the history
			tr := string(qwRead(t, filepath.Join(w.bundle(), "history", folder, "transcript.txt")))
			if !strings.HasPrefix(text.stderr, tr) || !strings.HasPrefix(tr, "closing the attempt of the ceremony history/"+s.name+": ") {
				t.Errorf("the transcript is not the head of the text:\n%s", tr)
			}
		})
	}
}

// Nothing of this machine is printed or stored: no path outside the bundle, no name of the host, no name of the user.
func TestQwCloseNamesNoPathOutsideTheBundleAndNoHostOrUserOfThisMachineAnywhere(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	w := qwNewWorld(t, s.tree)
	res := qwClose(t, w.root, s.name, s.plan, "the stick was lost")
	if res.code != cli.ExitOK {
		t.Fatalf("(%d) %s", res.code, res.stderr)
	}
	folder := qwClosings(t, w.bundle())[0]
	all := res.stdout + res.stderr
	var stored []string
	for _, f := range []string{"record.json", "transcript.txt"} {
		stored = append(stored, string(qwRead(t, filepath.Join(w.bundle(), "history", folder, f))))
	}
	all += strings.Join(stored, "\n")
	names := []string{w.root, w.base, filepath.Dir(w.base), "/tmp", "/home", "/run/"}
	if h, err := os.Hostname(); err == nil && len(h) > 2 {
		names = append(names, h)
	}
	if u, err := user.Current(); err == nil {
		for _, n := range []string{u.Username, u.Name, u.HomeDir} {
			if len(n) > 2 {
				names = append(names, n)
			}
		}
	}
	for _, n := range []string{"USER", "LOGNAME", "HOSTNAME"} {
		if v := os.Getenv(n); len(v) > 2 {
			names = append(names, v)
		}
	}
	for _, n := range names {
		if strings.Contains(all, n) {
			t.Errorf("the output or the stored files hold %q", n)
		}
	}
	rec := string(qwRead(t, filepath.Join(w.bundle(), "history", folder, "record.json")))
	if !strings.Contains(rec, `"ran_on":"workstation"`) {
		t.Errorf("ran_on: %s", rec)
	}
}
