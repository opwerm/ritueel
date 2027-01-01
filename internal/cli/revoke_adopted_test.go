//go:build linux

package cli

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/verifier"
)

// revoke KEY --key-dir through the command: the refusals, and the end of a main key that was brought along, of each kind that an adoption takes, from a
// real adoption with its real key directory. The names hold RevokeAdopted.

func TestRevokeAdoptedRefusesAndWritesNothing(t *testing.T) {
	b := rvBundle(t)
	before := rvSnapshot(t, b.Dir)
	dir, file := t.TempDir(), rvFile(t, b.RevocationArmour("A", openpgp.Compromised))
	swap := func(func(error)) error {
		return &harden.StepError{Step: harden.StepMemoryLock, Err: errors.New("it said no")}
	}
	for name, tc := range map[string]struct {
		args   []string
		code   ExitCode
		words  string
		noTerm bool
		harden func(func(error)) error
	}{
		"a file and a key directory":     {args: []string{"A", "--reason", "compromised", "--key-dir", dir, "--material", file}, code: ExitUsage, words: revokeKeyDirMaterial},
		"a removal and a key directory":  {args: []string{"A", "--reason", "compromised", "--key-dir", dir, "--removal", file}, code: ExitUsage, words: revokeNoRemoval},
		"an empty key directory":         {args: []string{"A", "--reason", "compromised", "--key-dir="}, code: ExitUsage, words: revokeKeyDirEmpty},
		"no terminal":                    {args: []string{"A", "--reason", "compromised", "--key-dir", dir}, noTerm: true, code: ExitUsage, words: revokeKeyNoTerminal},
		"no reason":                      {args: []string{"A", "--key-dir", dir}, code: ExitUsage, words: "--reason compromised or --reason superseded"},
		"neither":                        {args: []string{"A", "--reason", "compromised"}, code: ExitUsage, words: "takes --key-dir DIR in its place"},
		"the file for the adopted key":   {args: []string{"A", "--reason", "compromised", "--material", file}, code: ExitRefused, words: "give --key-dir DIR"},
		"the folder for a born key":      {args: []string{"B", "--reason", "compromised", "--key-dir", dir}, code: ExitRefused, words: "give --material FILE in place of --key-dir"},
		"a folder with no revocation":    {args: []string{"A", "--reason", "compromised", "--key-dir", dir}, code: ExitBackend, words: "A.revocation.compromised.pgp.age"},
		"a folder that is not there":     {args: []string{"A", "--reason", "compromised", "--key-dir", filepath.Join(dir, rvName)}, code: ExitBackend, words: "With no copy left, ritueel cannot end this key"},
		"superseded before the day":      {args: []string{"A", "--reason", "superseded", "--key-dir", dir}, code: ExitRefused, words: "that day is not over"},
		"a computer that writes to swap": {args: []string{"A", "--reason", "compromised", "--key-dir", dir}, harden: swap, code: ExitFailure, words: nothingDone},
	} {
		h := tc.harden
		if h == nil {
			h = hardenOK
		}
		r := lcRun(t, b, !tc.noTerm, h, tc.args...)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.words) {
			t.Errorf("%s: (%d, %q), want (%d, %q)", name, int(r.code), r.stderr, int(tc.code), tc.words)
		}
		if strings.Contains(r.stderr, dir) || strings.Contains(r.stderr, rvName) {
			t.Errorf("%s: the path is in the output:\n%s", name, r.stderr)
		}
	}
	rvUnchanged(t, b, before)
}

func TestRevokeAdoptedOfACompanyRefusesTheKeyDirectory(t *testing.T) {
	w := czNew(t)
	before := rvSnapshot(t, w.b.Dir)
	r := w.run(crTerm(czPIN), "revoke", "A", "--reason", "compromised", "--key-dir", t.TempDir())
	if r.code != ExitUsage || !strings.Contains(r.stderr, revokeKeyDirCompany) {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if w.opened != 0 || !maps.Equal(before, rvSnapshot(t, w.b.Dir)) {
		t.Error("a card was opened, or the bundle changed")
	}
}

// raTyped types the first eight characters of the fingerprint of the key A.
func raTyped(c *acCase) lcAnswer {
	return lcSay("press Enter:", toState(c.t, c.bundle).Adopted().Fingerprint[:8])
}

// raQuestion is the end of the question for the passphrase of the stored revocation.
const raQuestion = "The passphrase of the stored revocation of key A (it is not shown).\nIt is the passphrase that you chose for the key directory when you brought this key along: "

// raCopyPasses runs the restore check of the key directory after the end of its key: it passes, and it says that the key is ended and that the copy
// opens no old mail.
func raCopyPasses(c *acCase, as string) {
	c.t.Helper()
	c.now = c.now.Add(time.Minute)
	c.clock = newTicker(c.now).now
	r := c.run(adNewPass, rcAccept...)
	if r.code != ExitOK {
		c.t.Fatalf("the restore check of the ended key: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	for _, w := range []string{"The copy passed the restore check", "This key is ended: it was revoked as " + as + " with ritueel revoke", "step 4 does not count it",
		"It opens no old mail", "the old encryption key where you have it"} {
		if !strings.Contains(r.stdout, w) {
			c.t.Errorf("no %q in:\n%s", w, r.stdout)
		}
	}
	c.now = c.now.Add(time.Minute)
}

// The end beside the born keys, when nothing is missing under the published key, for both reasons: the copy of the key directory passes its check
// before and after, and status has no finding on the revoked key.
func TestRevokeAdoptedBesideBornKeysKeepsTheRestoreCheck(t *testing.T) {
	l := leNew(t)
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	toReplace(l.c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")
	for _, reason := range []string{"compromised", "superseded"} {
		t.Run(reason, func(t *testing.T) {
			root := t.TempDir()
			c := &acCase{rcCase: &rcCase{t: t, fx: l.c.fx, root: root, bundle: filepath.Join(root, "bundle"), keys: filepath.Join(root, "copy")}, now: l.c.now.Add(time.Minute)}
			rcCopyTree(t, l.c.bundle, c.bundle)
			rcCopyTree(t, l.c.keys, c.keys)
			c.clock = newTicker(c.now).now
			if r := c.run(adNewPass, rcAccept...); r.code != ExitOK || strings.Contains(r.stdout, "This key is ended") {
				t.Fatalf("the restore check before the end: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			c.now = c.now.Add(time.Minute)
			if reason == "superseded" {
				toReplace(c, leRoot, "role: adopted,", "role: adopted, retire_on: \""+c.now.AddDate(0, 0, -1).Format(time.DateOnly)+"\", retire_reason: \"the new keys are in use\",")
			}
			r := lcPty(c, nil, []lcAnswer{lcSay(raQuestion, adNewPass), raTyped(c)}, "revoke", "A", "--reason", reason, "--key-dir", c.keys)
			if r.code != ExitOK {
				t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
			}
			raCopyPasses(c, reason)
			if h := c.do("check", "history"); h.code != ExitOK {
				t.Errorf("check history: (%d, %q)", int(h.code), h.stderr)
			}
			if s := c.do("status"); s.code != ExitOK || strings.Contains(s.stdout, "adopted-key-revoked") || strings.Contains(s.stdout, "last-restore-check-not-passed") {
				t.Errorf("status: (%d, %q, %q)", int(s.code), s.stdout, s.stderr)
			}
		})
	}
}

// A stolen main key of each kind that an adoption takes, in the bundle that holds it alone: a wrong passphrase first, then the end. GnuPG reads the
// published file, and takes the key as revoked.
func TestRevokeAdoptedOfEachKindOfKeyIsReadByGnuPG(t *testing.T) {
	for name, algorithm := range map[string]exporttest.Algorithm{"P-384": exporttest.P384, "RSA 4096": exporttest.RSA4096, "Ed25519": exporttest.Ed25519} {
		t.Run(name, func(t *testing.T) {
			c := acNew(t, acAdopt(t, algorithm))
			keysBefore := sharedMustTree(t, c.keys)
			c.now = c.now.Add(time.Minute)
			if r := lcPty(c, nil, nil, "revoke", "A", "--reason", "superseded", "--key-dir", c.keys); r.code != ExitRefused || !strings.Contains(r.stderr, "no key of this bundle takes its place") {
				t.Errorf("superseded: (%d, %q)", int(r.code), r.stderr)
			}
			r := lcPty(c, nil, []lcAnswer{lcSay(raQuestion, "not the passphrase of the adoption"), lcSay(raQuestion, adNewPass), raTyped(c)},
				"revoke", "A", "--reason", "compromised", "--key-dir", c.keys)
			if r.code != ExitOK {
				t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
			}
			for _, w := range []string{"did not open the revocation file", "2 tries left", "THIS CANNOT BE TAKEN BACK", "WARNING: nothing is left to sign with", "1. run ritueel keys publish"} {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("no %q in:\n%s", w, r.stderr)
				}
			}
			if strings.Contains(r.stdout+r.stderr, adNewPass) || strings.Contains(r.stdout+r.stderr, c.keys) {
				t.Error("the output holds the passphrase or the path")
			}
			for path, was := range keysBefore {
				if now := sharedMustTree(t, c.keys); now[path] != was || len(now) != len(keysBefore) {
					t.Errorf("the key directory changed: %s", path)
				}
			}
			c.now = c.now.Add(time.Second)
			if h := c.do("check", "history"); h.code != ExitOK {
				t.Fatalf("check history: (%d, %q)", int(h.code), h.stderr)
			}
			st := toState(t, c.bundle)
			if !st.Revoked || !st.MainKeys[0].Ended {
				t.Errorf("the state: %v %+v", st.Revoked, st.MainKeys[0])
			}
			data, err := os.ReadFile(filepath.Join(c.bundle, filepath.FromSlash(st.SetDir), st.Fingerprint+".asc"))
			if err != nil {
				t.Fatal(err)
			}
			home := verifier.NewGPGHome(t)
			at := "--faked-system-time=" + c.now.UTC().Format("20060102T150405") + "!"
			if _, status, err := home.Run(data, at, "--import"); err != nil {
				t.Fatalf("import: %v: %s", err, status)
			}
			out, status, err := home.Run(nil, at, "--with-colons", "--list-keys", st.Fingerprint)
			if err != nil || !strings.Contains(string(out), "\npub:r:") {
				t.Errorf("GnuPG does not take the key as revoked: %v: %s\n%s", err, status, out)
			}
			again := lcPty(c, nil, nil, "revoke", "A", "--reason", "compromised", "--key-dir", c.keys)
			if again.code != ExitRefused || !strings.Contains(again.stderr, "revoked already") {
				t.Errorf("a second run: (%d, %q)", int(again.code), again.stderr)
			}
			raCopyPasses(c, "compromised")
			// the key was the only one: no date is left for a calendar, and no restore check is asked for
			file := filepath.Join(t.TempDir(), "dates.ics")
			if r := c.do("files", "calendar", "--out", file); r.code != ExitFailure || !strings.Contains(r.stderr, "there is no date to put in a calendar") {
				t.Errorf("the calendar: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			c.now = c.now.AddDate(1, 2, 0)
			if s := c.do("status"); s.code != ExitCritical || !strings.Contains(s.stdout, "root key-revoked") || strings.Contains(s.stdout, "notice: drill") {
				t.Errorf("status after 14 months: (%d, %q)", int(s.code), s.stdout)
			}
		})
	}
}
