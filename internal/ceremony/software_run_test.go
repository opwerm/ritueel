package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of a key for software: its main key lives on two root cards, the published key and its standby, the user ID holds the release address and
// no person, and the trust set holds a keyring file of both public keys. The names have Software.

const sbSettings = `version: 1
name: Quokka Tools
release_address: releases@example.org
policy:
  stores: [piv]
  min_firmware: 5.7.0
  pin_policy: [once]
  require_name_constraints: true
  validity_months: 13
`

const sbRoot = "version: 1\nkind: openpgp\nkeys:\n" +
	"  - {label: B, role: published, card: root-a, replaces: none, user_ids: [releases@example.org]}\n" +
	"  - {label: C, role: standby, card: root-b, user_ids: [releases@example.org]}\n"

const (
	sbUserB = "Quokka Tools Release Root B <releases@example.org>"
	sbUserC = "Quokka Tools Release Root C <releases@example.org>"
)

// sbNew is the bundle of a software key before anything ran, with the two root cards.
func sbNew(t *testing.T) *mrW {
	t.Helper()
	w := cgAt(t, t.TempDir())
	w.write("ritueel.yaml", sbSettings)
	w.write("want/roots/openpgp.yaml", sbRoot)
	w.rcCard("root-a", "101", "")
	w.rcCard("root-b", "202", "")
	m := &mrW{cgW: w, revDir: t.TempDir(), pass: rrPass, pins: slices.Clone(mmkPINs), answer: "yes", calls: &mmkRun{t: t}}
	for i, serial := range []uint32{101, 202} {
		m.cards = append(m.cards, rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: string(mmkPINs[i])}))
	}
	return m
}

// sbCards is [sbNew] with both root cards adopted: the birth is due.
func sbCards(t *testing.T) *mrW {
	t.Helper()
	m := sbNew(t)
	m.fbAdopt(0)
	m.fbAdopt(1)
	m.now = m.now.Add(time.Hour)
	m.ride = m.fbInput
	m.console.Reset()
	return m
}

// sbWords fails the test when a text speaks of a person or of what a software key does not have.
func sbWords(t testing.TB, what, text string) {
	t.Helper()
	fbWords(t, what, text)
	for _, s := range []string{"your daily keys", "your encryption key", "you had no key before", "personal bundle", "apply --with"} {
		if strings.Contains(text, s) {
			t.Errorf("%s: the words say %q:\n%s", what, s, text)
		}
	}
}

// sbBorn is the bundle of a software key after its birth, with the plan and the folder of the newest trust set.
func sbBorn(t *testing.T) (*mrW, *ceremony.PlanOut, string) {
	t.Helper()
	m := sbCards(t)
	p, done, err := m.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	return m, p, done.TrustSet
}

func TestTheBirthOfASoftwareKey(t *testing.T) {
	m := sbNew(t)
	m.fbAdopt(0)
	m.fbAdopt(1)
	sbWords(t, "the root cards", m.console.String())
	m.console.Reset()
	m.now = m.now.Add(time.Hour)
	m.ride = m.fbInput

	p, done, err := m.birth()
	if err != nil {
		t.Fatalf("the birth: %v\n%s", err, m.console)
	}
	m.clean("after the birth")
	m.noSecret(nil)
	sbWords(t, "the birth", m.console.String())
	if !slices.Equal(m.asked, []string{"sealed", "sealed", "pin root-a", "pin root-b", "yes"}) {
		t.Errorf("asked %v", m.asked)
	}
	b := p.MainKeyBirth
	if !b.NoEarlierKey || b.Adopted != nil || b.Certifier != nil || b.OverlapUntil != "" || len(b.Keys) != 2 {
		t.Fatalf("the plan of the birth: %+v", b)
	}
	if !slices.Equal(b.Keys[0].UserIDs, []string{sbUserB}) || !slices.Equal(b.Keys[1].UserIDs, []string{sbUserC}) {
		t.Errorf("the user IDs: %q, %q", b.Keys[0].UserIDs, b.Keys[1].UserIDs)
	}
	if rec := m.record(p.Name); rec.Version != 2 || !rec.NoEarlierKey || rec.TrustSequence != 1 {
		t.Errorf("the record: version %d, no_earlier_key %t, sequence %d", rec.Version, rec.NoEarlierKey, rec.TrustSequence)
	}
	st := m.state()
	if !st.NoEarlierKey || fbKeys(st) != "B published, C standby" || !slices.Equal(st.Published().UserIDs, []string{sbUserB}) {
		t.Fatalf("the state: no earlier key %t, %s", st.NoEarlierKey, fbKeys(st))
	}
	keyring := m.read(done.TrustSet + "/keyring.gpg")
	if _, err := openpgp.ReadKeyring(keyring, []openpgp.KeyringEntry{{Label: "B", Fingerprint: st.MainKeys[0].Fingerprint},
		{Label: "C", Fingerprint: st.MainKeys[1].Fingerprint}}); err != nil {
		t.Errorf("the keyring: %v", err)
	}
	sbGnuPG(t, filepath.Join(m.dir(), filepath.FromSlash(done.TrustSet), "keyring.gpg"), sbUserB, sbUserC)
	if f := m.suFind(); len(f.Applies) != 0 {
		t.Errorf("something is due after the birth: %v, notes %v", f.Applies, f.Notes)
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		out := m.cli("", args...)
		if out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
		sbWords(t, strings.Join(args, " "), out.stdout+out.stderr)
	}
}

// sbGnuPG has GnuPG read the keyring file, with a home of its own, and finds both user IDs.
func sbGnuPG(t *testing.T, keyring string, ids ...string) {
	t.Helper()
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not on PATH")
	}
	home := t.TempDir()
	cmd := exec.Command(gpg, "--homedir", home, "--batch", "--no-autostart", "--with-colons", "--import-options", "show-only", "--import", keyring)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gpg: %v\n%s", err, out)
	}
	for _, id := range ids {
		if !bytes.Contains(out, []byte(id)) {
			t.Errorf("gpg does not show %q:\n%s", id, out)
		}
	}
	if n := bytes.Count(append([]byte("\n"), out...), []byte("\npub:")); n != len(ids) {
		t.Errorf("gpg shows %d primary keys:\n%s", n, out)
	}
}

// A software key has no signing key below it yet: a delegation and a request are refused, before the cards and after the birth.
func TestASoftwareKeyHasNoSigningKeyYet(t *testing.T) {
	born, _, _ := sbBorn(t)
	for name, m := range map[string]*mrW{"before the birth": sbCards(t), "after the birth": born} {
		for _, file := range []string{"want/delegations/release.yaml", "requests/release/release.csr"} {
			m.write(file, "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\n")
			found, err := m.find()
			if !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "signing key below a software key is not built") {
				t.Errorf("%s, %s: planned %v, %v", name, file, found, err)
			}
			if err := os.Remove(filepath.Join(m.dir(), filepath.FromSlash(file))); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(m.dir(), "requests")); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// After the birth the bundle is held to its key: the root file, the name, the address and the test mark are not changed.
func TestASoftwareKeyIsHeldToItsWantedFiles(t *testing.T) {
	m, _, _ := sbBorn(t)
	cases := map[string]struct{ file, old, new, says string }{
		"the name":      {"ritueel.yaml", "name: Quokka Tools", "name: Quokka Tool", "user ID"},
		"the address":   {"ritueel.yaml", "release_address: releases@example.org", "release_address: rel@example.org", ""},
		"a new address": {"both", "releases@example.org", "rel@example.org", "user ID"},
		"the standby":   {"want/roots/openpgp.yaml", "{label: C,", "{label: D,", "trust set"},
		"a test mark":   {"want/roots/openpgp.yaml", "kind: openpgp\n", "kind: openpgp\ntest: true\n", ""},
		"a reason":      {"want/roots/openpgp.yaml", "kind: openpgp\n", "kind: openpgp\nrevocation_reasons: [retired]\n", "not built"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			files := []string{c.file}
			if c.file == "both" {
				files = []string{"ritueel.yaml", "want/roots/openpgp.yaml"}
			}
			for _, f := range files {
				before := string(m.read(f))
				defer m.write(f, before)
				m.write(f, strings.ReplaceAll(before, c.old, c.new))
			}
			found, err := m.find()
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("planned %v, %v", found, err)
			}
		})
	}
}

// ritueel revoke is not built for a software key: it says so and writes nothing.
func TestASoftwareKeyIsNotRevokedYet(t *testing.T) {
	m, _, _ := sbBorn(t)
	b := m.state().Published()
	file, err := os.ReadFile(filepath.Join(m.revDir, b.Fingerprint+".compromised.asc"))
	if err != nil {
		t.Fatal(err)
	}
	before := m.tree()
	_, err = ceremony.Revoke(context.Background(), ceremony.RevokeIn{Writer: &fsx.Writer{FS: m.fs()}, Env: m.env(b.Fingerprint[:8]), Label: "B",
		Reason: openpgp.Compromised, File: file})
	if !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "software") {
		t.Errorf("revoke: %v", err)
	}
	if after := m.tree(); len(after) != len(before) {
		t.Errorf("the refused revoke wrote: %d files, then %d", len(before), len(after))
	}
}

// The history check refuses a set whose keyring file is changed, gone or one too many.
func TestTheKeyringOfASoftwareKeyIsChecked(t *testing.T) {
	for name, change := range map[string]func(path string) error{
		"gone":    os.Remove,
		"changed": func(path string) error { return os.WriteFile(path, []byte("x"), 0o644) },
		"one more": func(path string) error {
			return os.WriteFile(filepath.Join(filepath.Dir(path), "keyring.pgp"), []byte("x"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, _, set := sbBorn(t)
			if err := change(filepath.Join(m.dir(), filepath.FromSlash(set), "keyring.gpg")); err != nil {
				t.Fatal(err)
			}
			if out := m.cli("", "check", "history"); out.code == 0 {
				t.Errorf("check history: %d %s %s", out.code, out.stdout, out.stderr)
			}
		})
	}
}

// The birth of a software key is run again after a stop, like that of a person who had no key before.
func TestTheBirthOfASoftwareKeyIsRunAgainAfterAStop(t *testing.T) {
	m := sbCards(t)
	mrFailWrite(m, "keyring.gpg")
	p, _, err := m.birth()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		t.Fatalf("no stop: %v", err)
	}
	sbWords(t, "the stop", stop.Msg)
	m.fbAgain(p)
}
