//go:build linux

package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
)

// The birth of one new standby through the command, after a first birth and the revoke of its standby.

// mkbPINNew is the PIN of the third card.
const mkbPINNew = "246802"

func TestAMainKeyStandbyBirthThroughTheCommandRuns(t *testing.T) {
	m := mkbNew(t)
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the first birth: (%d, %q)", int(r.code), r.stderr)
	}
	data, err := os.ReadFile(filepath.Join(m.k.c.bundle, "roots", "C", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Fingerprint string `json:"openpgp_fingerprint"`
	}
	if err := json.Unmarshal(data, &root); err != nil || len(root.Fingerprint) != 40 {
		t.Fatalf("the root file of C: %v", err)
	}
	m.k.c.now = m.k.c.now.Add(time.Hour)
	r := m.k.do(nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(root.Fingerprint[:8]+"\n"), true },
		"revoke", "C", "--reason", "compromised", "--material", filepath.Join(m.revDir, root.Fingerprint+".compromised.asc"))
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}

	// D takes the place of C, on a third card, which is adopted first
	wantedRoot, err := os.ReadFile(filepath.Join(m.k.c.bundle, "want/roots/openpgp.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m.k.c.put("want/roots/openpgp.yaml", strings.Replace(string(wantedRoot), "label: C, role: standby, card: root-b", "label: D, role: standby, card: root-c", 1))
	m.k.c.put("want/cards/root-c.yaml", "version: 1\nserial: \"303\"\nkind: root\napplications: [piv]\n")
	m.k.card = rootcardtest.New(t, rootcardtest.Options{Serial: 303, PIN: mkbPINNew})
	m.k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: 303})
	m.cards[303], m.mg[303] = m.k.card, m.k.mg
	m.k.c.now = m.k.c.now.Add(time.Hour)
	path, digest := m.k.plan()
	if r := m.k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
		t.Fatalf("the adoption of 303: (%d, %q)", int(r.code), r.stderr)
	}

	m.ports, m.cardsPlugged = map[string]uint32{"1-1": 101, "1-2": 303}, []string{"1-1", "1-2"}
	m.revDir = t.TempDir()
	m.k.c.now = m.k.c.now.Add(time.Hour)
	m.path, m.digest = m.k.plan()

	// the adopted key is not revoked, so a run without --key-dir is a usage error in both forms
	for name, args := range map[string][]string{
		"saved":  {"apply", m.path, "--confirm", m.digest, "--revocation-dir", m.revDir},
		"direct": {"apply", "--revocation-dir", m.revDir},
	} {
		term := crTerm()
		got := m.run(term, func(e *Env) { e.Stdin, e.StdinIsTerminal = io.LimitReader(nil, 0), true }, args...)
		if got.code != ExitUsage || !strings.Contains(got.stderr, "--key-dir") || term.asked != 0 {
			t.Errorf("%s: (%d, %q), %d entries", name, int(got.code), got.stderr, term.asked)
		}
	}

	term := crTerm(rcaPass, rcaPIN, mkbPINNew, adNewPass, "yes")
	r = m.run(term, nil, m.flags()...)
	if r.code != ExitOK {
		t.Fatalf("the run: (%d, %q) %q", int(r.code), r.stderr, term.written)
	}
	m.noSecret(r, term)
	if term.asked != 5 {
		t.Errorf("%d entries", term.asked)
	}
	for _, want := range []string{
		"The passphrase of the key file A, your adopted main key", "It is used to certify the new standby key",
		"This is the new standby key:", "key D, on the root card root-c, serial 303: ",
	} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
	if strings.Contains(term.written, "both new keys") {
		t.Errorf("the words of two keys: %q", term.written)
	}
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	// status exits with the alert of the revoked standby, which stays
	if h := m.k.do(nil, nil, "status"); !strings.Contains(h.stdout, "the birth of a new standby main key") || strings.Contains(h.stdout+h.stderr, "standby-due") {
		t.Errorf("status: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}
