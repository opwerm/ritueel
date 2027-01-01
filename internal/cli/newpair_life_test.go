//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
)

// The life of a new pair of main keys (record 0035) through the command, on simulated cards: D and E replace B and C. The names start with np.

// npWant writes the root file that asks for the pair.
func npWant(c *acCase, until string) {
	c.put(leRoot, "version: 1\nkind: openpgp\nencryption: true\nencryption_generation: 2\nkeys:\n"+
		"  - {label: D, role: published, card: root-d, replaces: B, overlap_until: \""+until+"\", user_ids: [quokka@example.org]}\n"+
		"  - {label: E, role: standby, card: root-e, user_ids: [quokka@example.org]}\n")
}

// npPair adopts the root cards 404 and 505 and bears D and E on them, with the card of B plugged in beside them.
func (l *leRig) npPair(until string) {
	c, m := l.c, l.m
	c.t.Helper()
	for name, serial := range map[string]string{"root-d": "404", "root-e": "505"} {
		c.put("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\n")
	}
	npWant(c, until)
	for _, d := range []struct {
		name   string
		serial uint32
	}{{"root-d", 404}, {"root-e", 505}} {
		l.after("before the adoption of "+d.name, "nothing", "adopts the root card "+d.name)
		m.k.card = rootcardtest.New(c.t, rootcardtest.Options{Serial: d.serial, PIN: mkbPINNew})
		m.k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: d.serial})
		m.cards[d.serial], m.mg[d.serial] = m.k.card, m.k.mg
		c.now = c.now.Add(time.Second)
		path, digest := m.k.plan()
		if r := m.k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
			c.t.Fatalf("the adoption of %s: (%d, %q)", d.name, int(r.code), r.stderr)
		}
	}
	l.after("the adoption of both", "nothing", "makes two new main keys")
	m.ports, m.cardsPlugged = map[string]uint32{"1-1": 101, "1-2": 404, "1-3": 505}, []string{"1-1", "1-2", "1-3"}
	l.revDirs = append(l.revDirs, m.revDir)
	m.revDir = c.t.TempDir()
	c.now = c.now.Add(time.Second)
	m.path, m.digest = m.k.plan()
	term := crTerm(rcaPass, rcaPass, rcaPIN, mkbPINNew, mkbPINNew, "yes")
	if r := m.run(term, nil, m.flags()...); r.code != ExitOK {
		c.t.Fatalf("the birth of D and E: (%d, %q) %q", int(r.code), r.stderr, term.written)
	}
	l.pub = 404
}

// npEnd runs revoke of the key with the label and its file for the reason.
func (l *leRig) npEnd(label, reason string) result {
	c := l.c
	c.t.Helper()
	fp := ""
	for _, k := range toState(c.t, c.bundle).MainKeys {
		if k.Label == label {
			fp = k.Fingerprint
		}
	}
	file := strings.Replace(l.revocationFile(fp), ".compromised.", "."+reason+".", 1)
	c.now = c.now.Add(time.Second)
	return crDo(c, l.day, nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(fp[:8]+"\n"), true },
		"revoke", label, "--reason", reason, "--material", file)
}

// Daily keys under B, the birth of D and E, daily keys under D, a lost day card of B, and the end of B and of C once the day is over. GnuPG reads the
// result.
func TestTheLifeOfANewPairThroughTheCommand(t *testing.T) {
	m := mkbOn(t, neBundle(t))
	l := &leRig{m: m, c: m.k.c, pub: 101}
	c := l.c
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	toReplace(c, leRoot, "encryption: false", "encryption_generation: 1\nencryption: true")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")

	day := c.now.AddDate(0, 2, 0)
	l.npPair(day.Format(time.DateOnly))
	const due = "sign auth enc"
	l.after("the birth of D and E", due, "makes the encryption key of generation 2")
	ends := "retirement of key B: the overlap ends "
	lcStatus(l, []string{ends, "no live binding under key D yet for: sign, authenticate, encrypt", "it may not retire yet"}, "ritueel revoke B", "ritueel revoke C")

	l.dayCard(toCard, toSerial, 12345678, "d", mkbPINNew, due, "enc")
	l.encrypt(mkbPINNew, toCard, "unloaded", "nothing")
	lcStatus(l, []string{ends, "sign, authenticate and encrypt each have a live binding under key D", "it may not retire yet"}, "ritueel revoke B")

	// the day card of B is lost: B signs on its own root card
	c.now = c.now.Add(time.Minute)
	l.pub = 101
	r := lcPty(c, l.root, []lcAnswer{lcConfirm, lcSay("The PIN of the root card", rcaPIN)}, "revoke", "--card", "day", "--reason", "compromised")
	l.pub = 404
	if r.code != ExitOK {
		t.Fatalf("revoke --card: (%d, %q)", int(r.code), r.stderr)
	}
	if revoked := lcRevoked(c, "B"); len(revoked) != 2 || len(lcRevoked(c, "D")) != 0 {
		t.Errorf("revoked subkeys of B: %v", revoked)
	}

	// before the day
	if r := l.npEnd("B", "superseded"); r.code != ExitRefused || !strings.Contains(r.stderr, "that day is not over") {
		t.Fatalf("the end before the day: (%d, %q)", int(r.code), r.stderr)
	}
	// after it
	c.now = day.AddDate(0, 0, 1)
	lcStatus(l, []string{"retirement of key B: the overlap ended ", "it may retire", "ritueel revoke B --reason superseded --material FILE ends it"}, "ritueel revoke C")
	if r := l.npEnd("B", "superseded"); r.code != ExitOK || !strings.Contains(r.stderr, "ritueel revoke C --reason superseded --material FILE") {
		t.Fatalf("the end of B: (%d, %q)", int(r.code), r.stderr)
	}
	// the wanted keys of the lost card are taken out
	for _, name := range []string{"sign-b", "auth-b"} {
		if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", name+".yaml")); err != nil {
			t.Fatal(err)
		}
	}
	lcStatus(l, []string{"key C stood behind key B, which is ended, and has no work left"}, "retirement of key", "former-key-revoked", "standby-due", nothingDueLine)
	if r := l.npEnd("C", "superseded"); r.code != ExitOK {
		t.Fatalf("the end of C: (%d, %q)", int(r.code), r.stderr)
	}
	lcStatus(l, nil, "ritueel revoke", "standby-due", "standby-key-revoked")
	l.after("the end of both", "nothing", "nothing to apply")
	l.gnuPG("BC", map[string]string{"B": "", "C": "B", "D": "B", "E": "BD"})
}
