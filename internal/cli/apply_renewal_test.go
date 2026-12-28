//go:build linux

package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/verifier"
)

// A renewal through the command, in the life of the main keys: three years in a row under the first published key, the
// last one after every end has passed, then a takeover and a renewal under the second key. The root card of the
// published key signs, the day card is never opened, and GnuPG reads the result.

// renew runs the renewal that is due after months more, and holds what it shows and leaves. pin is that of the root card.
func (l *leRig) renew(step string, months int, pin string) {
	c := l.c
	t := c.t
	t.Helper()
	c.now = c.now.AddDate(0, months, 0)
	plan := l.m.k.do(nil, nil, "apply", "--plan-only")
	if plan.code != ExitOK || !strings.Contains(plan.stderr, "renews what ends soon") {
		t.Fatalf("%s: the plan: (%d, %q)", step, int(plan.code), plan.stderr)
	}
	opens, verifies := l.day.opens, l.day.verifies()
	written := toRun(c, l.day, l.root, false, pin)
	if !strings.Contains(written, "The PIN of the root card") {
		t.Errorf("%s: the terminal: %q", step, written)
	}
	if l.day.opens != opens || l.day.verifies() != verifies {
		t.Errorf("%s: the day card was opened %d times", step, l.day.opens-opens)
	}
	// the history is clean and nothing is left to plan; status may show what the passing of the years makes due besides
	c.now = c.now.Add(time.Second)
	if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("%s: check history: (%d, %q, %q)", step, int(h.code), h.stdout, h.stderr)
	}
	c.now = c.now.Add(time.Second)
	if next := l.m.k.do(nil, nil, "apply", "--plan-only"); !strings.Contains(next.stdout+next.stderr, "nothing to apply") {
		t.Errorf("%s: the next plan: (%d, %q, %q)", step, int(next.code), next.stdout, next.stderr)
	}
}

// subkeysLive holds that GnuPG calls no subkey of the published key expired at the clock of the ceremonies.
func (l *leRig) subkeysLive(step string, want int) {
	t := l.c.t
	t.Helper()
	st := toState(t, l.c.bundle)
	h := verifier.NewGPGHome(t)
	at := "--faked-system-time=" + l.c.now.UTC().Format("20060102T150405") + "!"
	key := st.Published()
	files, err := filepath.Glob(filepath.Join(l.c.bundle, filepath.FromSlash(st.SetDir), key.Fingerprint+".asc"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%s: the certificate: %v, %v", step, files, err)
	}
	if _, status, err := h.Run(key.Certificate, at, "--import"); err != nil {
		t.Fatalf("%s: import: %v: %s", step, err, status)
	}
	out, status, err := h.Run(nil, at, "--with-colons", "--list-keys", key.Fingerprint)
	if err != nil {
		t.Fatalf("%s: list: %v: %s", step, err, status)
	}
	live := 0
	for line := range strings.Lines(string(out)) {
		f := strings.Split(line, ":")
		if f[0] != "pub" && f[0] != "sub" {
			continue
		}
		if f[1] == "e" || f[1] == "r" {
			t.Errorf("%s: GnuPG: %s", step, line)
		} else if f[0] == "sub" {
			live++
		}
	}
	if live != want {
		t.Errorf("%s: GnuPG lists %d live subkeys, want %d:\n%s", step, live, want, out)
	}
}

// A plan of new subkeys that was saved before a renewal came due is not run, and the refusal says what to do.
func TestARenewalThroughTheCommandHoldsAnOlderPlanBack(t *testing.T) {
	m, k := pkNew(t)
	c := m.k.c
	// the certification of the standby, made at the birth a few minutes ago, is due nine months after it; a saved plan lives a day
	c.now = c.now.AddDate(0, 9, 0).Add(-time.Hour)
	path, digest := pkPlan(c, k)
	c.now = c.now.Add(2 * time.Hour)
	term := crTerm()
	r := crDo(c, k, term, m.root, "apply", path, "--confirm", digest, "--card-port", crPort)
	if r.code != ExitRefused || !strings.Contains(r.stderr, "a renewal is due and goes first, so this older plan is not run") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if term.asked != 0 {
		t.Errorf("%d entries: %q", term.asked, term.written)
	}
}

// A load that waits while the encryption key ends: the renewal goes first, and the load runs after it.
func TestARenewalThroughTheCommandMakesAnEndedEncryptionKeyLoadable(t *testing.T) {
	l := leNew(t)
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	toReplace(l.c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.run(false, rcaPIN, ekPass, ekPass)
	l.after("the make of the encryption key", "unloaded", "loads the encryption key on the card day")

	l.c.now = l.c.now.AddDate(0, 14, 0)
	plan := l.m.k.do(nil, nil, "apply", "--plan-only")
	if plan.code != ExitOK || !strings.Contains(plan.stderr, "renews what ends soon") {
		t.Fatalf("the plan: (%d, %q)", int(plan.code), plan.stderr)
	}
	l.c.now = l.c.now.Add(time.Second)
	toRun(l.c, l.day, l.root, false, rcaPIN)
	l.run(true, ekPass, stPass)
	if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	l.subkeysLive("after the load", 3)
}

func TestARenewalThroughTheCommandInTheLifeOfTheMainKeys(t *testing.T) {
	l := leNew(t)
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	toReplace(l.c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")

	l.renew("the first renewal, at month 9", 9, rcaPIN)
	l.gnuPG("", map[string]string{"B": "A", "C": "AB"})
	l.subkeysLive("the first renewal", 3)

	const takenOver = "sign auth enc standby former standby-due"
	l.revoke("B", 202, takenOver, "encryption_generation is 1, and the published key has no live encryption key")
	toReplace(l.c, leRoot, "encryption_generation: 1", "encryption_generation: 2")
	l.dayCard(toCard, toSerial, 12345678, "c", mkbPIN, takenOver, "enc standby former standby-due")
	l.encrypt(mkbPIN, toCard, "standby standby-due unloaded", "standby standby-due")
	l.standby(mkbPIN, "standby standby-due", "nothing")
	for _, y := range []struct {
		step   string
		months int
	}{{"a renewal under the second key", 9}, {"the next one", 10}, {"one after every end", 14}} {
		l.renew(y.step, y.months, mkbPIN)
		l.gnuPG("B", map[string]string{"B": "A", "C": "AB", "D": "AC"})
		l.subkeysLive(y.step, 3)
	}
}
