//go:build linux

package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// revoke --lost and --unused through the command: the refusals, and the end of named keys at a pseudo-terminal, on simulated
// cards. The names hold RevokeKeys.

func TestRevokeKeysRefusesAndWritesNothing(t *testing.T) {
	b := rvBundle(t)
	card := severaltest.Card{Name: "day", Serial: "7000001"}
	key := b.BindCard("B", "sign", "daily", card, false, severaltest.Born.Add(time.Hour))
	ended := b.BindCard("B", "authenticate", "ssh", card, false, severaltest.Born.Add(2*time.Hour))
	b.Revoke("B", severaltest.Born.Add(3*time.Hour), ended)
	before := rvSnapshot(t, b.Dir)
	swap := func(func(error)) error {
		return &harden.StepError{Step: harden.StepMemoryLock, Err: errors.New("it said no")}
	}
	lost := []string{"--lost", key}
	mine, found := rkFound(t, b, "B")
	junk := rvFile(t, []byte("no key"))
	long := rvFile(t, make([]byte, openpgp.MaxServedBytes+10))
	add := []string{"--mine", mine, "--found", found}
	for name, tc := range map[string]struct {
		args   []string
		code   ExitCode
		words  string
		noTerm bool
		harden func(func(error)) error
	}{
		"a main key too":           {args: append([]string{"B"}, lost...), code: ExitUsage, words: revokeKeysAlone},
		"a card too":               {args: append([]string{"--card", "day"}, lost...), code: ExitUsage, words: revokeKeysAlone},
		"a reason too":             {args: append([]string{"--reason", "compromised"}, lost...), code: ExitUsage, words: revokeKeysAlone},
		"a file too":               {args: append([]string{"--material", "x"}, lost...), code: ExitUsage, words: revokeKeysAlone},
		"a removal too":            {args: append([]string{"--removal", "x"}, lost...), code: ExitUsage, words: revokeKeysAlone},
		"no fingerprint":           {args: []string{"--unused", "day"}, code: ExitUsage, words: "--unused needs the fingerprint of a key, 40 hexadecimal digits"},
		"an empty fingerprint":     {args: []string{"--lost="}, code: ExitUsage, words: "--lost needs the fingerprint"},
		"two answers":              {args: append([]string{"--unused", strings.ToUpper(key)}, lost...), code: ExitUsage, words: revokeKeysTwice},
		"no terminal":              {args: lost, noTerm: true, code: ExitUsage, words: revokeKeysNoTerminal},
		"a needless key directory": {args: append([]string{"--key-dir", t.TempDir()}, lost...), code: ExitUsage, words: revokeKeysNoKeyDir},
		"a key that ended":         {args: []string{"--lost", ended}, code: ExitRefused, words: "has ended already"},
		"a key of nobody":          {args: []string{"--lost", strings.Repeat("0", 40)}, code: ExitRefused, words: "no main key of the bundle has a day-to-day key"},
		"a main key":               {args: []string{"--lost", b.Fingerprint("B")}, code: ExitRefused, words: "a main key is not one of them"},
		"a computer with swap":     {args: lost, harden: swap, code: ExitFailure, words: nothingDone},

		"to add, a main key too":      {args: append([]string{"B"}, add...), code: ExitUsage, words: revokeKeysAlone},
		"to add, no file":             {args: []string{"--mine", mine}, code: ExitUsage, words: revokeMineFound},
		"to add, an empty name":       {args: []string{"--mine", mine, "--found="}, code: ExitUsage, words: revokeMineFound},
		"to add, no key":              {args: []string{"--found", found}, code: ExitUsage, words: revokeMineFound},
		"to add, two files":           {args: append([]string{"--found", junk}, add...), code: ExitUsage, words: "--found is given once"},
		"to add, no fingerprint":      {args: []string{"--mine", "day", "--found", found}, code: ExitUsage, words: "--mine needs the fingerprint"},
		"to add, no terminal":         {args: add, noTerm: true, code: ExitUsage, words: revokeKeysNoTerminal},
		"to add, a key directory":     {args: append([]string{"--key-dir", t.TempDir()}, add...), code: ExitUsage, words: revokeKeysNoSigning},
		"to add, a file that is gone": {args: []string{"--mine", mine, "--found", found + ".gone"}, code: ExitRefused, words: "nothing was written"},
		"to add, a folder":            {args: []string{"--mine", mine, "--found", t.TempDir()}, code: ExitRefused, words: revokeFoundUnread},
		"to add, a file of no keys":   {args: []string{"--mine", mine, "--found", junk}, code: ExitRefused, words: "the file of found keys cannot be read"},
		"to add, a file too long":     {args: []string{"--mine", mine, "--found", long}, code: ExitRefused, words: "the file of found keys cannot be read"},
		"to add, a key of my copy":    {args: []string{"--mine", key, "--found", found}, code: ExitRefused, words: "in your own copy already"},
		"to add, another key":         {args: []string{"--mine", strings.Repeat("0", 40), "--found", found}, code: ExitRefused, words: "nothing says that it is yours"},
	} {
		h := tc.harden
		if h == nil {
			h = hardenOK
		}
		r := lcRun(t, b, !tc.noTerm, h, tc.args...)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.words) {
			t.Errorf("%s: (%d, %q), want (%d, %q)", name, int(r.code), r.stderr, int(tc.code), tc.words)
		}
	}
	rvUnchanged(t, b, before)
}

// rkFound makes a key under the main key with the label that the bundle lacks, and the file that keys publish saves for it.
func rkFound(t *testing.T, b *severaltest.Bundle, label string) (fingerprint, file string) {
	t.Helper()
	b.AddSubkey(label, severaltest.Born.Add(4*time.Hour)) // in the memory of the bundle, and in no file of it
	served, err := openpgp.ReadPublicCopy(b.Certificate(label))
	if err != nil {
		t.Fatal(err)
	}
	fingerprint = served.Subkeys[len(served.Subkeys)-1].Fingerprint
	block, err := openpgp.FoundSubkeysBlock([]*openpgp.ServedKey{served}, []string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint, rvFile(t, block)
}

func TestRevokeKeysOfTheAdoptedKeyNeedsItsKeyDirectory(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	old := b.BindCard("A", "sign", "old", severaltest.Card{Name: "day-old", Serial: "7000002"}, false, severaltest.Born.Add(-time.Hour))
	b.Birth()
	born := b.BindCard("B", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, false, severaltest.Born.Add(time.Hour))
	before := rvSnapshot(t, b.Dir)
	if r := lcRun(t, b, true, hardenOK, "--unused", old); r.code != ExitUsage || !strings.Contains(r.stderr, revokeKeysNeedKeyDir) {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if r := lcRun(t, b, true, hardenOK, "--unused", old, "--lost", born); r.code != ExitRefused || !strings.Contains(r.stderr, "one run changes the keys of one main key") {
		t.Errorf("keys of two main keys: (%d, %q)", int(r.code), r.stderr)
	}
	rvUnchanged(t, b, before)
}

// rkKey is a live subkey of the main key with the label that may do what.
func rkKey(c *acCase, label, what string) string {
	c.t.Helper()
	for _, k := range toState(c.t, c.bundle).MainKeys {
		for _, s := range k.Subkeys {
			if k.Label == label && !s.Revoked && slices.Contains(s.Capabilities, what) {
				return s.Fingerprint
			}
		}
	}
	c.t.Fatalf("the key %s has no key to %s", label, what)
	return ""
}

// A key on the day card that is not used any more and a lost encryption key, in one plan. The next apply names the number for a
// new encryption key and makes no ended key again.
func TestRevokeKeysTheLifeOfAPublishedKeyThatEndsTwoKeys(t *testing.T) {
	l := leNew(t)
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	c := l.c
	toReplace(c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")

	c.now = c.now.Add(time.Minute)
	sign, enc := rkKey(c, "B", "sign"), rkKey(c, "B", "encrypt")
	r := lcPty(c, l.root, []lcAnswer{lcConfirm, lcSay("The PIN of the root card", rcaPIN)}, "revoke", "--unused", strings.ToUpper(sign), "--lost", enc)
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	for _, want := range []string{"ends 2 day-to-day keys of the main key B", "still opens the old mail", "touch 2 of 2", "want/delegations/sign-b.yaml",
		"has no valid key to sign with", "write a higher encryption_generation", "publish the changed certificate"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("revoke does not say %q:\n%s", want, r.stderr)
		}
	}
	if strings.Contains(r.stdout+r.stderr, rcaPIN) {
		t.Error("the PIN is in the output")
	}
	if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	lcStatus(l, []string{"card with serial " + crSerial + ": a subkey of it is revoked, another one is still valid"}, "its subkeys are revoked", "which is not revoked")
	revoked := lcRevoked(c, "B")
	if len(revoked) != 2 || !revoked[sign] || !revoked[enc] {
		t.Fatalf("revoked subkeys of B: %v", revoked)
	}
	lcGnuPG(c, "B", revoked)

	c.now = c.now.Add(time.Minute)
	if p := l.m.k.do(nil, nil, "apply", "--plan-only"); p.code != ExitFailure || !strings.Contains(p.stderr, "write 2") {
		t.Errorf("apply after the end of the encryption key: (%d, %q)", int(p.code), p.stderr)
	}
	toReplace(c, leRoot, "encryption_generation: 1", "encryption_generation: 2")
	if p := l.m.k.do(nil, nil, "apply", "--plan-only"); p.code != ExitOK || !strings.Contains(p.stdout+p.stderr, "makes the encryption key of generation 2") {
		t.Errorf("the plan of the new encryption key: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
}

// The key that the person brought along ends a key that came with it, which no card file and no delegation names.
func TestRevokeKeysTheLifeOfAnOldKeyThatCameAlong(t *testing.T) {
	c, _ := crWorld(t, openpgpcardtest.Options{})
	m := mkbOn(t, rcaOn(t, c, rootcardtest.Options{}))
	old := rkKey(c, "A", "sign")
	c.now = c.now.Add(time.Minute)
	if r := lcPty(c, nil, nil, "revoke", "--unused", old, "--key-dir", c.keys); r.code != ExitRefused || !strings.Contains(r.stderr, "no key that was born on a card") {
		t.Errorf("before the birth: (%d, %q)", int(r.code), r.stderr)
	}
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	c.now = c.now.Add(time.Minute)
	r := lcPty(c, nil, []lcAnswer{lcConfirm, lcSay("Passphrase of the key file", adNewPass)}, "revoke", "--unused", old, "--key-dir", c.keys)
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	if !strings.Contains(r.stderr, "that you brought along signs with its key file") || strings.Contains(r.stdout+r.stderr, adNewPass) {
		t.Errorf("the output:\n%s", r.stderr)
	}
	m.k.c.now = c.now.Add(time.Second)
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	revoked := lcRevoked(c, "A")
	if len(revoked) != 1 || !revoked[old] {
		t.Fatalf("revoked subkeys of A: %v", revoked)
	}
	lcGnuPG(c, "A", revoked)
}
