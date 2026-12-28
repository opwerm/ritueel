//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// New subkeys under a published key that they would outlive, through the command: the same ceremony extends the key
// first, to 36 months after it, with one more touch of the root card (record 0008 rule 30).

// crOptions is a new day card from the factory.
func crOptions(serial string) openpgpcardtest.Options {
	return openpgpcardtest.Options{Serial: serial, AdminPIN: stFactory}
}

// extended holds that the published key with the label now ends on the whole day 36 months after about the clock of the
// ceremonies.
func (l *leRig) extended(step, label string) {
	t := l.c.t
	t.Helper()
	p := toState(t, l.c.bundle).Published()
	want := l.c.now.AddDate(0, 36, 0).Truncate(24 * time.Hour)
	if p.Label != label || !p.HasEnd || !p.End.Equal(want) {
		t.Errorf("%s: key %s ends %s, want key %s ending %s", step, p.Label, p.End, label, want)
	}
}

// A day card is lost in month 24, after two renewals: the new day card gets its keys at once, and they outlive the end
// that the published key had.
func TestANewSubkeyExtendsTheKeyForTheNewCardOfALostOne(t *testing.T) {
	l := leNew(t)
	l.born()
	born := toState(t, l.c.bundle).Published().End
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	c := l.c
	toReplace(c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")
	l.renew("month 11", 11, rcaPIN)
	l.renew("month 22", 11, rcaPIN)
	if end := toState(t, c.bundle).Published().End; !end.Equal(born) {
		t.Fatalf("a renewal moved the end of the key from %s to %s; the test needs it where it was", born, end)
	}

	c.now = c.now.AddDate(0, 2, 0)
	r := lcPty(c, l.root, []lcAnswer{lcConfirm, lcSay("The PIN of the root card", rcaPIN)}, "revoke", "--card", "day", "--reason", "compromised")
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	revoked := lcRevoked(c, "B")
	c.put("want/cards/"+toCard+".yaml", "version: 1\nserial: \""+toSerial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	toDelegation(c, "sign-n", "sign", toCard)
	toDelegation(c, "auth-n", "authenticate", toCard)
	c.now = c.now.Add(time.Minute)
	l.day = crNewCard(t, c.now, crOptions(toSerial))
	l.day.number = 12345678
	l.after("the files of the new card", "sign auth", "sets up the card "+toCard)
	l.run(true, stPass, stPass, "")
	l.after("the set-up of the new card", "sign auth unloaded", "adds 2 subkeys to the published key B")

	c.now = c.now.Add(time.Minute)
	l.day.maker = useMadeUpMaker(t, c.now)
	plan := l.m.k.do(nil, nil, "apply", "--plan-only")
	for _, words := range []string{"the key ends " + born.Format(time.RFC3339) + ", which is before its new subkeys end: this ceremony extends the key first, and it then ends ",
		"the first touch on the root card signs the key itself again", "3 touches on root card"} {
		if !strings.Contains(plan.stderr, words) {
			t.Errorf("the plan does not say %q:\n%s", words, plan.stderr)
		}
	}
	c.now = c.now.Add(time.Second)
	written := toRun(c, l.day, l.root, true, rcaPIN, stPass, crUserPIN)
	if !strings.Contains(written, "The PIN of the root card") {
		t.Errorf("the terminal: %q", written)
	}
	l.extended("the daily keys on the new card", "B")
	l.after("the daily keys on the new card", "unloaded", "loads the encryption key on the card "+toCard)
	l.run(true, ekPass, stPass)
	l.after("the load of the current key", "", "nothing to apply")
	lcGnuPG(c, "B", revoked)
}

// The standby takes over in month 25. It was never extended and has no subkeys, so no renewal is due: the first daily
// keys under it extend it.
func TestANewSubkeyExtendsTheFormerStandbyAfterATakeover(t *testing.T) {
	l := leNew(t)
	l.born()
	born := toState(t, l.c.bundle).Published().End
	l.c.now = l.c.now.AddDate(0, 25, 0)
	l.day = crNewCard(t, l.c.now, crOptions(""))
	const takenOver = "sign auth enc standby former standby-due"
	l.revoke("B", 202, takenOver, "nothing to apply")
	before := toState(t, l.c.bundle).Published()
	if before.Label != "C" || !before.End.Equal(born) {
		t.Fatalf("the standby: %s ends %s", before.Label, before.End)
	}
	l.dayCard(toCard, toSerial, 12345678, "c", mkbPIN, takenOver, "enc standby former standby-due")
	l.extended("the daily keys under the second key", "C")
	l.subkeysLive("the daily keys under the second key", 2)
}

// An encryption key under a published key that would end before it, in month 24, and under one that has ended, in
// month 37: the make extends the key first.
func TestANewEncryptionKeyExtendsTheKeyInMonth24(t *testing.T) {
	leExtendsForEncryption(t, 24, "ends")
}

func TestANewEncryptionKeyExtendsTheKeyThatHasEnded(t *testing.T) {
	leExtendsForEncryption(t, 37, "ended")
}

func leExtendsForEncryption(t *testing.T, months int, verb string) {
	t.Helper()
	l := leNew(t)
	l.born()
	born := toState(t, l.c.bundle).Published().End
	c := l.c
	c.now = c.now.AddDate(0, months, 0)
	l.day = crNewCard(t, c.now, crOptions(""))
	toReplace(c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	plan := l.m.k.do(nil, nil, "apply", "--plan-only")
	if strings.Contains(plan.stderr, "renews what ends soon") {
		// a renewal that is due goes first
		c.now = c.now.Add(time.Second)
		toRun(c, l.day, l.root, false, rcaPIN)
		c.now = c.now.Add(time.Second)
		plan = l.m.k.do(nil, nil, "apply", "--plan-only")
	}
	for _, words := range []string{" " + verb + " " + born.Format(time.RFC3339) + ", which is before that: this ceremony extends the key first",
		"the first touch on the root card signs the key itself again", "2 touches on root card"} {
		if !strings.Contains(plan.stderr, words) {
			t.Errorf("the plan does not say %q:\n%s", words, plan.stderr)
		}
	}
	c.now = c.now.Add(time.Second)
	toRun(c, l.day, l.root, false, rcaPIN, ekPass, ekPass)
	l.extended("the make of the encryption key", "B")
	c.now = c.now.Add(time.Second)
	if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	l.subkeysLive("the make of the encryption key", 1)
}
