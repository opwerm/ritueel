//go:build linux

package cli

import (
	"fmt"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/owners"
)

// `ritueel keys renew` from start to end: for keys that `ritueel keys make gpg` made, with the commands of "Same as" on a copy,
// and for the root of a company that `ritueel apply` made.

func TestKeysRenewFromStartToEnd(t *testing.T) {
	m := mgMade(t)
	m.mu.Lock()
	m.now = m.now.AddDate(0, 10, 0)
	m.mu.Unlock()
	mgChange(t, m, "keys", "renew")

	// nothing is due after that
	r, _ := mgGoal(t, m, nil, "keys", "renew")
	if r.code == ExitOK || !strings.Contains(r.stdout+r.stderr, "Nothing is due yet. ritueel renews from ") {
		t.Errorf("(%d)\n%s\n%s", int(r.code), r.stdout, r.stderr)
	}
}

// A root that the goal `keys make root` made is renewed by the goal `keys renew`, and the last words speak of the root.
func TestKeysRenewRenewsARootThatKeysMakeRootMade(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if r, _, _ := mgMakeRoot(t, m, nil); r.code != ExitOK {
		t.Fatalf("the root: (%d)\n%s", int(r.code), r.stderr)
	}
	m.mu.Lock()
	m.now = m.now.AddDate(0, 10, 0)
	m.mu.Unlock()
	before := len(mgHistory(t, m.bundle()))
	r, _ := mgGoal(t, m, nil, "keys", "renew")
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK || len(mgHistory(t, m.bundle())) != before+1 {
		t.Fatalf("(%d), %d ceremonies, %d before", int(r.code), len(mgHistory(t, m.bundle())), before)
	}
	for _, want := range []string{"After this your root is valid until ", "With a real root you would now publish its new files yourself."} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("not said: %s", want)
		}
	}
	for _, not := range []string{"keys publish", "A new card needs a PIN"} {
		if strings.Contains(r.stderr+r.stdout, not) {
			t.Errorf("said at the renewal of a root: %s", not)
		}
	}
}

func TestKeysRenewRenewsACompanyRoot(t *testing.T) {
	k := coNewOf(t, "rehearsal") // the goals take test cards only
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	born := k.m.k.c.now

	// the same cards in the computer of the goal, and the folder of the company in the list of owners
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	m.roots, m.mg, m.cardPIN = k.m.cards, k.m.mg, rcaPIN
	m.now = born.AddDate(0, 10, 0)
	store, err := owners.New(m.home)
	if err != nil {
		t.Fatal(err)
	}
	list := &owners.List{}
	owner, err := list.AddOwner("Company TEST ONLY")
	if err != nil {
		t.Fatal(err)
	}
	if err := list.AddBundle(owner.Name, k.dir); err != nil {
		t.Fatal(err)
	}
	for serial, name := range map[uint32]string{101: "root-a", 202: "root-b"} {
		if err := list.SetCard(fmt.Sprint(serial), name, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(list); err != nil {
		t.Fatal(err)
	}

	before := len(mgHistory(t, k.dir))
	m.plug(101, true) // the card of the year signs
	r, _ := mgGoal(t, m, nil, "keys", "renew")
	t.Logf("standard error:\n%s\nstandard output:\n%s", r.stderr, r.stdout)
	if r.code != ExitOK || len(mgHistory(t, k.dir)) != before+1 {
		t.Fatalf("(%d), %d ceremonies, %d before", int(r.code), len(mgHistory(t, k.dir)), before)
	}
	until := born.AddDate(3, 9, 0).Format("2006") // three years from the day of the renewal
	if !strings.Contains(r.stderr, "your root is valid until ") || !strings.Contains(r.stderr, until) {
		t.Errorf("the new end is not said, want a year %s", until)
	}
	for _, want := range []string{"Put root-a back in its place, away from root-b.", "With a real root you would now publish its new files yourself."} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("not said: %s", want)
		}
	}
	if strings.Contains(r.stderr, "keys publish") {
		t.Error("a company's root is not published as a GPG key is")
	}
	if len(mgSameLines(r.stdout)) != 1 {
		t.Errorf("the command of \"Same as\": %q", mgSameLines(r.stdout))
	}
}
