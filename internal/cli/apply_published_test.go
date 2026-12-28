//go:build linux

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// An apply that the published key on a root card signs, through the command: the birth of the main keys, the set-up of a
// day card and a run with one birth, on simulated cards and a scripted terminal. The names hold PublishedKeyThroughTheCommand.

// pkNew is a bundle whose main keys were born and whose day card is set up through the command, with one delegation due.
func pkNew(t *testing.T) (*mkbRig, *crCard) {
	t.Helper()
	m := mkbNew(t)
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	c := m.k.c
	c.now = c.now.Add(time.Minute)
	stCardFile(c, "")
	k := crNewCard(t, c.now, openpgpcardtest.Options{AdminPIN: stFactory})
	if r, _, _ := stApply(c, k, nil, stPass, stPass, ""); r.code != ExitOK {
		t.Fatalf("the set-up: (%d, %q)", int(r.code), r.stderr)
	}
	c.now = c.now.Add(time.Minute)
	k.maker = useMadeUpMaker(t, c.now)
	k.sealed = stPIN(c, stSealedOf(c, "day"), stPass)
	k.pin = k.sealed
	c.put("want/delegations/daily.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day\ntouch: on\n")
	return m, k
}

// stSealedOf is the sealed file of the day card with the name.
func stSealedOf(c *acCase, card string) string {
	c.t.Helper()
	for _, path := range stSealed(c) {
		if strings.HasPrefix(path, "sealed/cards/"+card+"-") {
			return path
		}
	}
	c.t.Fatalf("no sealed file of the card %s", card)
	return ""
}

// root opens the simulated root card of the published key.
func (m *mkbRig) root(e *Env) {
	e.RootSignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
		o := m.cards[101].Options(rootcard.JobSign)
		o.Serial, o.Row = serial, row
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return nil, err
		}
		m.k.c.t.Cleanup(func() { _ = card.Close() })
		return card, nil
	}
}

// pkPlan makes the plan, with no --key-dir.
func pkPlan(c *acCase, k *crCard) (path, digest string) {
	c.t.Helper()
	p := crDo(c, k, nil, nil, "--output", "json", "apply", "--plan-only")
	if p.code != ExitOK {
		c.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(c.t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

func TestAnApplyUnderThePublishedKeyThroughTheCommandRuns(t *testing.T) {
	m, k := pkNew(t)
	c := m.k.c
	path, digest := pkPlan(c, k)
	term := crTerm(rcaPIN, stPass, crUserPIN)
	r := crDo(c, k, term, m.root, "apply", path, "--confirm", digest, "--card-port", crPort)
	if r.code != ExitOK {
		t.Fatalf("the run: (%d, %q, %q)", int(r.code), r.stderr, term.written)
	}
	if term.asked != 3 {
		t.Errorf("%d entries at the terminal: %q", term.asked, term.written)
	}
	at := 0
	for _, want := range []string{"The PIN of the root card root-a, serial 101", "Passphrase of the sealed file sealed/cards/day-", "PIN"} {
		i := strings.Index(term.written[at:], want)
		if i < 0 {
			t.Fatalf("the terminal does not ask for %q in this order: %q", want, term.written)
		}
		at += i + len(want)
	}
	at = 0
	for _, want := range []string{"next is the day card day: first the passphrase of its sealed file, then its user PIN", "touch the day card day now", "touch 1 of 1: touch the root card root-a",
		"is recorded", "the certificate of the old key A did not change", "compare the result with the plan on a second device"} {
		i := strings.Index(r.stderr[at:], want)
		if i < 0 {
			t.Fatalf("standard error does not say %q in this order: %q", want, r.stderr)
		}
		at += i + len(want)
	}
	for _, secret := range []string{rcaPIN, stPass, crUserPIN, k.pin} {
		if strings.Contains(r.stdout+r.stderr+term.written, secret) {
			t.Error("a secret is shown")
		}
	}
	for _, args := range [][]string{{"check", "history"}, {"status"}} {
		if h := m.k.do(nil, nil, args...); h.code != ExitOK {
			t.Errorf("%v: (%d, %q, %q)", args, int(h.code), h.stdout, h.stderr)
		}
	}
}

// The make of an encryption key through the command: the PIN of the root card and the passphrase of the backup twice, with no card of the day and no
// key directory.
func TestAnEncryptionKeyUnderThePublishedKeyThroughTheCommandIsMade(t *testing.T) {
	m, k := pkNew(t)
	c := m.k.c
	if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", "daily.yaml")); err != nil {
		t.Fatal(err)
	}
	root, err := os.ReadFile(filepath.Join(c.bundle, "want", "roots", "openpgp.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	asked := strings.Replace(string(root), "encryption: false", "encryption: true\nencryption_generation: 1", 1)
	if asked == string(root) {
		t.Fatalf("the root file does not say encryption: false: %s", root)
	}
	c.put("want/roots/openpgp.yaml", asked)
	c.now = c.now.Add(time.Second)
	path, digest := pkPlan(c, k)
	opens := k.opens
	descriptor := crDo(c, k, nil, m.root, "apply", path, "--confirm", digest, "--passphrase-fd", "3")
	if descriptor.code != ExitUsage || !strings.Contains(descriptor.stderr, "leave --passphrase-fd out") {
		t.Errorf("a descriptor: (%d, %q)", int(descriptor.code), descriptor.stderr)
	}
	term := crTerm(rcaPIN, ekPass, ekPass)
	r := crDo(c, k, term, m.root, "apply", path, "--confirm", digest)
	if r.code != ExitOK {
		t.Fatalf("the make: (%d, %q, %q)", int(r.code), r.stderr, term.written)
	}
	if term.asked != 3 || k.opens != opens {
		t.Errorf("%d entries, the day card opened %d times: %q", term.asked, k.opens-opens, term.written)
	}
	for _, secret := range []string{rcaPIN, ekPass} {
		if strings.Contains(r.stdout+r.stderr+term.written, secret) {
			t.Error("a secret is shown")
		}
	}
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// A subkey that would outlast the published key needs its extension: the apply is refused before anything is asked. By then the certification of the
// standby has ended, so a renewal goes first, and the new subkey is what the apply after it does.
func TestAnExtensionOfThePublishedKeyThroughTheCommandIsRefused(t *testing.T) {
	m, k := pkNew(t)
	c := m.k.c
	c.now = time.Date(2029, 1, 1, 10, 0, 0, 0, time.UTC)
	toRun(c, k, m.root, false, rcaPIN)
	c.now = c.now.Add(time.Second)
	path, digest := pkPlan(c, k)
	verifies, opens := k.verifies(), k.opens
	term := crTerm()
	r := crDo(c, k, term, m.root, "apply", path, "--confirm", digest, "--card-port", crPort)
	if r.code != ExitRefused || !strings.Contains(r.stderr, "does not write that extension") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if term.asked != 0 || term.written != "" || k.verifies() != verifies || k.opens != opens {
		t.Errorf("%d entries, %q, the day card was used %d times", term.asked, term.written, k.opens-opens)
	}
}

// What the run under the published key refuses before a PIN reaches a card, and the words of a choice of the port.
func TestTheRefusalsOfAnApplyUnderThePublishedKeyThroughTheCommand(t *testing.T) {
	m, k := pkNew(t)
	c := m.k.c
	path, digest := pkPlan(c, k)
	verifies, opens := k.verifies(), k.opens
	refused := func(name string, r result, words string) {
		t.Helper()
		if r.code != ExitUsage || !strings.Contains(r.stderr, words) {
			t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
		}
		if k.verifies() != verifies || k.opens != opens {
			t.Errorf("%s: the day card was used", name)
		}
	}
	run := []string{"apply", path, "--confirm", digest}
	term := crTerm()
	refused("a descriptor", crDo(c, k, term, m.root, append(slices.Clone(run), "--passphrase-fd", adPipe(t, adNewPass))...), rootSignNoDescriptor)
	refused("no terminal", crDo(c, k, nil, m.root, run...), rootSignNoTerminal)
	if term.asked != 0 {
		t.Errorf("%d entries at the terminal", term.asked)
	}
	// both cards are plugged in and no port is named: the root card is proven, and the port asked for is that of the day card
	k.ports = []string{crPort, "3-1"}
	refused("two cards", crDo(c, k, crTerm(rcaPIN), m.root, run...), "the port is that of the day card, and the root card is found by its serial number")
}
