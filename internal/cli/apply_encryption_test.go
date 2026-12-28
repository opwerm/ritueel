//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The make of an encryption key and its load onto a card, through the command, on the model of a card and a scripted terminal. The names hold
// ThroughTheCommand.

const ekPass = "backup phrase of its own for the command"

// ekWorld is an adopted bundle whose root file asks for an encryption key, with one card that is set up, and the card.
func ekWorld(t *testing.T) (*acCase, *crCard) {
	t.Helper()
	c, k := stWorld(t, stFactory)
	root, err := os.ReadFile(filepath.Join(c.bundle, "want", "roots", "openpgp.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	asked := strings.Replace(string(root), "encryption: false", "encryption: true", 1)
	if asked == string(root) {
		t.Fatal("the root file of the fixture does not say encryption: false")
	}
	c.put("want/roots/openpgp.yaml", asked)
	r, _, _ := stApply(c, k, nil, stPass, stPass, "")
	if r.code != ExitOK {
		t.Fatalf("the set-up: (%d, %q)", int(r.code), r.stderr)
	}
	return c, k
}

// ekPlan makes the plan of the next run and returns its path, its digest and what it says.
func ekPlan(c *acCase, k *crCard) (path, digest, words string) {
	c.t.Helper()
	c.now = c.now.Add(time.Second)
	p := crDo(c, k, nil, nil, "--output", "json", "apply", "--plan-only")
	if p.code != ExitOK {
		c.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(c.t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string), p.stderr
}

// ekMake runs the make of the key from a saved plan.
func ekMake(c *acCase, k *crCard) {
	c.t.Helper()
	path, digest, words := ekPlan(c, k)
	if !strings.Contains(words, "encryption") {
		c.t.Fatalf("the plan of the make: %q", words)
	}
	// the name of the algorithm is our own, so its space is shown as a space
	if !strings.Contains(words, "(ECDH Curve25519)") || strings.Contains(words, `\x20`) {
		c.t.Errorf("the plan of the make shows an escape: %q", words)
	}
	term := crTerm(adNewPass, ekPass, ekPass)
	r := crDo(c, k, term, nil, "--output", "json", "apply", path, "--key-dir", c.keys, "--confirm", digest)
	if r.code != ExitOK {
		c.t.Fatalf("the make: (%d, %q)", int(r.code), r.stderr)
	}
	for _, want := range []string{"A new passphrase for the backup of the encryption key", "one of its own: not one that opens another file"} {
		if !strings.Contains(term.written, want) {
			c.t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
	if term.asked != 3 {
		c.t.Errorf("%d entries", term.asked)
	}
	if m, err := filepath.Glob(filepath.Join(c.bundle, "sealed", "encryption", "*.age")); err != nil || len(m) != 1 {
		c.t.Fatalf("the backups: %v, %v", m, err)
	}
	stNoSecret(c, r, ekPass, adNewPass)
}

func TestTheMakeAndTheLoadOfAnEncryptionKeyThroughTheCommand(t *testing.T) {
	c, k := ekWorld(t)
	ekMake(c, k)
	opened := k.opens

	// a saved plan of the load, run with no key directory
	path, digest, _ := ekPlan(c, k)
	term := crTerm(ekPass, stPass)
	r := crDo(c, k, term, nil, "--output", "json", "apply", path, "--confirm", digest, "--key-dir", "/nonexistent/keys")
	if r.code != ExitOK {
		t.Fatalf("the load: (%d, %q)", int(r.code), r.stderr)
	}
	for _, want := range []string{"Passphrase of the backup sealed/encryption/", "the one that you typed when it was made", "Passphrase of the sealed file sealed/cards/"} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
	if term.asked != 2 || k.opens != opened+1 {
		t.Errorf("%d entries, %d openings", term.asked, k.opens-opened)
	}
	obj := apObject(t, r.stdout)
	if obj["record"] == nil || obj["plan"] == nil || obj["artifacts"] != nil || obj["trust_sequence"] != nil {
		t.Errorf("the object: %v", obj)
	}
	stNoSecret(c, r, ekPass, stPass, stPIN(c, stSealed(c)[0], stPass))
	if h := c.do("check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	// nothing is due after it
	if again := c.do("apply", "--key-dir", c.keys); again.code != ExitOK || !strings.HasPrefix(again.stdout, nothingToApply) {
		t.Errorf("apply again: (%d, %q, %q)", int(again.code), again.stdout, again.stderr)
	}
}

// A direct apply of the make and of the load is confirmed by eight typed characters. The plan of the same second is removed first.
func TestADirectMakeAndLoadThroughTheCommand(t *testing.T) {
	c, k := ekWorld(t)
	direct := func(term *rcTerm, more ...string) result {
		t.Helper()
		path, digest, _ := ekPlan(c, k)
		if err := os.RemoveAll(filepath.Join(c.bundle, filepath.Dir(path))); err != nil {
			t.Fatal(err)
		}
		return crDo(c, k, term, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(digest[:8]+"\n"), true },
			append([]string{"apply"}, more...)...)
	}
	if r := direct(crTerm(adNewPass, ekPass, ekPass), "--key-dir", c.keys); r.code != ExitOK {
		t.Fatalf("the make: (%d, %q)", int(r.code), r.stderr)
	}
	if r := direct(crTerm(ekPass, stPass), "--card-port", crPort); r.code != ExitOK {
		t.Fatalf("the load: (%d, %q)", int(r.code), r.stderr)
	}
}

// Each of these ends before anything is written, asked or sent to a card.
func TestAMakeOrALoadThroughTheCommandThatWritesNothing(t *testing.T) {
	made, card := ekWorld(t)
	ekMake(made, card)
	due, other := ekWorld(t)
	noTerminal := func(e *Env) { e.Terminal = nil }
	noProgram := func(e *Env) { e.CardPorts, e.CardOpener = nil, nil }
	for name, tc := range map[string]struct {
		load bool
		edit func(e *Env)
		args []string
		code ExitCode
		word string
	}{
		"make, a passphrase descriptor": {args: []string{"--passphrase-fd", "3"}, code: ExitUsage, word: makeNoDescriptor},
		"make, no terminal":             {edit: noTerminal, code: ExitUsage, word: makeNoTerminal},
		"make, a card port":             {args: []string{"--card-port", crPort}, code: ExitUsage, word: "this apply makes no key on a card"},
		"make, --import":                {args: []string{"--import", "key.gpg"}, code: ExitUsage, word: importAlreadyAdopted},
		"load, a passphrase descriptor": {load: true, args: []string{"--passphrase-fd", "3"}, code: ExitUsage, word: loadNoDescriptor},
		"load, no terminal":             {load: true, edit: noTerminal, code: ExitUsage, word: loadNoTerminal},
		"load, --import":                {load: true, args: []string{"--import", "key.gpg"}, code: ExitUsage, word: importAlreadyAdopted},
		"load, a program with no card":  {load: true, edit: noProgram, code: ExitFailure, word: "this apply loads a key onto one"},
	} {
		t.Run(name, func(t *testing.T) {
			c, k, args := due, other, []string{"apply", "--key-dir", due.keys}
			if tc.load {
				c, k, args = made, card, []string{"apply"}
			}
			c.now = c.now.Add(time.Second)
			term := crTerm()
			before, opened := sharedMustTree(t, c.bundle), k.opens
			r := crDo(c, k, term, tc.edit, append(args, tc.args...)...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.word) {
				t.Errorf("(%d, %q), want %d with %q", int(r.code), r.stderr, int(tc.code), tc.word)
			}
			if d := sharedDifference(before, sharedMustTree(t, c.bundle)); d != "" {
				t.Errorf("the bundle changed: %s", d)
			}
			if term.asked != 0 || k.opens != opened {
				t.Errorf("%d entries, %d openings", term.asked, k.opens-opened)
			}
		})
	}
}
