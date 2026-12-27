//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/verifier"
	"ritueel.id/ritueel/internal/wanted"
)

// revoke --card through the command: the refusals, and the life of a lost day card at a pseudo-terminal, on simulated
// cards. The names hold RevokeCard.

// lcTerm is a terminal that fails the test when a secret is asked of it.
type lcTerm struct {
	noTerminal
	is bool
}

func (l lcTerm) IsTerminal() bool { return l.is }

// lcRun runs revoke on the bundle of severaltest. No secret is asked and no card is opened.
func lcRun(t *testing.T, b *severaltest.Bundle, terminal bool, hardened func(func(error)) error, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), append([]string{"--dir", b.Dir, "revoke"}, args...), Env{
		Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, StdinIsTerminal: terminal, Build: testBuild, Harden: hardened,
		Now:      func() time.Time { return severaltest.Born.AddDate(0, 1, 0) },
		Terminal: lcTerm{noTerminal{t}, terminal},
	})
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestRevokeCardRefusesAndWritesNothing(t *testing.T) {
	b := rvBundle(t)
	b.BindCard("B", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, false, severaltest.Born.Add(time.Hour))
	root := ""
	for _, k := range rvState(t, b).MainKeys {
		if k.Label == "B" {
			root = k.CardSerial
		}
	}
	before := rvSnapshot(t, b.Dir)
	swap := func(func(error)) error {
		return &harden.StepError{Step: harden.StepMemoryLock, Err: errors.New("it said no")}
	}
	day := []string{"--card", "day", "--reason", "compromised"}
	for name, tc := range map[string]struct {
		args   []string
		code   ExitCode
		words  string
		noTerm bool
		harden func(func(error)) error
	}{
		"a label and a card":     {args: append([]string{"B"}, day...), code: ExitUsage, words: revokeBoth},
		"a card and a file":      {args: append([]string{"--material", "x"}, day...), code: ExitUsage, words: revokeCardMaterial},
		"an empty card":          {args: []string{"--card=", "--reason", "compromised"}, code: ExitUsage, words: revokeCardEmpty},
		"no reason":              {args: []string{"--card", "day"}, code: ExitUsage, words: "--reason compromised or --reason superseded"},
		"another reason":         {args: []string{"--card", "day", "--reason", "lost"}, code: ExitUsage, words: "--reason compromised or --reason superseded"},
		"the card twice":         {args: append([]string{"--card", "day"}, day...), code: ExitUsage, words: "--card is given once"},
		"no terminal":            {args: day, noTerm: true, code: ExitUsage, words: revokeNoTerminal},
		"a key dir with a label": {args: []string{"B", "--key-dir", "x", "--reason", "compromised"}, code: ExitUsage, words: "--key-dir is for revoke --card"},
		"a key dir with a card of the published key": {args: append([]string{"--key-dir", t.TempDir()}, day...), code: ExitUsage, words: revokeNoKeyDir},
		"a card that nobody wrote":                   {args: []string{"--card", "other", "--reason", "compromised"}, code: ExitRefused, words: "no ceremony of the history wrote a card other"},
		"a root card":                                {args: []string{"--card", root, "--reason", "compromised"}, code: ExitRefused, words: "is a root card"},
		"a computer with swap":                       {args: day, harden: swap, code: ExitFailure, words: nothingDone},
		"no way to protect":                          {args: day, harden: nil, code: ExitFailure, words: "cannot protect its memory"},
	} {
		h := tc.harden
		if h == nil && name != "no way to protect" {
			h = hardenOK
		}
		r := lcRun(t, b, !tc.noTerm, h, tc.args...)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.words) {
			t.Errorf("%s: (%d, %q), want (%d, %q)", name, int(r.code), r.stderr, int(tc.code), tc.words)
		}
	}
	rvUnchanged(t, b, before)
}

func TestRevokeCardOfTheAdoptedKeyNeedsItsKeyDirectory(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.BindCard("A", "sign", "old", severaltest.Card{Name: "day-old", Serial: "7000002"}, false, severaltest.Born.Add(-time.Hour))
	b.Birth()
	before := rvSnapshot(t, b.Dir)
	r := lcRun(t, b, true, hardenOK, "--card", "day-old", "--reason", "compromised")
	if r.code != ExitUsage || !strings.Contains(r.stderr, revokeNeedsKeyDir) {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	rvUnchanged(t, b, before)
}

// lcAnswer is one thing that the person types at the pseudo-terminal when the question has been written. say may read
// what was written so far.
type lcAnswer struct {
	question string
	say      func(written string) string
}

func lcSay(question, line string) lcAnswer {
	return lcAnswer{question, func(string) string { return line }}
}

var lcDigest = regexp.MustCompile(`plan digest ([0-9a-f]{64})`)

// lcConfirm types the first eight characters of the digest of the plan that was shown.
var lcConfirm = lcAnswer{"press Enter:", func(written string) string {
	m := lcDigest.FindStringSubmatch(written)
	if m == nil {
		return "no-digest"
	}
	return m[1][:8]
}}

// lcPty runs the command with a pseudo-terminal as standard input and as the place where secrets are typed.
func lcPty(c *acCase, edit func(e *Env), answers []lcAnswer, args ...string) result {
	c.t.Helper()
	master, slave := adPty(c.t)
	var stdout bytes.Buffer
	stderr := &adLocked{}
	ctx, cancel := context.WithTimeout(c.t.Context(), 4*time.Minute)
	defer cancel()
	typed := make(chan struct{})
	go func() {
		defer close(typed)
		at := 0
		for _, a := range answers {
			for {
				written := stderr.String()
				if i := strings.Index(written[at:], a.question); i >= 0 {
					at += i + len(a.question)
					time.Sleep(100 * time.Millisecond)
					_, _ = master.WriteString(a.say(written) + "\n")
					break
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
	}()
	env := Env{Harden: hardenOK, Stdin: slave, StdinIsTerminal: true, Stdout: &stdout, Stderr: stderr, Build: testBuild,
		Now: func() time.Time { return c.now }}
	if edit != nil {
		edit(&env)
	}
	env, _ = guarded(c.t, env)
	code := Run(ctx, append([]string{"--dir", c.bundle}, args...), env)
	cancel()
	<-typed
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// lcGnuPG imports the certificate of the key with the label into an empty home and holds that GnuPG takes as revoked
// exactly the subkeys with the fingerprints of revoked, and every other subkey as not revoked.
func lcGnuPG(c *acCase, label string, revoked map[string]bool) {
	t := c.t
	t.Helper()
	st := toState(t, c.bundle)
	var key personalstate.MainKey
	for _, k := range st.MainKeys {
		if k.Label == label {
			key = k
		}
	}
	data, err := os.ReadFile(filepath.Join(c.bundle, filepath.FromSlash(st.SetDir), key.Fingerprint+".asc"))
	if err != nil {
		t.Fatal(err)
	}
	h := verifier.NewGPGHome(t)
	at := "--faked-system-time=" + c.now.UTC().Format("20060102T150405") + "!"
	if _, status, err := h.Run(data, at, "--import"); err != nil {
		t.Fatalf("import: %v: %s", err, status)
	}
	out, status, err := h.Run(nil, at, "--with-colons", "--with-subkey-fingerprints", "--list-keys", key.Fingerprint)
	if err != nil {
		t.Fatalf("list: %v: %s", err, status)
	}
	validity, seen := "", 0
	for line := range strings.Lines(string(out)) {
		switch f := strings.Split(strings.TrimRight(line, "\n"), ":"); f[0] {
		case "sub":
			validity = f[1]
		case "fpr":
			if validity == "" {
				continue
			}
			fp := strings.ToLower(f[9])
			if (validity == "r") != revoked[fp] {
				t.Errorf("GnuPG: the subkey %s of key %s has the validity %q, revoked %v", fp, label, validity, revoked[fp])
			}
			if revoked[fp] {
				seen++
			}
			validity = ""
		}
	}
	if seen != len(revoked) {
		t.Errorf("GnuPG lists %d of the %d revoked subkeys of key %s:\n%s", seen, len(revoked), label, out)
	}
}

// lcRevoked are the fingerprints of the revoked subkeys of the key with the label.
func lcRevoked(c *acCase, label string) map[string]bool {
	c.t.Helper()
	out := map[string]bool{}
	for _, k := range toState(c.t, c.bundle).MainKeys {
		for _, s := range k.Subkeys {
			if k.Label == label && s.Revoked {
				out[s.Fingerprint] = true
			}
		}
	}
	return out
}

// lcStatus is what status prints for a clean history.
func lcStatus(l *leRig, wants []string, not ...string) {
	t := l.c.t
	t.Helper()
	s := l.m.k.do(nil, nil, "status")
	for _, w := range wants {
		if !strings.Contains(s.stdout, w) {
			t.Errorf("status does not say %q:\n%s", w, s.stdout)
		}
	}
	for _, w := range not {
		if strings.Contains(s.stdout, w) {
			t.Errorf("status says %q:\n%s", w, s.stdout)
		}
	}
}

// The day card under the published key is lost: revoke, a new card with new names, its daily keys, the current
// encryption key on it, and then a new encryption key.
func TestRevokeCardTheLifeOfALostDayCardOfThePublishedKey(t *testing.T) {
	l := leNew(t)
	l.born()
	l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")
	c := l.c
	toReplace(c, leRoot, "encryption: false", "encryption: true\nencryption_generation: 1")
	l.after("encryption: true", "enc", "makes the encryption key of generation 1")
	l.encrypt(rcaPIN, "day", "unloaded", "nothing")

	c.now = c.now.Add(time.Minute)
	r := lcPty(c, l.root, []lcAnswer{lcConfirm, lcSay("The PIN of the root card", rcaPIN)}, "revoke", "--card", "day", "--reason", "compromised")
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	for _, want := range []string{"revokes the subkeys of the card with serial " + crSerial, "the encryption subkey is not revoked",
		"touch 1 of 2: touch the root card", "touch 2 of 2", "publish the changed certificate", "make the new card with new delegations"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("revoke does not say %q:\n%s", want, r.stderr)
		}
	}
	if strings.Contains(r.stdout+r.stderr, rcaPIN) {
		t.Error("the PIN is in the output")
	}
	l.after("the revocation", "sign auth", "nothing to apply")
	lcStatus(l, []string{"card with serial " + crSerial + ": its subkeys are revoked", "raise encryption_generation",
		"the card file day still has its serial", "these delegations still name it, and nothing is made for them: auth-b, sign-b"},
		"card day, serial")
	revoked := lcRevoked(c, "B")
	if len(revoked) != 2 {
		t.Fatalf("revoked subkeys of B: %v", revoked)
	}
	lcGnuPG(c, "B", revoked)

	// nothing more to revoke, no set-up, and no key for a new delegation that names the lost card
	c.now = c.now.Add(time.Second)
	if again := lcPty(c, l.root, nil, "revoke", "--card", "day", "--reason", "compromised"); again.code != ExitRefused || !strings.Contains(again.stderr, "no subkey of the card") {
		t.Errorf("a second revocation: (%d, %q)", int(again.code), again.stderr)
	}
	c.put("want/cards/day.yaml", "version: 1\nserial: \""+crSerial+"\"\nkind: day-to-day\napplications: [openpgp]\nadmin_pin_generation: 2\n")
	l.after("a higher generation of the lost card", "sign auth", "nothing to apply")
	if p := l.m.k.do(nil, nil, "apply", "--plan-only"); strings.Count(p.stdout+p.stderr, "was revoked with its card") != 2 || strings.Contains(p.stdout+p.stderr, "of this delegation; its renewal") {
		t.Errorf("the words about the old delegations: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
	// sign-x takes the place of sign-b for a moment: a card takes one delegation of a capability
	signB := filepath.Join(c.bundle, "want", "delegations", "sign-b.yaml")
	kept, err := os.ReadFile(signB)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(signB); err != nil {
		t.Fatal(err)
	}
	toDelegation(c, "sign-x", "sign", "day")
	if p := l.m.k.do(nil, nil, "apply", "--plan-only"); p.code != ExitRefused || !strings.Contains(p.stderr, "whose subkeys were revoked") || !strings.Contains(p.stderr, "make a new card file") {
		t.Errorf("a new delegation for the lost card: (%d, %q)", int(p.code), p.stderr)
	}
	if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", "sign-x.yaml")); err != nil {
		t.Fatal(err)
	}
	c.put("want/delegations/sign-b.yaml", string(kept))

	// the new card
	c.put("want/cards/"+toCard+".yaml", "version: 1\nserial: \""+toSerial+"\"\nkind: day-to-day\napplications: [openpgp]\n")
	toDelegation(c, "sign-n", "sign", toCard)
	toDelegation(c, "auth-n", "authenticate", toCard)
	c.now = c.now.Add(time.Minute)
	l.day = crNewCard(t, c.now, openpgpcardtest.Options{Serial: toSerial, AdminPIN: stFactory})
	l.day.number = 12345678
	l.after("the files of the new card", "sign auth", "sets up the card "+toCard)
	l.run(true, stPass, stPass, "")
	l.after("the set-up of the new card", "sign auth unloaded", "adds 2 subkeys to the published key B")
	c.now = c.now.Add(time.Minute)
	l.day.maker = useMadeUpMaker(t, c.now)
	l.run(true, rcaPIN, stPass, crUserPIN)
	l.after("the daily keys on the new card", "unloaded", "loads the encryption key on the card "+toCard)
	l.run(true, ekPass, stPass)
	// the lost card holds the current key still, so status does not say that nothing is due
	l.after("the load of the current key", "", "nothing to apply")

	for _, name := range []string{"sign-b", "auth-b"} {
		if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", name+".yaml")); err != nil {
			t.Fatal(err)
		}
	}
	toReplace(c, leRoot, "encryption_generation: 1", "encryption_generation: 2")
	l.after("generation 2", "", "makes the encryption key of generation 2")
	l.run(false, rcaPIN, ekPass, ekPass)
	l.after("the new encryption key", "unloaded", "loads the encryption key on the card "+toCard)
	l.run(true, ekPass, stPass)
	l.after("the load of the new key", "nothing", "nothing to apply")
	lcStatus(l, []string{"card with serial " + crSerial + ": its subkeys are revoked"}, "raise encryption_generation", "these delegations")
	lcGnuPG(c, "B", revoked)
}

// An old card of the adopted key is lost during the overlap: the adopted key revokes, with its key directory.
func TestRevokeCardTheLifeOfALostCardOfTheAdoptedKey(t *testing.T) {
	c, k := crWorld(t, openpgpcardtest.Options{})
	path, digest := crPlan(c, k)
	if r := crDo(c, k, crTerm(crUserPIN), nil, "apply", path, "--key-dir", c.keys, "--confirm", digest, "--passphrase-fd", adPipe(t, adNewPass)); r.code != ExitOK {
		t.Fatalf("the binding under the adopted key: (%d, %q)", int(r.code), r.stderr)
	}
	t.Cleanup(wanted.SetCardBornKeys(true))
	m := mkbOn(t, rcaOn(t, c, rootcardtest.Options{}))
	if r := m.run(m.straight(), nil, m.flags()...); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q)", int(r.code), r.stderr)
	}
	c.now = c.now.Add(time.Minute)
	if r := lcPty(c, nil, nil, "revoke", "--card", "day", "--reason", "compromised"); r.code != ExitUsage || !strings.Contains(r.stderr, revokeNeedsKeyDir) {
		t.Errorf("with no key directory: (%d, %q)", int(r.code), r.stderr)
	}
	r := lcPty(c, nil, []lcAnswer{lcConfirm, lcSay("Passphrase of the key file", adNewPass)},
		"revoke", "--card", crSerial, "--reason", "superseded", "--key-dir", c.keys)
	if r.code != ExitOK {
		t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
	}
	for _, want := range []string{"signs with its key file", "for a card that is lost or stolen, use compromised"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("revoke does not say %q:\n%s", want, r.stderr)
		}
	}
	if strings.Contains(r.stdout+r.stderr, adNewPass) {
		t.Error("the passphrase is in the output")
	}
	m.k.c.now = c.now.Add(time.Second)
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if s := m.k.do(nil, nil, "status"); !strings.Contains(s.stdout, "card with serial "+crSerial+": its subkeys are revoked") {
		t.Errorf("status:\n%s", s.stdout)
	}
	revoked := lcRevoked(c, "A")
	if len(revoked) != 1 {
		t.Fatalf("revoked subkeys of A: %v", revoked)
	}
	lcGnuPG(c, "A", revoked)
}
