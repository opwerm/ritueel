//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// The set-up of a card through the command, on the model of a card and a scripted terminal. The names hold SetUpThroughTheCommand.

const (
	stPass    = "sealed file phrase for the command"
	stOther   = "another phrase that opens nothing here"
	stHandPIN = "hand-set-admin-pin"
	stFactory = openpgpcardtest.FactoryAdminPIN
)

// stWorld is an adopted bundle with one card that is to be set up, and the card, whose Admin PIN is admin.
func stWorld(t *testing.T, admin string) (*acCase, *crCard) {
	t.Helper()
	c := acNew(t, acAdopt(t, exporttest.P384))
	stCardFile(c, "")
	return c, crNewCard(t, c.now, openpgpcardtest.Options{AdminPIN: admin})
}

func stCardFile(c *acCase, more string) {
	c.put("want/cards/day.yaml", "version: 1\nserial: \""+crSerial+"\"\nkind: day-to-day\napplications: [openpgp]\n"+more)
}

// stApply runs apply from a saved plan, confirmed with the whole digest, at a terminal that gives the lines. No --key-dir is given.
func stApply(c *acCase, k *crCard, edit func(e *Env), lines ...string) (result, *rcTerm, string) {
	c.t.Helper()
	c.now = c.now.Add(time.Second)
	path, digest := stPlan(c, k)
	term := crTerm(lines...)
	return crDo(c, k, term, edit, "--output", "json", "apply", path, "--confirm", digest), term, path
}

func stPlan(c *acCase, k *crCard) (path, digest string) {
	c.t.Helper()
	p := crDo(c, k, nil, nil, "--output", "json", "apply", "--plan-only")
	if p.code != ExitOK {
		c.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	for _, want := range []string{"sets up the card day, serial " + crSerial, "press Enter alone if the card has the factory PIN", "leaves out"} {
		if !strings.Contains(p.stderr, want) {
			c.t.Errorf("the plan does not say %q:\n%s", want, p.stderr)
		}
	}
	plan := apObject(c.t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

// stSealed are the sealed files of the bundle, by path in it.
func stSealed(c *acCase) []string {
	m, err := filepath.Glob(filepath.Join(c.bundle, "sealed", "cards", "*.age"))
	if err != nil {
		c.t.Fatal(err)
	}
	for i := range m {
		m[i], err = filepath.Rel(c.bundle, m[i])
		if err != nil {
			c.t.Fatal(err)
		}
	}
	return m
}

func stPIN(c *acCase, path, pass string) string {
	c.t.Helper()
	data, err := os.ReadFile(filepath.Join(c.bundle, path))
	if err != nil {
		c.t.Fatal(err)
	}
	content, err := software.OpenCardSecrets([]byte(pass), data, func(*software.CardSecrets) error { return nil })
	if err != nil {
		c.t.Fatalf("%s: %v", path, err)
	}
	defer content.Wipe()
	v, ok := content.Secret(software.ApplicationOpenPGP, software.SecretAdminPIN)
	if !ok {
		c.t.Fatal("no Admin PIN in " + path)
	}
	return string(v)
}

// stHas says whether the card takes the Admin PIN. It spends a try of the model when it does not.
func stHas(k *crCard, pin string) bool {
	s, err := openpgpapp.Open(k.model.Transport(), 87654321, openpgpapp.Options{})
	if err != nil {
		k.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	secret := apdu.NewSecret([]byte(pin))
	defer secret.Wipe()
	return s.VerifyPIN(openpgpapp.PINAdmin, secret, openpgpapp.PINOptions{}) == nil
}

// stNoSecret looks for each secret in the output of the run and in every file of the bundle.
func stNoSecret(c *acCase, r result, secrets ...string) {
	c.t.Helper()
	texts := map[string]string{"standard output": r.stdout, "standard error": r.stderr}
	err := filepath.WalkDir(c.bundle, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		texts[path] = string(b)
		return err
	})
	if err != nil {
		c.t.Fatal(err)
	}
	for name, text := range texts {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				c.t.Errorf("%s holds a secret", name)
			}
		}
	}
}

// stDone holds a run to a whole set-up: the object has the members of a set-up and no trust set, the card has the PIN of the new file and the history
// is clean. It returns the path of the new file and the PIN.
func stDone(c *acCase, k *crCard, r result, files int) (path, pin string) {
	c.t.Helper()
	if r.code != ExitOK {
		c.t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
	}
	obj := apObject(c.t, r.stdout)
	artifacts, _ := obj["artifacts"].([]any)
	if len(artifacts) != 1 || fmt.Sprint(obj["next_steps"]) != "[commit-and-back-up]" || obj["record"] == nil || obj["plan"] == nil {
		c.t.Fatalf("the object: %v", obj)
	}
	for _, member := range []string{"trust_sequence", "roots"} {
		if _, ok := obj[member]; ok {
			c.t.Errorf("the object has %s", member)
		}
	}
	path = artifacts[0].(map[string]any)["path"].(string)
	if got := stSealed(c); len(got) != files || !slices.Contains(got, path) {
		c.t.Fatalf("the files %v, the artifact %s", got, path)
	}
	pin = stPIN(c, path, stPass)
	if !stHas(k, pin) {
		c.t.Error("the card does not have the PIN of the sealed file")
	}
	if h := c.do("check", "history"); h.code != ExitOK {
		c.t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	return path, pin
}

func TestAFirstSetUpThroughTheCommand(t *testing.T) {
	for name, tc := range map[string]struct{ card, typed string }{
		"a factory card":  {stFactory, ""},
		"a hand-set card": {stHandPIN, stHandPIN},
	} {
		t.Run(name, func(t *testing.T) {
			c, k := stWorld(t, tc.card)
			r, term, _ := stApply(c, k, nil, stPass, stPass, tc.typed)
			_, pin := stDone(c, k, r, 1)
			for _, want := range []string{"A new passphrase for the sealed file of the card", "one that opens nothing else, not your key file's", "it is not shown; a wrong answer spends a try"} {
				if !strings.Contains(term.written, want) {
					t.Errorf("the terminal does not say %q: %q", want, term.written)
				}
			}
			if term.asked != 3 || k.opens != 1 {
				t.Errorf("%d entries, %d openings", term.asked, k.opens)
			}
			stNoSecret(c, r, pin, stPass, stHandPIN)
			// nothing is due after it
			if again := c.do("apply", "--key-dir", c.keys); again.code != ExitOK || !strings.HasPrefix(again.stdout, nothingToApply) {
				t.Errorf("apply again: (%d, %q, %q)", int(again.code), again.stdout, again.stderr)
			}
		})
	}
}

// A direct apply needs no --key-dir, takes one that does not exist and reads nothing of it, and is confirmed by eight typed characters.
func TestADirectSetUpThroughTheCommandReadsNoKeyDirectory(t *testing.T) {
	for name, more := range map[string][]string{"no flag": nil, "a folder that does not exist": {"--key-dir", "/nonexistent/keys"}} {
		t.Run(name, func(t *testing.T) {
			twin, other := stWorld(t, stFactory)
			_, digest := stPlan(twin, other)
			c, k := stWorld(t, stFactory)
			term := crTerm(stPass, stPass, "")
			r := crDo(c, k, term, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(digest[:8]+"\n"), true },
				append([]string{"apply", "--card-port", crPort}, more...)...)
			if r.code != ExitOK || !strings.HasPrefix(r.stdout, "history: 2 ceremony records, end ") {
				t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			if !strings.Contains(r.stderr, "next: copy the bundle to another disk or stick now") {
				t.Errorf("no next step: %q", r.stderr)
			}
			files := stSealed(c)
			if len(files) != 1 || !stHas(k, stPIN(c, files[0], stPass)) {
				t.Errorf("the files %v", files)
			}
		})
	}
}

// Each of these ends before anything is written, and a wrong PIN is sent once.
func TestASetUpThroughTheCommandThatWritesNothing(t *testing.T) {
	const nothing = "nothing was written"
	for name, tc := range map[string]struct {
		lines []string
		edit  func(e *Env)
		args  []string
		code  ExitCode
		words []string
		sent  int
		asked int
		opens int
	}{
		"a wrong PIN":         {lines: []string{stPass, stPass, "not-the-pin-of-it"}, code: ExitBackend, words: []string{"the card refused the Admin PIN", nothing}, sent: 1, asked: 3, opens: 1},
		"a typed factory PIN": {lines: []string{stPass, stPass, stFactory}, code: ExitBackend, words: []string{"press Enter alone", "nothing was written"}, asked: 3, opens: 1},
		"a PIN too short three times": {lines: []string{stPass, stPass, "abc", "abc", "abc"}, code: ExitFailure,
			words: []string{"you can type it two more times", "you can type it once more", nothing}, asked: 5, opens: 1},
		"two entries that differ": {lines: []string{stPass, stOther, stPass, stOther, stPass, stOther}, code: ExitFailure,
			words: []string{"the two entries are not the same; 2 tries left", nothing}, asked: 6, opens: 1},
		"a passphrase descriptor": {args: []string{"--passphrase-fd", "3"}, code: ExitUsage, words: []string{setupNoDescriptor}},
		"no terminal":             {edit: func(e *Env) { e.Terminal = nil }, code: ExitUsage, words: []string{setupNoTerminal}},
		"--import":                {args: []string{"--import", "key.gpg"}, code: ExitUsage, words: []string{importAlreadyAdopted}},
		"a program with no card": {edit: func(e *Env) { e.CardPorts, e.CardOpener = nil, nil }, code: ExitFailure,
			words: []string{"this program cannot reach a smart card, and this apply sets one up"}},
		"no card connected": {edit: func(e *Env) { e.CardPorts = func() ([]string, error) { return nil, nil } }, code: ExitUsage, words: []string{"no card is connected"}},
		"two cards": {edit: func(e *Env) { e.CardPorts = func() ([]string, error) { return []string{"1-2", "3-1"}, nil } }, code: ExitUsage,
			words: []string{"name one with `--card-port PORT`"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, k := stWorld(t, stFactory)
			_, digest := stPlan(c, k)
			term := crTerm(tc.lines...)
			before := sharedMustTree(t, c.bundle)
			r := crDo(c, k, term, tc.edit, append([]string{"apply", "--confirm", digest}, tc.args...)...)
			if r.code != tc.code {
				t.Errorf("(%d, %q), want %d", int(r.code), r.stderr, int(tc.code))
			}
			for _, w := range tc.words {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("standard error lacks %q: %q", w, r.stderr)
				}
			}
			if d := sharedDifference(before, sharedMustTree(t, c.bundle)); d != "" {
				t.Errorf("the bundle changed: %s", d)
			}
			if k.verifies() != tc.sent || term.asked != tc.asked || k.opens != tc.opens {
				t.Errorf("%d PINs sent, %d entries, %d openings", k.verifies(), term.asked, k.opens)
			}
			if strings.Contains(r.stdout+r.stderr, stPass) {
				t.Error("the passphrase is in the output")
			}
		})
	}
}

// stCut is the reader of a card that loses the change of a PIN before the card gets it.
type stCut struct{ openpgpapp.Transport }

func (w stCut) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 3 && command[1] == 0x24 {
		return nil, errors.New("test: the exchange was cut")
	}
	return w.Transport.Transmit(command, budget)
}

// stClose writes by hand the closing record of the stopped ceremony, which lists its sealed file.
func stClose(c *acCase, name string) {
	c.t.Helper()
	w, err := fsx.Open(c.bundle)
	if err != nil {
		c.t.Fatal(err)
	}
	insp, err := history.Inspect(context.Background(), w.FS)
	if cerr := w.Close(); cerr != nil || err != nil || insp.State == nil {
		c.t.Fatalf("the history: %v, %v", err, cerr)
	}
	attempt, err := os.ReadFile(filepath.Join(c.bundle, "history", name, "attempt.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	var listed []files.FileRef
	for _, path := range stSealed(c) {
		data, err := os.ReadFile(filepath.Join(c.bundle, path))
		if err != nil {
			c.t.Fatal(err)
		}
		listed = append(listed, files.FileRef{Path: path, SHA256: files.Digest(data)})
	}
	c.now = c.now.Add(time.Second)
	closing := c.now.UTC().Format("20060102T150405Z") + "-close"
	transcript := "transcript of " + closing + "\n"
	rec := &files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: insp.State.End,
		Artifacts: listed, TranscriptSHA256: files.Digest([]byte(transcript)),
		Closes: &files.Closes{Ceremony: name, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"}}
	out, err := rec.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	c.put("history/"+closing+"/transcript.txt", transcript)
	c.put("history/"+closing+"/record.json", string(out))
}

func TestAStoppedSetUpIsFinishedThroughTheCommand(t *testing.T) {
	c, k := stWorld(t, stFactory)
	r, _, path := stApply(c, k, func(e *Env) {
		e.CardOpener = func(choice usbreader.Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
			serial, err := openpgpapp.ParseSerial(choice.Serial)
			if err != nil {
				return nil, err
			}
			return openpgpapp.Open(stCut{k.model.Transport()}, serial, o)
		}
	}, stPass, stPass, "")
	if r.code != ExitFailure || !strings.Contains(r.stderr, "stopped at set-pin") || len(stSealed(c)) != 1 || !stHas(k, stFactory) {
		t.Fatalf("the stop: (%d, %q)", int(r.code), r.stderr)
	}
	stNoSecret(c, r, stPass)
	stClose(c, filepath.Base(filepath.Dir(path)))
	c.now = c.now.Add(time.Second)
	_, digest := func() (string, string) {
		p := crDo(c, k, nil, nil, "--output", "json", "apply", "--plan-only")
		if p.code != ExitOK || !strings.Contains(p.stderr, "finishes the stopped set-up of the card day") {
			t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
		}
		plan := apObject(t, p.stdout)["plan"].(map[string]any)
		path = plan["path"].(string)
		return path, plan["sha256"].(string)
	}()
	term := crTerm(stPass, "")
	r = crDo(c, k, term, nil, "--output", "json", "apply", path, "--confirm", digest)
	_, pin := stDone(c, k, r, 1)
	if term.asked != 2 || !strings.Contains(term.written, "Passphrase of the sealed file sealed/cards/day-") ||
		!strings.Contains(term.written, "had before the stopped set-up") {
		t.Errorf("%d entries: %q", term.asked, term.written)
	}
	stNoSecret(c, r, pin, stPass)
}

func TestASetUpOfAHigherGenerationThroughTheCommandAsksWhichPINTheCardHas(t *testing.T) {
	for name, tc := range map[string]struct {
		card  string // the PIN of a fresh card, "" for the card that was set up
		lines []string
	}{
		"the factory PIN": {card: stFactory, lines: []string{"1"}},
		"the sealed one":  {lines: []string{"2", stOther, stPass}},
		"a typed one":     {card: stHandPIN, lines: []string{"x", "3", stHandPIN}},
		"an empty line for the passphrase of the sealed one": {lines: []string{"2", "", stPass}},
	} {
		t.Run(name, func(t *testing.T) {
			c, k := stWorld(t, stFactory)
			r, _, _ := stApply(c, k, nil, stPass, stPass, "")
			first, old := stDone(c, k, r, 1)
			stCardFile(c, "admin_pin_generation: 2\n")
			if tc.card != "" {
				k = crNewCard(t, c.now, openpgpcardtest.Options{AdminPIN: tc.card})
			}
			r, term, _ := stApply(c, k, nil, append([]string{stPass, stPass}, tc.lines...)...)
			second, pin := stDone(c, k, r, 2)
			if second == first || pin == old || term.asked != 2+len(tc.lines) {
				t.Errorf("%s after %s, %d entries", second, first, term.asked)
			}
			if !strings.Contains(term.written, "3: another one, which you type") {
				t.Errorf("the terminal: %q", term.written)
			}
			stNoSecret(c, r, pin, old, stPass, stOther, stHandPIN)
		})
	}
}

// An empty line at the passphrase of a sealed file is one of three tries, and the third ends the run before a PIN is sent or a file written.
func TestASetUpThroughTheCommandWithThreeEmptyPassphrases(t *testing.T) {
	c, k := stWorld(t, stFactory)
	r, _, _ := stApply(c, k, nil, stPass, stPass, "")
	stDone(c, k, r, 1)
	stCardFile(c, "admin_pin_generation: 2\n")
	sent := k.verifies()
	r, term, _ := stApply(c, k, nil, stPass, stPass, "2", "", "", "")
	if r.code != ExitBackend || term.asked != 6 || k.verifies() != sent || len(stSealed(c)) != 1 {
		t.Errorf("(%d, %q), %d entries, %d PINs sent", int(r.code), r.stderr, term.asked, k.verifies()-sent)
	}
	for _, want := range []string{"2 tries left", "1 try left", "no passphrase was typed for the sealed file", "nothing was written"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("standard error lacks %q: %q", want, r.stderr)
		}
	}
}

// With no --key-dir, a fault of the bundle is said as what it is; only a folder with no ritueel.yaml lacks the flag first.
func TestApplyWithNoKeyDirectorySaysTheFaultOfTheBundle(t *testing.T) {
	for name, tc := range map[string]struct {
		damage func(c *acCase) (dir string)
		code   ExitCode
		words  []string
	}{
		"a typing error in ritueel.yaml": {damage: func(c *acCase) string {
			data, err := os.ReadFile(filepath.Join(c.bundle, "ritueel.yaml"))
			if err != nil {
				c.t.Fatal(err)
			}
			c.put("ritueel.yaml", string(data)+"persnal: true\n")
			return c.bundle
		}, code: ExitFailure, words: []string{"a wanted file is refused", "ritueel.yaml", "persnal"}},
		"a damaged ritueel.yaml": {damage: func(c *acCase) string {
			c.put("ritueel.yaml", "\x00\x01{")
			return c.bundle
		}, code: ExitFailure, words: []string{"a wanted file is refused", "ritueel.yaml"}},
		"ritueel.yaml that is a link": {damage: func(c *acCase) string {
			path := filepath.Join(c.bundle, "ritueel.yaml")
			if err := os.Rename(path, path+".kept"); err != nil {
				c.t.Fatal(err)
			}
			if err := os.Symlink("ritueel.yaml.kept", path); err != nil {
				c.t.Fatal(err)
			}
			return c.bundle
		}, code: ExitFailure, words: []string{"a link is not followed"}},
		"a bundle folder that is a link": {damage: func(c *acCase) string {
			link := filepath.Join(c.t.TempDir(), "bundle")
			if err := os.Symlink(c.bundle, link); err != nil {
				c.t.Fatal(err)
			}
			return link
		}, code: ExitFailure, words: []string{"link"}},
		"no ritueel.yaml": {damage: func(c *acCase) string { return c.t.TempDir() }, code: ExitUsage, words: []string{needsKeyDir}},
		"no folder":       {damage: func(c *acCase) string { return filepath.Join(c.t.TempDir(), "absent") }, code: ExitUsage, words: []string{needsKeyDir}},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := stWorld(t, stFactory)
			r := adRun(t, func(e *Env) { e.Now = func() time.Time { return c.now } }, "--dir", tc.damage(c), "apply")
			if r.code != tc.code {
				t.Errorf("(%d, %q), want %d", int(r.code), r.stderr, int(tc.code))
			}
			for _, want := range tc.words {
				if !strings.Contains(r.stderr, want) {
					t.Errorf("standard error lacks %q: %q", want, r.stderr)
				}
			}
			if tc.code != ExitUsage && strings.Contains(r.stderr, "--key-dir") {
				t.Errorf("the fault is hidden behind the flag: %q", r.stderr)
			}
		})
	}
}

// A delegation that needs a key on a card that is not set up: the plan holds the set-up only.
func TestASetUpThroughTheCommandComesBeforeTheKeyOfACard(t *testing.T) {
	c, k := stWorld(t, stFactory)
	c.put("want/delegations/daily.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day\ntouch: on\n")
	p := crDo(c, k, nil, nil, "apply", "--plan-only")
	if p.code != ExitOK || !strings.Contains(p.stderr, "sets up the card day") || !strings.Contains(p.stderr, "leaves out delegations/daily: set up the card day first, then run apply again") {
		t.Errorf("(%d, %q)", int(p.code), p.stderr)
	}
}

// The plan of a set-up is refused for the same reasons as any other when what it was made from has changed.
func TestASavedPlanOfASetUpThroughTheCommandGoesStale(t *testing.T) {
	c, k := stWorld(t, stFactory)
	path, digest := stPlan(c, k)
	stCardFile(c, "admin_pin_generation: 2\n")
	term := crTerm()
	r := crDo(c, k, term, nil, "apply", path, "--confirm", digest)
	if r.code != ExitRefused || !strings.Contains(r.stderr, "plan-stale") && !strings.Contains(r.stderr, "has changed since") || term.asked != 0 || k.opens != 0 {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
}
