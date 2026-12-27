//go:build linux

package cli

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/wanted"
)

// The adoption of a root card through the command, on the simulated card, its simulated management application and a scripted terminal. No device is
// listed or opened. The names hold RootCardThroughTheCommand.

const (
	rcaPass  = "a passphrase of the sealed file only"
	rcaPUK   = "Ab3dEf7h"
	rcaKey   = "0f0e0d0c0b0a09080706050403020100aabbccddeeff0011"
	rcaPIN   = "hz6vk3" // not six digits: the tests look for it in files full of random hexadecimal text
	rcaPort  = "1-2"
	rcaOther = "3-1"
)

type rcaRig struct {
	c     *acCase
	card  *rootcardtest.Card
	mg    *mgmtcardtest.Card
	ports []string
	// opened are the ports that the management application was opened at; openings counts the openings of the card for the adoption.
	opened   []string
	openings int
}

// rcaNew is an adopted bundle whose root file names root-a for the published key and root-b for the standby, and the card root-a.
func rcaNew(t *testing.T, o rootcardtest.Options) *rcaRig {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	return rcaOn(t, acNew(t, acAdopt(t, exporttest.P384)), o)
}

// rcaOn is rcaNew on a bundle that exists, with the switch on.
func rcaOn(t *testing.T, c *acCase, o rootcardtest.Options) *rcaRig {
	t.Helper()
	edit := func(rel, old, to string) {
		b, err := os.ReadFile(filepath.Join(c.bundle, rel))
		if err != nil {
			t.Fatal(err)
		}
		if old == "" {
			c.put(rel, strings.TrimRight(string(b), "\n")+"\n"+to)
			return
		}
		c.put(rel, strings.Replace(string(b), old, to, 1))
	}
	edit("ritueel.yaml", "software]", "software, piv]")
	edit("want/roots/openpgp.yaml", "",
		"  - {label: B, role: published, card: root-a, replaces: A, overlap_until: \"2027-05-26\", user_ids: [quokka@example.org]}\n"+
			"  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org]}\n")
	for name, serial := range map[string]string{"root-b": "202", "root-a": "101"} {
		c.put("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\n")
	}
	o.Serial = 101
	if o.PIN == "" {
		o.PIN = rcaPIN
	}
	return &rcaRig{c: c, card: rootcardtest.New(t, o), mg: mgmtcardtest.New(mgmtcardtest.Options{Serial: 101}), ports: []string{rcaPort}}
}

func (k *rcaRig) env(e *Env) {
	e.CardPorts = func() ([]string, error) { return slices.Clone(k.ports), nil }
	e.ManagementOpener = func(choice usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
		k.opened = append(k.opened, choice.Port)
		serial, err := openpgpapp.ParseSerial(choice.Serial)
		if err != nil {
			return nil, err
		}
		return mgmtapp.Open(k.mg.Transport(), serial, o)
	}
	e.RootCardOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error) {
		k.openings++
		o := k.card.Options(rootcard.JobAdopt)
		o.Serial, o.Row = serial, row
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return nil, err
		}
		k.c.t.Cleanup(func() { _ = card.Close() })
		return card, nil
	}
}

func (k *rcaRig) do(term *rcTerm, edit func(e *Env), args ...string) result {
	k.c.t.Helper()
	return adRun(k.c.t, func(e *Env) {
		e.Now = func() time.Time { return k.c.now }
		k.env(e)
		if term != nil {
			e.Terminal = term
		}
		if edit != nil {
			edit(e)
		}
	}, append([]string{"--dir", k.c.bundle}, args...)...)
}

func (k *rcaRig) plan() (path, digest string) {
	k.c.t.Helper()
	k.c.now = k.c.now.Add(time.Second)
	p := k.do(nil, nil, "--output", "json", "apply", "--plan-only")
	if p.code != ExitOK {
		k.c.t.Fatalf("the plan: (%d, %q)", int(p.code), p.stderr)
	}
	plan := apObject(k.c.t, p.stdout)["plan"].(map[string]any)
	return plan["path"].(string), plan["sha256"].(string)
}

// sent counts the commands that change the card or prove a secret of it.
func (k *rcaRig) sent() int {
	return k.card.Received(rootcardtest.ChangeReference) + k.card.Received(rootcardtest.SetManagementKey) + k.card.Received(rootcardtest.Authenticate)
}

// adopted holds a run to a whole adoption: the card has the secrets of the sealed file, OTP is off, the history is clean and no secret stands anywhere.
func (k *rcaRig) adopted(r result, term *rcTerm, typed ...string) {
	k.c.t.Helper()
	if r.code != ExitOK {
		k.c.t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
	}
	sealed := stSealed(k.c)
	if len(sealed) != 1 {
		k.c.t.Fatalf("the sealed files: %v", sealed)
	}
	data, err := os.ReadFile(filepath.Join(k.c.bundle, sealed[0]))
	if err != nil {
		k.c.t.Fatal(err)
	}
	content, err := software.OpenPIVCardSecrets([]byte(rcaPass), data, func(*software.CardSecrets) error { return nil })
	if err != nil {
		k.c.t.Fatal(err)
	}
	defer content.Wipe()
	puk, _ := content.Secret("piv", "puk")
	key, _ := content.Secret("piv", "management-key")
	raw, _ := hex.DecodeString(string(key))
	if usb, _ := k.mg.Enabled(); !k.card.PUKIs(puk) || !k.card.ManagementKeyIs(raw) || usb&uint16(mgmtapp.AppOTP) != 0 {
		k.c.t.Error("the card does not have the secrets of the file, or OTP is on")
	}
	secrets := append([]string{rcaPass, rcaPIN, string(puk), string(key), strings.ToUpper(string(key)), string(raw)}, typed...)
	stNoSecret(k.c, r, secrets...)
	for _, s := range secrets {
		if term != nil && strings.Contains(term.written, s) {
			k.c.t.Error("a secret was written to the terminal")
		}
	}
	if h := k.c.do("check", "history"); h.code != ExitOK {
		k.c.t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

func rcaRaw(text string) []byte {
	b, _ := hex.DecodeString(text)
	return b
}

func TestARootCardThroughTheCommandIsAdoptedFromASavedPlan(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{PUK: rcaPUK, ManagementKey: rcaRaw(rcaKey)})
	path, digest := k.plan()
	// a second card is plugged in after the first opening: every later one is at the port of the first
	term := crTerm(rcaPass, rcaPass, rcaPUK, rcaKey)
	r := k.do(term, func(e *Env) {
		open := e.ManagementOpener
		e.ManagementOpener = func(c usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
			k.ports = []string{rcaPort, rcaOther}
			return open(c, o)
		}
	}, "--output", "json", "apply", path, "--confirm", digest)
	k.adopted(r, term, rcaPUK, rcaKey)
	if term.asked != 4 || len(k.opened) < 3 || slices.ContainsFunc(k.opened, func(p string) bool { return p != rcaPort }) {
		t.Errorf("%d entries, opened at %v", term.asked, k.opened)
	}
	for _, want := range []string{"sealed file of this root card", "If you lose the passphrase", "The PUK that the root card has now", "as 48 hex digits"} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
	obj := apObject(t, r.stdout)
	if obj["record"] == nil || obj["trust_sequence"] != nil {
		t.Errorf("the object: %v", obj)
	}
}

// A direct apply needs no --key-dir, takes the port of --card-port among several cards and is confirmed by eight typed characters.
func TestARootCardThroughTheCommandIsAdoptedDirect(t *testing.T) {
	twin := rcaNew(t, rootcardtest.Options{})
	_, digest := twin.plan()
	k := rcaNew(t, rootcardtest.Options{})
	k.c.now = twin.c.now
	k.ports = []string{rcaOther, rcaPort}
	term := crTerm(rcaPass, rcaPass, "", "")
	r := k.do(term, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(digest[:8]+"\n"), true }, "apply", "--card-port", rcaPort)
	k.adopted(r, term)
	if slices.Contains(k.opened, rcaOther) {
		t.Errorf("opened at %v", k.opened)
	}
}

func TestAStoppedRootCardThroughTheCommandIsFinished(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	k.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	path, digest := k.plan()
	term := crTerm(rcaPass, rcaPass, "", "")
	r := k.do(term, nil, "apply", path, "--confirm", digest)
	sealed := stSealed(k.c)
	if r.code != ExitFailure || !strings.Contains(r.stderr, "stopped at set-management-key") || len(sealed) != 1 {
		t.Fatalf("the stop: (%d, %q)", int(r.code), r.stderr)
	}
	stNoSecret(k.c, r, rcaPass)
	k.close(path, digest)
	k.card.Insert()
	path, digest = k.plan()
	before := k.sent()
	wrong := crTerm("no passphrase of this file", "", "nor this one, it is wrong")
	r = k.do(wrong, nil, "apply", path, "--confirm", digest)
	if r.code != ExitBackend || wrong.asked != 3 || k.sent() != before || !strings.Contains(r.stderr, "did not open the sealed file") {
		t.Errorf("a wrong passphrase: (%d, %q), %d entries", int(r.code), r.stderr, wrong.asked)
	}
	term = crTerm(rcaPass, "", "")
	r = k.do(term, nil, "--output", "json", "apply", path, "--confirm", digest)
	k.adopted(r, term)
	if !slices.Equal(stSealed(k.c), sealed) || term.asked != 3 {
		t.Errorf("a new file: %v then %v, %d entries", sealed, stSealed(k.c), term.asked)
	}
	for _, want := range []string{"which the stopped adoption made", "had before the stopped adoption"} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
}

// close settles the stopped ceremony of the plan with the command.
func (k *rcaRig) close(path, digest string) {
	k.c.t.Helper()
	k.c.now = k.c.now.Add(time.Second)
	r := k.do(nil, nil, "close", filepath.Base(filepath.Dir(path)), "--reason", "the run stopped", "--confirm", digest)
	if r.code != ExitOK {
		k.c.t.Fatalf("close: (%d, %q)", int(r.code), r.stderr)
	}
}

// After each adoption the bundle is read without a refusal: by status, by check history, by the plan of the next root card and by an apply with
// nothing due.
func TestTheBundleIsReadAfterARootCardThroughTheCommand(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	read := func() {
		t.Helper()
		if r := k.do(nil, nil, "status"); strings.Contains(r.stderr, "refused") || r.code == ExitFailure || r.code == ExitUsage || r.code == ExitRefused {
			t.Errorf("status: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
		if r := k.do(nil, nil, "check", "history"); r.code != ExitOK {
			t.Errorf("check history: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
	}
	adopt := func() {
		t.Helper()
		path, digest := k.plan()
		if r := k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
		}
		k.c.now = k.c.now.Add(time.Second)
		read()
	}
	adopt()
	k.card = rootcardtest.New(t, rootcardtest.Options{Serial: 202, PIN: rcaPIN})
	k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: 202})
	p := k.do(nil, nil, "apply", "--plan-only")
	if p.code != ExitOK || !strings.Contains(p.stderr, "adopts the root card root-b") {
		t.Fatalf("the second plan: (%d, %q)", int(p.code), p.stderr)
	}
	adopt()
	// with both cards adopted the birth of main keys is due
	if r := k.do(nil, nil, "apply", "--key-dir", k.c.keys); r.code != ExitUsage || !strings.Contains(r.stderr, "apply needs --revocation-dir DIR") {
		t.Errorf("apply with the birth due: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	if n := len(stSealed(k.c)); n != 2 {
		t.Errorf("%d sealed files", n)
	}
}

// A stopped adoption is given up with a higher admin_pin_generation: the plan says so before the confirmation.
func TestAStoppedRootCardThroughTheCommandIsGivenUp(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	k.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	path, digest := k.plan()
	if r := k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitFailure {
		t.Fatalf("the stop: (%d, %q)", int(r.code), r.stderr)
	}
	k.close(path, digest)
	k.card.Insert()
	old := stSealed(k.c)
	// the stopped run set the PUK of its file, and left the factory management key
	data, err := os.ReadFile(filepath.Join(k.c.bundle, old[0]))
	if err != nil {
		t.Fatal(err)
	}
	content, err := software.OpenPIVCardSecrets([]byte(rcaPass), data, func(*software.CardSecrets) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer content.Wipe()
	puk, _ := content.Secret("piv", "puk")
	k.c.put("want/cards/root-a.yaml", "version: 1\nserial: \"101\"\nkind: root\napplications: [piv]\nadmin_pin_generation: 2\n")
	path, digest = k.plan()
	term := crTerm(rcaPass, rcaPass, string(puk), "")
	r := k.do(term, nil, "apply", path, "--confirm", digest)
	if r.code != ExitOK {
		t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
	}
	said, confirmed := strings.Index(r.stderr, "gives up the sealed file "+old[0]), strings.Index(r.stderr, "confirmed with --confirm")
	if said < 0 || said > confirmed || !strings.Contains(r.stderr, "is never used again") {
		t.Errorf("the plan does not give the file up before the confirmation: %q", r.stderr)
	}
	if now := stSealed(k.c); len(now) != 2 || !slices.Contains(now, old[0]) || k.card.PUKIs(puk) {
		t.Errorf("the files %v, or the card has the old PUK", now)
	}
	stNoSecret(k.c, r, rcaPass, string(puk))
	if h := k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// While other work is due, the plan says which root cards wait and which are refused, before the person confirms.
func TestTheNotesOfARootCardThroughTheCommandAreSaidBesideAnotherPlan(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	stCardFile(k.c, "") // a day-to-day card that is to be set up
	k.c.put("want/cards/root-b.yaml", "version: 1\nserial: \"202\"\nkind: root\napplications: [piv]\nother_rows: [3]\n")
	day := crNewCard(t, k.c.now, openpgpcardtest.Options{AdminPIN: stFactory})
	waits := "the root card root-a waits for its adoption: run apply again after this ceremony\n"
	refused := "the root card root-b is not adopted: "
	cards := func(e *Env) {
		day.env(e) // the ports and the opener of the day-to-day card
	}
	for name, args := range map[string][]string{
		"the plan":   {"apply", "--plan-only"},
		"the direct": {"apply", "--confirm", strings.Repeat("0", 64)},
	} {
		k.c.now = k.c.now.Add(time.Second)
		r := k.do(crTerm(), cards, args...)
		want := ExitOK
		if name == "the direct" {
			want = ExitNotConfirmed
		}
		if r.code != want || !strings.Contains(r.stderr, "sets up the card day") || strings.Count(r.stderr, waits) != 1 ||
			strings.Count(r.stderr, refused) != 1 {
			t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
		}
		if strings.Contains(r.stdout, "root-a") || strings.Contains(r.stdout, "root-b") {
			t.Errorf("%s: standard output holds a note: %q", name, r.stdout)
		}
		// the direct run confirms with a digest of the plan, so the refusal of a wrong one comes where a person is asked
		if asked := strings.Index(r.stderr, "not confirmed"); name == "the direct" &&
			(asked < 0 || strings.Index(r.stderr, waits) > asked || strings.Index(r.stderr, refused) > asked) {
			t.Errorf("%s: the notes do not stand before the confirmation: %q", name, r.stderr)
		}
	}
}

// Each of these ends before the card is changed and before anything is written.
func TestARootCardThroughTheCommandThatWritesNothing(t *testing.T) {
	const short, other = "short", "another passphrase that differs here"
	for name, tc := range map[string]struct {
		card  rootcardtest.Options
		lines []string
		edit  func(k *rcaRig, e *Env)
		args  []string
		code  ExitCode
		words []string
		asked int
	}{
		"a wrong confirmation": {args: []string{"--confirm", strings.Repeat("0", 64)}, code: ExitNotConfirmed, words: []string{"not confirmed"}},
		"a passphrase too short": {lines: []string{short, short, short}, code: ExitFailure,
			words: []string{"not accepted", "2 tries left", "no passphrase was taken for the sealed file"}, asked: 3},
		"two entries that differ": {lines: []string{rcaPass, other, rcaPass, other, rcaPass, other}, code: ExitFailure,
			words: []string{"the two entries are not the same", "no passphrase was taken"}, asked: 6},
		"a value where the PUK is the factory one": {lines: []string{rcaPass, rcaPass, rcaPUK}, code: ExitFailure,
			words: []string{"press Enter alone", "it was not sent"}, asked: 3},
		"a PUK too short three times": {card: rootcardtest.Options{PUK: rcaPUK}, lines: []string{rcaPass, rcaPass, "12345", "12345", "12345"},
			code: ExitFailure, words: []string{"6 to 8 characters", "2 tries left"}, asked: 5},
		"nothing where the card has its own PUK": {card: rootcardtest.Options{PUK: rcaPUK}, lines: []string{rcaPass, rcaPass, ""},
			code: ExitFailure, words: []string{"does not have the factory value"}, asked: 3},
		"a key that is not hex": {card: rootcardtest.Options{ManagementKey: rcaRaw(rcaKey)},
			lines: []string{rcaPass, rcaPass, "", strings.Repeat("x", 48), "zz", ""}, code: ExitFailure,
			words: []string{"48 hex digits", "does not have the factory value"}, asked: 6},
		"a passphrase descriptor": {args: []string{"--passphrase-fd", "3"}, code: ExitUsage, words: []string{rootCardNoDescriptor}},
		"no terminal":             {edit: func(_ *rcaRig, e *Env) { e.Terminal = nil }, code: ExitUsage, words: []string{rootCardNoTerminal}},
		"--import":                {args: []string{"--import", "key.gpg"}, code: ExitUsage, words: []string{importAlreadyAdopted}},
		"no management opener": {edit: func(_ *rcaRig, e *Env) { e.ManagementOpener = nil }, code: ExitFailure,
			words: []string{"this program cannot reach a smart card, and this apply adopts one"}},
		"no list of ports": {edit: func(_ *rcaRig, e *Env) { e.CardPorts = nil }, code: ExitFailure,
			words: []string{"this program cannot reach a smart card"}},
		// the driver on the devices of the machine refuses a test binary
		"no opener of the card": {edit: func(_ *rcaRig, e *Env) { e.RootCardOpener = nil }, code: ExitFailure,
			words: []string{"a test does not open the USB devices"}},
		"no card connected": {edit: func(k *rcaRig, _ *Env) { k.ports = nil }, code: ExitUsage, words: []string{rootCardNoCard}},
		"two cards": {edit: func(k *rcaRig, _ *Env) { k.ports = []string{rcaPort, rcaOther} }, code: ExitUsage,
			words: []string{"name one with `--card-port PORT`"}},
		"a port with no card": {args: []string{"--card-port", rcaOther}, code: ExitUsage, words: []string{"no card at USB port"}},
		"another card at the port": {edit: func(k *rcaRig, _ *Env) { k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: 999}) }, code: ExitRefused,
			words: []string{"is not the root card that this ceremony is for"}},
		"a card that is held": {edit: func(_ *rcaRig, e *Env) {
			e.ManagementOpener = func(usbreader.Choice, mgmtapp.Options) (*mgmtapp.Session, error) { return nil, usbreader.ErrBusy }
		}, code: ExitBackend, words: []string{"another program holds the card at USB port 1-2"}},
	} {
		t.Run(name, func(t *testing.T) {
			k := rcaNew(t, tc.card)
			path, digest := k.plan()
			term := crTerm(tc.lines...)
			before := sharedMustTree(t, k.c.bundle)
			args := []string{"apply", path}
			if !slices.Contains(tc.args, "--confirm") {
				args = append(args, "--confirm", digest)
			}
			var edit func(e *Env)
			if tc.edit != nil {
				edit = func(e *Env) { tc.edit(k, e) }
			}
			r := k.do(term, edit, append(args, tc.args...)...)
			if r.code != tc.code {
				t.Errorf("(%d, %q), want %d", int(r.code), r.stderr, int(tc.code))
			}
			for _, w := range tc.words {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("standard error lacks %q: %q", w, r.stderr)
				}
			}
			if d := sharedDifference(before, sharedMustTree(t, k.c.bundle)); d != "" {
				t.Errorf("the bundle changed: %s", d)
			}
			if k.sent() != 0 || term.asked != tc.asked {
				t.Errorf("%d commands sent, %d entries", k.sent(), term.asked)
			}
			for _, s := range []string{rcaPass, other, rcaPUK, rcaKey} {
				if strings.Contains(r.stdout+r.stderr+term.written, s) {
					t.Error("a typed value is in the output")
				}
			}
		})
	}
}

// With the switch off the bundle of an adoption is refused by its settings, as before, and no card is listed or opened.
func TestARootCardThroughTheCommandIsBehindTheSwitch(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	path, digest := k.plan()
	t.Cleanup(wanted.SetCardBornKeys(false))
	before := sharedMustTree(t, k.c.bundle)
	term := crTerm()
	r := k.do(term, nil, "apply", path, "--confirm", digest)
	if r.code != ExitFailure || !strings.Contains(r.stderr, "holds piv, which is reserved for stage two") || term.asked != 0 || len(k.opened) != 0 || k.openings != 0 {
		t.Errorf("(%d, %q), opened %v", int(r.code), r.stderr, k.opened)
	}
	if d := sharedDifference(before, sharedMustTree(t, k.c.bundle)); d != "" {
		t.Errorf("the bundle changed: %s", d)
	}
}
