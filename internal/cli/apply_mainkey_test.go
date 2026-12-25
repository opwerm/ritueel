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
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/wanted"
)

// The birth of two main keys through the command, on two simulated root cards and a scripted terminal. No device is listed or opened. The names hold
// MainKeyBirthThroughTheCommand.

// mkbPIN is the PIN of the second card; the first has rcaPIN.
const mkbPIN = "135792"

type mkbRig struct {
	k     *rcaRig
	cards map[uint32]*rootcardtest.Card
	mg    map[uint32]*mgmtcardtest.Card
	// ports are the connected cards; the first port holds the second card.
	ports             map[string]uint32
	opened, births    int
	revDir            string
	path, digest      string
	cardsPlugged      []string
	writesAfterAdopts int
}

// mkbNew is a bundle with both root cards adopted through the command and the saved plan of the birth.
func mkbNew(t *testing.T) *mkbRig {
	t.Helper()
	m := &mkbRig{k: rcaNew(t, rootcardtest.Options{}), cards: map[uint32]*rootcardtest.Card{}, mg: map[uint32]*mgmtcardtest.Card{},
		ports: map[string]uint32{"1-1": 202, "1-2": 101}, cardsPlugged: []string{"1-1", "1-2"}, revDir: t.TempDir()}
	for _, serial := range []uint32{101, 202} {
		if serial == 202 {
			m.k.card = rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: mkbPIN})
			m.k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: serial})
		}
		m.cards[serial], m.mg[serial] = m.k.card, m.k.mg
		path, digest := m.k.plan()
		if r := m.k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the adoption of %d: (%d, %q)", serial, int(r.code), r.stderr)
		}
	}
	m.k.c.now = m.k.c.now.Add(time.Second)
	m.path, m.digest = m.k.plan()
	m.writesAfterAdopts = m.writes()
	return m
}

// writes counts the commands that change a card.
func (m *mkbRig) writes() (n int) {
	for _, c := range m.cards {
		for _, cmd := range []rootcardtest.Command{rootcardtest.GenerateKey, rootcardtest.PutData, rootcardtest.DeleteKey,
			rootcardtest.SetManagementKey, rootcardtest.ChangeReference} {
			n += c.Received(cmd)
		}
	}
	return n
}

func (m *mkbRig) env(e *Env) {
	e.CardPorts = func() ([]string, error) { return slices.Clone(m.cardsPlugged), nil }
	e.ManagementOpener = func(choice usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
		m.opened++
		serial, err := openpgpapp.ParseSerial(choice.Serial)
		if err != nil {
			return nil, err
		}
		return mgmtapp.Open(m.mg[m.ports[choice.Port]].Transport(), serial, o)
	}
	open := func(ctx context.Context, serial uint32, row int, job rootcard.Job) (*rootcard.Card, error) {
		m.births++
		o := m.cards[serial].Options(job)
		o.Serial, o.Row = serial, row
		card, err := rootcard.Open(ctx, o)
		if err == nil {
			m.k.c.t.Cleanup(func() { _ = card.Close() })
		}
		return card, err
	}
	e.MainKeyBirthOpener = func(ctx context.Context, serial uint32, row int) (ceremony.MainKeyBirthCard, error) {
		c, err := open(ctx, serial, row, rootcard.JobBirth)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	e.MainKeySignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.MainKeySignCard, error) {
		c, err := open(ctx, serial, row, rootcard.JobSign)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

// run runs the saved plan with the flags; edit changes the environment after the cards are wired.
func (m *mkbRig) run(term *rcTerm, edit func(e *Env), args ...string) result {
	m.k.c.t.Helper()
	return m.k.do(term, func(e *Env) {
		m.env(e)
		if edit != nil {
			edit(e)
		}
	}, args...)
}

func (m *mkbRig) flags(extra ...string) []string {
	return append([]string{"apply", m.path, "--confirm", m.digest, "--key-dir", m.k.c.keys, "--revocation-dir", m.revDir}, extra...)
}

// straight is what a person types in a straight run.
func (m *mkbRig) straight() *rcTerm {
	return crTerm(adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "yes")
}

// noSecret searches the outputs, the bundle, the revocation folder and the terminal for every secret.
func (m *mkbRig) noSecret(r result, term *rcTerm) {
	m.k.c.t.Helper()
	secrets := []string{adNewPass, rcaPass, rcaPIN, mkbPIN}
	stNoSecret(m.k.c, r, secrets...)
	ents, err := os.ReadDir(m.revDir)
	if err != nil {
		m.k.c.t.Fatal(err)
	}
	texts := []string{}
	if term != nil {
		texts = append(texts, term.written)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(m.revDir, e.Name()))
		if err != nil {
			m.k.c.t.Fatal(err)
		}
		texts = append(texts, string(b))
	}
	for _, text := range texts {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				m.k.c.t.Error("a secret stands on the terminal or in the revocation folder")
			}
		}
	}
}

func TestAMainKeyBirthThroughTheCommandRuns(t *testing.T) {
	m := mkbNew(t)
	term := m.straight()
	r := m.run(term, nil, m.flags()...)
	if r.code != ExitOK {
		t.Fatalf("the run: (%d, %q)", int(r.code), r.stderr)
	}
	m.noSecret(r, term)
	ents, err := os.ReadDir(m.revDir)
	if err != nil || len(ents) != 4 || term.asked != 6 {
		t.Errorf("%d revocation files, %d entries, %v", len(ents), term.asked, err)
	}
	for _, want := range []string{
		"The passphrase of the key file A, your main key of today", "The passphrase of the sealed file of the root card root-a, serial 101",
		"The passphrase of the sealed file of the root card root-b, serial 202", "The PIN of the root card root-a, serial 101",
		"The PIN of the root card root-b, serial 202", "Type yes to sign with the keys on the root cards root-a, serial 101, and root-b, serial 202",
		"(it is not shown)",
	} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
	if !strings.Contains(r.stderr, "is recorded") || !strings.Contains(r.stderr, "do not read them with gpg --import") {
		t.Errorf("the words of the end: %q", r.stderr)
	}
	for _, args := range [][]string{{"check", "history"}, {"status"}} {
		if h := m.k.do(nil, nil, args...); h.code != ExitOK {
			t.Errorf("%v: (%d, %q, %q)", args, int(h.code), h.stdout, h.stderr)
		}
	}
}

// refused holds a run to a refusal that came with no key: no card was changed, no revocation file and no attempt stands.
func (m *mkbRig) refused(r result, term *rcTerm, code ExitCode, says string) {
	m.k.c.t.Helper()
	if r.code != code || !strings.Contains(r.stderr, says) {
		m.k.c.t.Errorf("want (%d, %q), got (%d, %q)", int(code), says, int(r.code), r.stderr)
	}
	if ents, err := os.ReadDir(m.revDir); err != nil || len(ents) != 0 {
		m.k.c.t.Errorf("the revocation folder: %v %v", ents, err)
	}
	if _, err := os.Stat(filepath.Join(m.k.c.bundle, filepath.Dir(m.path), "attempt.json")); err == nil {
		m.k.c.t.Error("an attempt stands")
	}
	if m.writes() != m.writesAfterAdopts {
		m.k.c.t.Error("a card was changed")
	}
	m.noSecret(r, term)
}

func TestAMainKeyBirthThroughTheCommandRefusesItsFlags(t *testing.T) {
	m := mkbNew(t)
	other := t.TempDir()
	base := []string{"apply", m.path, "--confirm", m.digest}
	key, rev := []string{"--key-dir", m.k.c.keys}, []string{"--revocation-dir", m.revDir}
	both := slices.Concat(base, key, rev)
	for name, c := range map[string]struct {
		args []string
		says string
	}{
		"no key directory":            {slices.Concat(base, rev), "--key-dir"},
		"a key directory with no key": {slices.Concat(base, []string{"--key-dir", other}, rev), "key directory"},
		"no revocation folder":        {slices.Concat(base, key), "--revocation-dir DIR"},
		"an empty revocation folder":  {slices.Concat(base, key, []string{"--revocation-dir", ""}), "--revocation-dir DIR"},
		"two revocation folders":      {slices.Concat(both, rev), "--revocation-dir is given once"},
		"a passphrase descriptor":     {slices.Concat(both, []string{"--passphrase-fd", "3"}), "leave --passphrase-fd out"},
		"an import":                   {slices.Concat(both, []string{"--import", "x"}), "--import is for the adoption"},
		"a card port":                 {slices.Concat(both, []string{"--card-port", "1-1"}), "ritueel finds each card by its serial number"},
		"plan only":                   {slices.Concat([]string{"apply", "--plan-only"}, rev), "it does not take --revocation-dir"},
	} {
		t.Run(name, func(t *testing.T) {
			term := crTerm()
			opened, births := m.opened, m.births
			r := m.run(term, nil, c.args...)
			want := ExitUsage
			if name == "a key directory with no key" {
				want = ExitBackend
			}
			m.refused(r, term, want, c.says)
			if term.asked != 0 || term.written != "" || m.opened != opened || m.births != births {
				t.Errorf("%d entries, %q, %d and %d openings", term.asked, term.written, m.opened-opened, m.births-births)
			}
		})
	}
}

func TestAMainKeyBirthThroughTheCommandNeedsATerminalAndBothCards(t *testing.T) {
	m := mkbNew(t)
	r := m.run(nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(""), false }, m.flags()...)
	m.refused(r, nil, ExitUsage, "standard input is not a terminal")
	if m.opened != 0 || m.births != 0 {
		t.Errorf("opened %d and %d", m.opened, m.births)
	}
	m.cardsPlugged = []string{"1-2"}
	term := crTerm()
	r = m.run(term, nil, m.flags()...)
	m.refused(r, term, ExitRefused, "the root card root-b, serial 202, was not found")
	if term.asked != 0 {
		t.Errorf("%d entries", term.asked)
	}
}

func TestAMainKeyBirthThroughTheCommandWithSwappedPINsMakesNoKey(t *testing.T) {
	m := mkbNew(t)
	term := crTerm(adNewPass, rcaPass, rcaPass, mkbPIN, rcaPIN, "yes")
	r := m.run(term, nil, m.flags()...)
	m.refused(r, term, ExitBackend, "the root card root-a did not take the PIN; tries of its PIN left: 2")
	if term.asked != 4 {
		t.Errorf("%d entries", term.asked)
	}
}

func TestAMainKeyBirthThroughTheCommandIsBehindTheSwitch(t *testing.T) {
	k := rcaNew(t, rootcardtest.Options{})
	t.Cleanup(wanted.SetCardBornKeys(false))
	r := k.do(nil, nil, "apply", "--revocation-dir", t.TempDir())
	if r.code != ExitUsage || !strings.Contains(r.stderr, "flag provided but not defined") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
	if h := k.do(nil, nil, "apply", "--help"); strings.Contains(h.stdout+h.stderr, "revocation-dir") {
		t.Errorf("the help of a feature that is off: %q %q", h.stdout, h.stderr)
	}
}
