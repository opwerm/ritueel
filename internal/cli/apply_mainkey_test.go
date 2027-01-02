//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// The birth of two main keys through the command, on two simulated root cards and a scripted terminal. No device is listed or opened. The names hold
// MainKeyBirthThroughTheCommand.

// mkbPIN is the PIN of the second card; the first has rcaPIN. Like that one it can never stand in hexadecimal text by chance.
const mkbPIN = "wq8nj5"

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
	// sealed are the PUKs and management keys of the two sealed files, in every form that could be printed.
	sealed []string
}

// mkbNew is a bundle with both root cards adopted through the command and the saved plan of the birth.
func mkbNew(t *testing.T) *mkbRig {
	t.Helper()
	return mkbOn(t, rcaNew(t, rootcardtest.Options{}))
}

// mkbOn is mkbNew on the rig of a bundle that exists.
func mkbOn(t *testing.T, rig *rcaRig) *mkbRig {
	t.Helper()
	m := &mkbRig{k: rig, cards: map[uint32]*rootcardtest.Card{}, mg: map[uint32]*mgmtcardtest.Card{},
		ports: map[string]uint32{"1-1": 202, "1-2": 101}, cardsPlugged: []string{"1-1", "1-2"}, revDir: t.TempDir()}
	had := stSealed(rig.c)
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
	// the sealed files of the two root cards: a day card that was set up before has one too
	files := slices.DeleteFunc(stSealed(m.k.c), func(rel string) bool { return slices.Contains(had, rel) })
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(m.k.c.bundle, rel))
		if err != nil {
			t.Fatal(err)
		}
		content, err := software.OpenPIVCardSecrets([]byte(rcaPass), data, func(*software.CardSecrets) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		puk, _ := content.Secret(software.ApplicationPIV, software.SecretPUK)
		key, _ := content.Secret(software.ApplicationPIV, software.SecretManagementKey)
		m.sealed = append(m.sealed, string(puk), string(key), strings.ToUpper(string(key)), string(rcaRaw(string(key))))
		content.Wipe()
	}
	if len(files) != 2 || slices.Contains(m.sealed, "") {
		t.Fatalf("the secrets of the sealed files %v were not read", files)
	}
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
	if m.k.c.keys == "" { // a person who had no key before has no key directory
		return append([]string{"apply", m.path, "--confirm", m.digest, "--revocation-dir", m.revDir}, extra...)
	}
	return append([]string{"apply", m.path, "--confirm", m.digest, "--key-dir", m.k.c.keys, "--revocation-dir", m.revDir}, extra...)
}

// straight is what a person types in a straight run.
func (m *mkbRig) straight() *rcTerm {
	if m.k.c.keys == "" {
		return crTerm(rcaPass, rcaPass, rcaPIN, mkbPIN, "yes")
	}
	return crTerm(adNewPass, rcaPass, rcaPass, rcaPIN, mkbPIN, "yes")
}

// noSecret searches the outputs, the bundle, the revocation folder and the terminal for every secret.
func (m *mkbRig) noSecret(r result, term *rcTerm) {
	m.k.c.t.Helper()
	secrets := append([]string{adNewPass, rcaPass, rcaPIN, mkbPIN}, m.sealed...)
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
		"The PIN of the root card root-b, serial 202", "The PIN of each root card of this birth is asked and checked before any key is made", "ends the run and is not asked again",
		"key B, on the root card root-a, serial 101: ", "key C, on the root card root-b, serial 202: ", "Nothing has been signed yet",
		"Any other answer stops the run", "(it is not shown)",
	} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the terminal does not say %q: %q", want, term.written)
		}
	}
	// the question shows the fingerprints that standard error shows
	for _, f := range regexp.MustCompile(`key [BC], on the card root-[ab]: ([0-9a-f]{40})`).FindAllStringSubmatch(r.stderr, -1) {
		if !strings.Contains(term.written, f[1]) {
			t.Errorf("the question does not show the fingerprint %s", f[1])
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

// mkbTyped is standard input of a person who types the first eight characters of the plan digest that was shown.
type mkbTyped struct {
	shown *bytes.Buffer
	line  io.Reader
}

func (s *mkbTyped) Read(p []byte) (int, error) {
	if s.line == nil {
		found := regexp.MustCompile(`plan digest ([0-9a-f]{64})`).FindSubmatch(s.shown.Bytes())
		if found == nil {
			return 0, io.EOF
		}
		s.line = strings.NewReader(string(found[1][:8]) + "\n")
	}
	return s.line.Read(p)
}

// A direct apply, with no saved plan, is confirmed by typing and runs to its record.
func TestAMainKeyBirthThroughTheCommandRunsDirect(t *testing.T) {
	m := mkbNew(t)
	m.k.c.now = m.k.c.now.Add(time.Second)
	term, shown := m.straight(), &bytes.Buffer{}
	r := m.run(term, func(e *Env) {
		e.Stderr = io.MultiWriter(e.Stderr, shown)
		e.Stdin, e.StdinIsTerminal = &mkbTyped{shown: shown}, true
	}, "apply", "--key-dir", m.k.c.keys, "--revocation-dir", m.revDir)
	if r.code != ExitOK || !strings.Contains(r.stderr, "is recorded") || term.asked != 6 {
		t.Fatalf("the run: (%d, %q), %d entries", int(r.code), r.stderr, term.asked)
	}
	m.noSecret(r, term)
	if h := m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// The run waits until the two root cards and no other card are connected. A person who does not change it is asked three times, and no more than
// two cards are ever opened.
func TestAMainKeyBirthThroughTheCommandWaitsForTheCards(t *testing.T) {
	m := mkbNew(t)
	m.mg[303] = mgmtcardtest.New(mgmtcardtest.Options{Serial: 303})
	for name, c := range map[string]struct {
		ports  []string
		first  uint32 // the card at port 1-1
		opens  bool
		asks   string
		refuse string
	}{
		"none": {nil, 202, false, "Put in the root card root-a, serial 101.\nPut in the root card root-b, serial 202.\nPress Enter when it is done: ",
			"were not found: no card is connected"},
		"one": {[]string{"1-2"}, 202, true, "Put in the root card root-b, serial 202.\nPress Enter when it is done: ",
			"the root card root-b, serial 202, was not found: the root card root-a, serial 101, is there"},
		"three": {[]string{"1-1", "1-2", "1-3"}, 202, false, "3 cards are connected. Leave the root cards root-a and root-b, and take out every other card.\n",
			"3 cards are connected, at USB ports 1-1, 1-2, 1-3"},
		"another card": {[]string{"1-1", "1-2"}, 303, true, "Take out the card that is neither root-a nor root-b: it takes no part in this birth.\n" +
			"Put in the root card root-b, serial 202.\n", "a card that no card file of this bundle names is there and takes no part"},
	} {
		t.Run(name, func(t *testing.T) {
			m.cardsPlugged, m.ports["1-1"] = c.ports, c.first
			term := crTerm("", "", "", "")
			opened, births := m.opened, m.births
			r := m.run(term, nil, m.flags()...)
			m.refused(r, term, ExitRefused, c.refuse)
			if term.asked != 3 || strings.Count(term.written, c.asks) != 3 || (m.opened != opened) != c.opens || m.births != births {
				t.Errorf("%d entries, %q, %d and %d openings", term.asked, term.written, m.opened-opened, m.births-births)
			}
			if strings.Contains(term.written+r.stderr, "303") {
				t.Errorf("the serial number of a foreign card is shown: %q %q", term.written, r.stderr)
			}
		})
	}
	// the same run goes on when the card is there
	m.cardsPlugged, m.ports["1-1"] = []string{"1-1", "1-2"}, 202
	term := m.straight()
	term.lines = append([][]byte{nil}, term.lines...)
	r := m.run(term, func(e *Env) {
		list := e.CardPorts
		e.CardPorts = func() ([]string, error) {
			if term.asked == 0 {
				return []string{"1-2"}, nil
			}
			return list()
		}
	}, m.flags()...)
	if r.code != ExitOK || term.asked != 7 || !strings.HasPrefix(term.written, "Put in the root card root-b, serial 202.\n") {
		t.Errorf("(%d, %q), %d entries, %q", int(r.code), r.stderr, term.asked, term.written)
	}
}

// The search of a card by its serial number: what it says when the card is found nowhere.
func TestAMainKeyBirthThroughTheCommandSearchesTheCard(t *testing.T) {
	other := openpgpapp.ErrWrongSerial
	broken := errors.New("the device gave no answer")
	cards := []*mgmtcardtest.Card{mgmtcardtest.New(mgmtcardtest.Options{Serial: 101})}
	search := func(ctx context.Context, listErr error, at map[string]error) (ceremony.ManagementSession, error) {
		list := func() ([]string, error) { return slices.Sorted(maps.Keys(at)), listErr }
		return managementBySerial(list, func(c usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
			if at[c.Port] != nil {
				return nil, at[c.Port]
			}
			return mgmtapp.Open(cards[0].Transport(), 101, o)
		})(ctx, 101)
	}
	ctx := context.Background()
	// a busy port and a broken one do not hide the card at a third
	if s, err := search(ctx, nil, map[string]error{"1-1": usbreader.ErrBusy, "1-2": broken, "1-3": nil}); err != nil || s == nil {
		t.Errorf("the card at the third port: %v", err)
	}
	if _, err := search(ctx, nil, map[string]error{"1-1": other, "1-2": other, "1-3": other}); !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Errorf("three other cards: %v", err)
	}
	_, err := search(ctx, nil, map[string]error{"1-1": usbreader.ErrBusy, "1-2": other})
	var held *ceremony.BackendError
	if !errors.As(err, &held) || !slices.Equal(held.Reasons, []string{reasonCardHeld}) ||
		!strings.HasPrefix(held.Msg, "the root card with serial number 101 was not found") ||
		!strings.Contains(held.Msg, "USB port 1-1: another program may hold the card there") || strings.Contains(held.Msg, "1-2") {
		t.Errorf("a busy port: %v", err)
	}
	// a busy third port: the card is not found, and the error says that not every port was read
	_, err = search(ctx, nil, map[string]error{"1-1": other, "1-2": other, "1-3": usbreader.ErrBusy})
	var unread *ceremony.CardUnreadPortsError
	if !errors.As(err, &unread) || !strings.HasPrefix(unread.Ports, "USB port 1-3: another program") || !errors.As(err, &held) ||
		err.Error() != held.Msg || errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Errorf("a busy third port: %v", err)
	}
	_, err = search(ctx, nil, map[string]error{"1-1": other, "1-2": broken})
	var refused *ceremony.RefusedError
	if !errors.As(err, &refused) || !slices.Equal(refused.Reasons, []string{reasonCardUnknown}) ||
		!strings.HasPrefix(refused.Msg, "the root card with serial number 101 was not found") ||
		!strings.Contains(refused.Msg, "USB port 1-2: the device gave no answer") {
		t.Errorf("another open error: %v", err)
	}
	if _, err := search(ctx, broken, nil); !errors.Is(err, broken) || !strings.Contains(err.Error(), "could not be listed") {
		t.Errorf("a list error: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := search(cancelled, nil, map[string]error{"1-1": nil}); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled context: %v", err)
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
		"an empty card port":          {slices.Concat(both, []string{"--card-port="}), "ritueel finds each card by its serial number"},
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

func TestAMainKeyBirthThroughTheCommandNeedsATerminal(t *testing.T) {
	m := mkbNew(t)
	r := m.run(nil, func(e *Env) { e.Stdin, e.StdinIsTerminal = strings.NewReader(""), false }, m.flags()...)
	m.refused(r, nil, ExitUsage, "standard input is not a terminal")
	if m.opened != 0 || m.births != 0 {
		t.Errorf("opened %d and %d", m.opened, m.births)
	}
}

func TestAMainKeyBirthThroughTheCommandWithSwappedPINsMakesNoKey(t *testing.T) {
	m := mkbNew(t)
	term := crTerm(adNewPass, rcaPass, rcaPass, mkbPIN, rcaPIN, "yes")
	r := m.run(term, nil, m.flags()...)
	m.refused(r, term, ExitBackend, "the root card root-a did not take the PIN, and one try of the PIN was used; tries of its PIN left: 2")
	if term.asked != 4 {
		t.Errorf("%d entries", term.asked)
	}
}
