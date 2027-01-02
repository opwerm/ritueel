//go:build linux && !android && (amd64 || arm64)

package usbreader

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"atoom.id/key/usbccid"
	"atoom.id/key/usbccid/usbccidtest"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// theOneRead is everything that a card gets which is asked who it is: the selection of the management application and
// the read of the first page of its device information.
var theOneRead = []string{"00a4040008a00000052747111700", "001d000000"}

// seen is the card at a port, as a watch that starts now tells it.
func (m *machine) seen(port string) Plug {
	m.t.Helper()
	found, err := m.system().cards()
	if err != nil {
		m.t.Fatal(err)
	}
	now, _ := compare(nil, found)
	for _, p := range now {
		if p.Port == port {
			return p
		}
	}
	m.t.Fatalf("no card at %s", port)
	return Plug{}
}

func commands(c *mgmtcardtest.Card) []string {
	var out []string
	for _, b := range c.Log() {
		out = append(out, hex.EncodeToString(b))
	}
	return out
}

// free holds that nobody has the interface of a device: it can be claimed.
func free(t *testing.T, dev *usbccidtest.Device) {
	t.Helper()
	p, err := dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Claim(2); err != nil {
		t.Errorf("the card was not given back: %v", err)
	}
	_ = p.Close()
}

// messages counts the messages that a reader got, by their type.
func messages(dev *usbccidtest.Device) map[byte]int {
	out := map[byte]int{}
	for _, e := range dev.Log() {
		if e.Dir == usbccidtest.DirOut {
			out[e.Type]++
		}
	}
	return out
}

// A card says who it is, gets the one read and no more, and is free again. The card beside it gets nothing. A second
// question about the same plugging in is refused, and the card does not hear it.
func TestIdentifyAsksOneCardOnce(t *testing.T) {
	m := newMachine(t)
	card, beside := mgmtcardtest.New(mgmtcardtest.Options{Serial: 12345678}), mgmtcardtest.New(mgmtcardtest.Options{Serial: 2})
	dev, other := m.insert(chosenPort, "5", card), m.insert(otherPort, "4", beside)
	p := m.seen(chosenPort)

	got, err := m.system().identify(p)
	all := mgmtapp.Interface{Supported: mgmtapp.Apps(mgmtcardtest.Supported), Enabled: mgmtapp.Apps(mgmtcardtest.Supported)}
	if want := (mgmtapp.Identity{Serial: 12345678, Firmware: [3]byte{5, 7, 4}, FormFactor: 1, HasNFC: true, HasUSB: true, USB: all}); err != nil || got != want {
		t.Fatalf("%+v, %v", got, err)
	}
	if got := commands(card); !slices.Equal(got, theOneRead) {
		t.Errorf("the card got %v", got)
	}
	// 62 powers the card on, 63 off, 6F carries a command and 65 asks the reader for its state.
	to := messages(dev)
	if to[0x62] != 1 || to[0x63] != 1 || to[0x6F] != 2 || len(to) > 4 || len(to) == 4 && to[0x65] == 0 {
		t.Errorf("the reader got %v", to)
	}
	if card.Powered() {
		t.Error("the card has power still")
	}
	free(t, dev)

	claims := dev.ClaimAttempts()
	if got, err := m.system().identify(p); !errors.Is(err, ErrAsked) || got != (mgmtapp.Identity{}) {
		t.Errorf("the second question: %+v, %v", got, err)
	}
	if len(card.Log()) != 2 || dev.ClaimAttempts() != claims {
		t.Error("the second question reached the card")
	}
	if len(beside.Log()) != 0 || beside.Powered() || other.ClaimAttempts() != 0 || len(other.Log()) != 0 || slices.Contains(m.opened, otherPort) {
		t.Error("the card beside it got something")
	}

	// Taken out and put back, it is a new card at the port.
	m.insert(chosenPort, "6", card)
	if _, err := m.system().identify(m.seen(chosenPort)); err != nil {
		t.Errorf("after it was plugged in again: %v", err)
	}
}

// Another caller asked the same card between the first look at the Plug and the claim: the card is not asked twice.
func TestIdentifyTwoCallersAtOnce(t *testing.T) {
	m := newMachine(t)
	card := mgmtcardtest.New(mgmtcardtest.Options{})
	dev := m.insert(chosenPort, "4", card)
	p := m.seen(chosenPort)
	m.wrap = func(q usbccid.Port) usbccid.Port {
		m.wrap = nil
		if _, err := m.system().identify(p); err != nil {
			t.Errorf("the other caller: %v", err)
		}
		return q
	}
	if _, err := m.system().identify(p); !errors.Is(err, ErrAsked) {
		t.Errorf("the second one: %v", err)
	}
	if got := commands(card); !slices.Equal(got, theOneRead) || messages(dev)[0x62] != 1 {
		t.Errorf("the card got %v", got)
	}
	free(t, dev)
}

// stranger is a card that is not known, and counts what it gets.
type stranger struct {
	usbccidtest.Card
	got [][]byte
}

func (s *stranger) Exchange(b []byte) ([]byte, time.Duration) {
	s.got = append(s.got, slices.Clone(b))
	return s.Card.Exchange(b)
}

// Whatever a stranger's card answers, it gets nothing but the one read, or its first command when it refuses that.
func TestIdentifyAStranger(t *testing.T) {
	for name, tc := range map[string]struct {
		card usbccidtest.Card
		want error
		sent int
	}{
		"a card":                       {mgmtcardtest.New(mgmtcardtest.Options{}), nil, 2},
		"no serial number":             {mgmtcardtest.New(mgmtcardtest.Options{NoSerial: true}), mgmtapp.ErrNoSerial, 2},
		"answers in another form":      {usbccidtest.EchoCard{}, ErrNotKnown, 2},
		"has not that application":     {openpgpcardtest.New(openpgpcardtest.Options{}), ErrNotKnown, 1},
		"a serial number of two bytes": {mgmtcardtest.New(mgmtcardtest.Options{NoSerial: true, Extra: []byte{2, 2, 0, 1}}), ErrNotKnown, 2},
		"does not answer":              {slow{mgmtcardtest.New(mgmtcardtest.Options{})}, ErrNoAnswer, 1},
	} {
		m := newMachine(t)
		card := &stranger{Card: tc.card}
		dev := m.insert(chosenPort, "4", card)
		p := m.seen(chosenPort)
		got, err := m.system().identify(p)
		if !errors.Is(err, tc.want) || (err == nil) != (got != mgmtapp.Identity{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		var sent []string
		for _, b := range card.got {
			sent = append(sent, hex.EncodeToString(b))
		}
		if !slices.Equal(sent, theOneRead[:tc.sent]) {
			t.Errorf("%s: it got %v", name, sent)
		}
		free(t, dev)
		if _, err := m.system().identify(p); !errors.Is(err, ErrAsked) || len(card.got) != tc.sent {
			t.Errorf("%s: asked again: %v, %d commands", name, err, len(card.got))
		}
	}
}

// slow is a card that takes longer than a command may.
type slow struct{ usbccidtest.Card }

func (s slow) Exchange(b []byte) ([]byte, time.Duration) {
	out, _ := s.Card.Exchange(b)
	return out, time.Minute
}

// A card that could not be asked yet, because another program holds it or the system does not give the right to open it,
// got nothing. It can be asked later.
func TestIdentifyLater(t *testing.T) {
	m := newMachine(t)
	card := mgmtcardtest.New(mgmtcardtest.Options{})
	dev := m.insert(chosenPort, "4", card)
	p := m.seen(chosenPort)

	dev.HoldInterface()
	if _, err := m.system().identify(p); !errors.Is(err, ErrBusy) || dev.ClaimAttempts() != 1 {
		t.Errorf("held: %v after %d claims", err, dev.ClaimAttempts())
	}
	dev.ReleaseInterface()
	m.fail = &fs.PathError{Op: "open", Path: "node", Err: fs.ErrPermission}
	if _, err := m.system().identify(p); !errors.Is(err, ErrNoPermission) {
		t.Errorf("no right: %v", err)
	}
	if len(card.Log()) != 0 || len(dev.Log()) != 0 || card.Powered() {
		t.Error("a card that could not be asked got something")
	}
	m.fail = nil
	if got, err := m.system().identify(p); err != nil || got.Serial != 1 {
		t.Errorf("then: %+v, %v", got, err)
	}
}

// What was seen at the port is not there any more. The device that is there now is not opened.
func TestIdentifyAnotherDeviceThanTheOneThatWasSeen(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*machine)
		want   error
	}{
		"the cards changed places": {func(m *machine) {
			a, b := m.plugs[chosenPort], m.plugs[otherPort]
			m.set(chosenPort, "devnum", "6")
			m.set(otherPort, "devnum", "7")
			m.plugs[chosenPort], m.plugs[otherPort] = b, a
		}, ErrReplaced},
		"a reader of another maker": {func(m *machine) { m.set(chosenPort, "idVendor", "7777") }, ErrReplaced},
		"another model":             {func(m *machine) { m.set(chosenPort, "idProduct", "0002") }, ErrReplaced},
		"a keyboard":                {func(m *machine) { m.remove(chosenPort); m.write(chosenPort, "03") }, ErrUnplugged},
		"nothing":                   {func(m *machine) { m.remove(chosenPort) }, ErrUnplugged},
	} {
		m := newMachine(t)
		a, b := mgmtcardtest.New(mgmtcardtest.Options{Serial: 1}), mgmtcardtest.New(mgmtcardtest.Options{Serial: 2})
		m.insert(chosenPort, "4", a)
		m.insert(otherPort, "5", b)
		p := m.seen(chosenPort)
		tc.change(m)
		if got, err := m.system().identify(p); !errors.Is(err, tc.want) || got != (mgmtapp.Identity{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if len(m.opened) != 0 || len(a.Log())+len(b.Log()) != 0 {
			t.Errorf("%s: %v was opened", name, m.opened)
		}
	}

	// The device changed after the tree was read: the USB layer finds it when it opens the node.
	for fault, want := range map[error]error{usbccid.ErrWrongDevice: ErrReplaced, error(&fs.PathError{Op: "open", Path: "node", Err: fs.ErrNotExist}): ErrUnplugged} {
		m := newMachine(t)
		m.insert(chosenPort, "4", nil)
		p := m.seen(chosenPort)
		m.fail = fault
		if _, err := m.system().identify(p); !errors.Is(err, want) || !errors.Is(err, fault) {
			t.Errorf("want %v, got %v", want, err)
		}
	}
}

// The card is pulled out before each transfer in turn. The answer says so, names no card, and nothing is held.
func TestIdentifyACardThatIsPulledOut(t *testing.T) {
	run := func(at int) int {
		m := newMachine(t)
		card := mgmtcardtest.New(mgmtcardtest.Options{Serial: 12345678})
		dev := m.insert(chosenPort, "4", card)
		p := m.seen(chosenPort)
		var port *pulled
		m.wrap = func(q usbccid.Port) usbccid.Port { port = &pulled{Port: q, at: at}; return port }
		got, err := m.system().identify(p)
		if at == 1<<20 {
			if err != nil {
				t.Fatal(err)
			}
			return port.calls
		}
		if !errors.Is(err, ErrUnplugged) || got != (mgmtapp.Identity{}) {
			t.Errorf("transfer %d: %+v, %v", at, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "12345678") {
			t.Errorf("transfer %d: the error holds the serial number", at)
		}
		if sent := commands(card); len(sent) > 2 || !slices.Equal(sent, theOneRead[:len(sent)]) {
			t.Errorf("transfer %d: the card got %v", at, sent)
		}
		free(t, dev)
		if _, err := m.system().identify(p); !errors.Is(err, ErrAsked) {
			t.Errorf("transfer %d: asked again: %v", at, err)
		}
		return 0
	}
	calls := run(1 << 20)
	if calls < 8 {
		t.Fatalf("only %d transfers", calls)
	}
	for at := range calls {
		run(at)
	}
}

// Only a card that a watch told can be asked: a caller cannot name a port by hand.
func TestIdentifyWhatNoWatchTold(t *testing.T) {
	m := newMachine(t)
	m.insert(chosenPort, "4", nil)
	m.insert(otherPort, "5", nil)
	renamed := m.seen(chosenPort)
	renamed.Port = otherPort
	for _, p := range []Plug{{}, {Port: chosenPort}, renamed} {
		if _, err := m.system().identify(p); !errors.Is(err, ErrNotSeen) {
			t.Errorf("%q: %v", p.Port, err)
		}
	}
	if len(m.opened) != 0 {
		t.Errorf("%v was opened", m.opened)
	}
}
