//go:build linux && !android && (amd64 || arm64)

package usbreader

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"atoom.id/key/usbccid"
	"atoom.id/key/usbccid/usbccidtest"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// Every test here reads a made-up sysfs tree under t.TempDir() and opens simulated devices. None reads /sys and
// none opens a node of /dev; guard_test.go scans for it. The build constraint is that of usbccid.Discover, which
// works on no other system.

var _ usbccidtest.Card = (*openpgpcardtest.Card)(nil)

const (
	chosenPort = "1-2.4"
	otherPort  = "1-2.3"
)

// plug is one device of a made-up machine.
type plug struct {
	card *openpgpcardtest.Card
	dev  *usbccidtest.Device
}

// machine is a made-up host: a sysfs tree on disk and the simulated devices of its ports.
type machine struct {
	t      *testing.T
	sysfs  string
	clock  *usbccidtest.Clock
	plugs  map[string]*plug
	opened []string                        // the ports that were opened, in order
	wrap   func(usbccid.Port) usbccid.Port // nil: the port as it is
	fail   error                           // what opening a device gives, when it is set
}

func newMachine(t *testing.T) *machine {
	return &machine{t: t, sysfs: t.TempDir(), clock: usbccidtest.NewDefaultClock(), plugs: map[string]*plug{}}
}

// write makes the directory of a device in the tree, with one interface of the given class.
func (m *machine) write(port, class string) {
	m.t.Helper()
	files := map[string]string{
		"idVendor": "7777", "idProduct": "0001", "busnum": "1", "devnum": "7",
		"I/bInterfaceClass": class, "I/bInterfaceNumber": "02",
		"I/ep_02/bEndpointAddress": "02", "I/ep_02/bmAttributes": "02",
		"I/ep_82/bEndpointAddress": "82", "I/ep_82/bmAttributes": "02",
		"I/ep_83/bEndpointAddress": "83", "I/ep_83/bmAttributes": "03",
	}
	for name, value := range files {
		if name[0] == 'I' {
			name = port + ":1.2" + name[1:]
		}
		path := filepath.Join(m.sysfs, port, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			m.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			m.t.Fatal(err)
		}
	}
}

// plug puts a card into a port.
func (m *machine) plug(port string, o openpgpcardtest.Options, spec usbccidtest.Spec) *plug {
	m.t.Helper()
	m.write(port, "0b")
	c := openpgpcardtest.New(o)
	p := &plug{card: c, dev: usbccidtest.NewDevice(m.clock, c, spec)}
	m.plugs[port] = p
	return p
}

func (m *machine) system() system {
	return system{
		discover: func(f usbccid.Filter) ([]usbccid.Candidate, error) {
			return usbccid.Discover(m.sysfs, filepath.Join(m.sysfs, "no-nodes"), f)
		},
		open: func(c usbccid.Candidate) (usbccid.Port, error) {
			m.opened = append(m.opened, c.PortPath)
			if m.fail != nil {
				return nil, m.fail
			}
			p, err := m.plugs[c.PortPath].dev.Open()
			if err != nil {
				return nil, err
			}
			if m.wrap != nil {
				return m.wrap(p), nil
			}
			return p, nil
		},
		clock: m.clock,
	}
}

func (m *machine) open(port, serial string, o openpgpapp.Options) (*openpgpapp.Session, error) {
	return m.system().openCard(Choice{Port: port, Serial: serial}, o)
}

// untouched holds that a device was never opened, claimed, powered or written to.
func (m *machine) untouched(port string) {
	m.t.Helper()
	p := m.plugs[port]
	for _, o := range m.opened {
		if o == port {
			m.t.Errorf("the device at %s was opened", port)
		}
	}
	if p.dev.ClaimAttempts() != 0 || len(p.dev.Log()) != 0 || p.card.PowerCycles() != 0 || len(p.card.Log()) != 0 {
		m.t.Errorf("the device at %s got %d claims and %d transfers, and its card %d power cycles and %d commands",
			port, p.dev.ClaimAttempts(), len(p.dev.Log()), p.card.PowerCycles(), len(p.card.Log()))
	}
}

// reads calls every read of a session and returns the first error.
func reads(s *openpgpapp.Session) error {
	_, a := s.Firmware()
	_, b := s.KeySlots()
	_, c := s.PINTries()
	_, d := s.TouchSettings()
	for _, err := range []error{a, b, c, d} {
		if err != nil {
			return err
		}
	}
	return nil
}

// Two cards are plugged in. The chosen one answers every read over each kind of reader, and the other one is not
// touched, whichever of the two comes first.
func TestTheChosenCardAndNoOther(t *testing.T) {
	for name, spec := range map[string]usbccidtest.Spec{
		"extended":              {},
		"long messages":         {MaxMessageLength: 3072},
		"short":                 {ShortAPDU: true},
		"no zero-length packet": {NoZLP: true},
	} {
		for chosen, other := range map[string]string{chosenPort: otherPort, otherPort: chosenPort} {
			t.Run(name+" at "+chosen, func(t *testing.T) {
				m := newMachine(t)
				p := m.plug(chosen, openpgpcardtest.Options{Serial: "00000042"}, spec)
				p.card.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: [20]byte{1}, Touch: openpgpcardtest.TouchOn})
				m.plug(other, openpgpcardtest.Options{Serial: "00000043"}, spec)
				s, err := m.open(chosen, "42", openpgpapp.Options{ReadOnly: true, NeedExtended: !spec.ShortAPDU})
				if err != nil {
					t.Fatal(err)
				}
				if id := s.Identity(); id.Serial != 42 {
					t.Errorf("the serial number is %v", id.Serial)
				}
				if err := reads(s); err != nil {
					t.Error(err)
				}
				keys, err := s.KeySlots()
				if err != nil || keys[0].Fingerprint != [20]byte{1} || keys[0].Origin != openpgpapp.KeyGenerated || !keys[1].Empty() {
					t.Errorf("%+v, %v", keys, err)
				}
				if err := s.Close(); err != nil {
					t.Error(err)
				}
				if p.card.Powered() || p.card.PowerCycles() != 1 || p.card.OffList() != 0 {
					t.Errorf("after Close: powered %v, %d power cycles, %d commands off the list", p.card.Powered(), p.card.PowerCycles(), p.card.OffList())
				}
				m.untouched(other)
				// The interface was given back: a second session can have it.
				again, err := m.open(chosen, "42", openpgpapp.Options{ReadOnly: true})
				if err != nil {
					t.Fatalf("a second session: %v", err)
				}
				_ = again.Close()
			})
		}
	}
}

// The card at the port has another serial number: it is asked who it is, and nothing more, and given back.
func TestWrongSerial(t *testing.T) {
	m := newMachine(t)
	p := m.plug(chosenPort, openpgpcardtest.Options{Serial: "00000042"}, usbccidtest.Spec{})
	m.plug(otherPort, openpgpcardtest.Options{Serial: "00000043"}, usbccidtest.Spec{})
	s, err := m.open(chosenPort, "43", openpgpapp.Options{})
	if s != nil || !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Fatalf("%v", err)
	}
	log := p.card.Log()
	if len(log) != 2 || log[0].INS != 0xA4 || log[1].INS != 0xCA || log[1].P2 != 0x4F || p.card.Powered() {
		t.Errorf("the card got %v, powered %v", log, p.card.Powered())
	}
	m.untouched(otherPort) // though it has the serial number that was asked for
	if s, err := m.open(chosenPort, "42", openpgpapp.Options{}); err != nil {
		t.Errorf("the device was not given back: %v", err)
	} else {
		_ = s.Close()
	}
}

func TestNoCardAtThePort(t *testing.T) {
	m := newMachine(t)
	m.plug(otherPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
	m.write("1-1", "03") // a keyboard
	for _, port := range []string{chosenPort, "1-1", "1-2", "2-2.3"} {
		if _, err := m.open(port, "1", openpgpapp.Options{}); !errors.Is(err, ErrNoSuchPort) {
			t.Errorf("%s: %v", port, err)
		}
	}
	m.untouched(otherPort)
	if len(m.opened) != 0 {
		t.Errorf("%v was opened", m.opened)
	}
}

// The list names the ports of the maker's readers from the tree, and touches no device.
func TestListOpensNothing(t *testing.T) {
	m := newMachine(t)
	if ports, err := m.system().list(); err != nil || len(ports) != 0 {
		t.Errorf("an empty machine: %v, %v", ports, err)
	}
	const foreign = "1-3"
	for _, port := range []string{chosenPort, otherPort, foreign} {
		m.plug(port, openpgpcardtest.Options{}, usbccidtest.Spec{})
	}
	m.write("1-1", "03") // a keyboard of the maker
	for port, number := range map[string]string{chosenPort: "9", otherPort: "8", "1-1": "7"} {
		for name, value := range map[string]string{"idVendor": "1050", "devnum": number} {
			if err := os.WriteFile(filepath.Join(m.sysfs, port, name), []byte(value+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ports, err := m.system().list()
	if err != nil || !slices.Equal(ports, []string{otherPort, chosenPort}) {
		t.Errorf("%v, %v", ports, err)
	}
	for _, port := range []string{chosenPort, otherPort, foreign} {
		m.untouched(port)
	}
	if len(m.opened) != 0 {
		t.Errorf("%v was opened", m.opened)
	}

	// A scan that gives more than was asked for is not believed.
	s := m.system()
	s.discover = func(usbccid.Filter) ([]usbccid.Candidate, error) { return m.system().discover(usbccid.Filter{}) }
	if ports, err := s.list(); err != nil || !slices.Equal(ports, []string{otherPort, chosenPort}) {
		t.Errorf("%v, %v", ports, err)
	}
	m.sysfs = filepath.Join(m.sysfs, "missing")
	if _, err := m.system().list(); err == nil || errors.Is(err, ErrUnplugged) {
		t.Errorf("a tree that cannot be read: %v", err)
	}
}

func TestAChoiceThatIsNotOne(t *testing.T) {
	m := newMachine(t)
	m.plug(chosenPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
	for _, port := range []string{"", "1", "1-", "-1", "1-0", "0-1", "1-2.", "1-2..4", "1-2.4:1.0", "usb1", "../1-2.4", "1-2.4/", " 1-2.4", "1-2.4\n", "1-2,4"} {
		if _, err := m.open(port, "1", openpgpapp.Options{}); !errors.Is(err, ErrBadPort) {
			t.Errorf("%q: %v", port, err)
		}
	}
	for _, serial := range []string{"", "0", "x", "123456789"} {
		if _, err := m.open(chosenPort, serial, openpgpapp.Options{}); !errors.Is(err, openpgpapp.ErrBadSerial) {
			t.Errorf("%q: %v", serial, err)
		}
	}
	m.untouched(chosenPort)
}

// A scan that gives more than was asked for opens nothing.
func TestAScanThatIsNotOfThePort(t *testing.T) {
	m := newMachine(t)
	m.plug(chosenPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
	m.plug(otherPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
	s := m.system()
	all := s.discover
	for name, discover := range map[string]func(usbccid.Filter) ([]usbccid.Candidate, error){
		"both":      func(usbccid.Filter) ([]usbccid.Candidate, error) { return all(usbccid.Filter{}) },
		"the other": func(usbccid.Filter) ([]usbccid.Candidate, error) { return all(usbccid.Filter{PortPath: otherPort}) },
	} {
		s.discover = discover
		if _, err := s.openCard(Choice{Port: chosenPort, Serial: "1"}, openpgpapp.Options{}); !errors.Is(err, ErrNoSuchPort) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m.untouched(chosenPort)
	m.untouched(otherPort)
}

// Another program holds the card: one claim is tried, the card gets nothing, and nothing is retried.
func TestBusy(t *testing.T) {
	m := newMachine(t)
	p := m.plug(chosenPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
	p.dev.HoldInterface()
	if _, err := m.open(chosenPort, "1", openpgpapp.Options{}); !errors.Is(err, ErrBusy) || !errors.Is(err, usbccid.ErrBusy) {
		t.Errorf("%v", err)
	}
	if p.dev.ClaimAttempts() != 1 || len(p.dev.Log()) != 0 || p.card.PowerCycles() != 0 {
		t.Errorf("%d claims, %d transfers, %d power cycles", p.dev.ClaimAttempts(), len(p.dev.Log()), p.card.PowerCycles())
	}
	p.dev.ReleaseInterface()
	s, err := m.open(chosenPort, "1", openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// A session of ours holds it as well as any other program does.
	if _, err := m.open(chosenPort, "1", openpgpapp.Options{}); !errors.Is(err, ErrBusy) {
		t.Errorf("a second session: %v", err)
	}
	if err := reads(s); err != nil {
		t.Errorf("the first session after the refusal of the second: %v", err)
	}
	_ = s.Close()
}

func TestOpenOfTheNodeFails(t *testing.T) {
	other := errors.New("another fault")
	for want, fault := range map[error]error{
		ErrNoPermission: &fs.PathError{Op: "open", Path: "node", Err: fs.ErrPermission},
		ErrUnplugged:    &fs.PathError{Op: "open", Path: "node", Err: fs.ErrNotExist},
		other:           other,
	} {
		m := newMachine(t)
		m.plug(chosenPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
		m.fail = fault
		if s, err := m.open(chosenPort, "1", openpgpapp.Options{}); s != nil || !errors.Is(err, want) || !errors.Is(err, fault) {
			t.Errorf("want %v, got %v", want, err)
		}
	}
	m := newMachine(t)
	m.sysfs = filepath.Join(m.sysfs, "missing")
	if _, err := m.open(chosenPort, "1", openpgpapp.Options{}); err == nil {
		t.Error("a tree that cannot be read is an error")
	}
}

// pulled is a port whose device is taken out before the bulk call of the given number.
type pulled struct {
	usbccid.Port
	calls, at int
}

func (p *pulled) gone() bool { p.calls++; return p.calls > p.at }

func (p *pulled) BulkOut(ep uint8, b []byte, d time.Duration) (int, error) {
	if p.gone() {
		return 0, usbccid.ErrGone
	}
	return p.Port.BulkOut(ep, b, d)
}

func (p *pulled) BulkIn(ep uint8, b []byte, d time.Duration) (int, error) {
	if p.gone() {
		return 0, usbccid.ErrGone
	}
	return p.Port.BulkIn(ep, b, d)
}

// The device is taken out before each of the bulk calls in turn. The error says so, the session is dead, and a
// later call sends nothing.
func TestUnpluggedDuringUse(t *testing.T) {
	run := func(at int) (calls int) {
		m := newMachine(t)
		p := m.plug(chosenPort, openpgpcardtest.Options{}, usbccidtest.Spec{})
		var port *pulled
		m.wrap = func(q usbccid.Port) usbccid.Port { port = &pulled{Port: q, at: at}; return port }
		s, err := m.open(chosenPort, "1", openpgpapp.Options{})
		if err == nil {
			err = reads(s)
			if err != nil {
				if !s.Dead() {
					t.Errorf("call %d: the session lives", at)
				}
				before, sent := port.calls, len(p.card.Log())
				if e := reads(s); !errors.Is(e, openpgpapp.ErrSessionDead) || port.calls != before || len(p.card.Log()) != sent {
					t.Errorf("call %d: a dead session sent something (%v)", at, e)
				}
			}
			calls = port.calls
			_ = s.Close()
		}
		if at < 1<<20 && !errors.Is(err, ErrUnplugged) {
			t.Errorf("call %d: %v", at, err)
		}
		if at == 1<<20 && err != nil {
			t.Fatal(err)
		}
		return calls
	}
	calls := run(1 << 20)
	if calls < 20 {
		t.Fatalf("only %d bulk calls", calls)
	}
	for at := range calls {
		run(at)
	}
}

// A card that is slower than the budget of a command ends the session: what it did is not known.
func TestNoAnswerInTime(t *testing.T) {
	m := newMachine(t)
	p := m.plug(chosenPort, openpgpcardtest.Options{Latency: 3 * time.Second}, usbccidtest.Spec{})
	if s, err := m.open(chosenPort, "1", openpgpapp.Options{Budget: time.Second}); s != nil || !errors.Is(err, ErrNoAnswer) || !errors.Is(err, openpgpapp.ErrSessionDead) {
		t.Errorf("%v", err)
	}
	if n := len(p.card.Log()); n != 1 {
		t.Errorf("the card got %d commands", n)
	}
	s, err := m.open(chosenPort, "1", openpgpapp.Options{Budget: 10 * time.Second})
	if err != nil {
		t.Fatalf("with time enough: %v", err)
	}
	_ = s.Close()
}

func TestNoExtendedLengths(t *testing.T) {
	for name, tc := range map[string]struct {
		card openpgpcardtest.Options
		spec usbccidtest.Spec
	}{
		"the reader": {openpgpcardtest.Options{}, usbccidtest.Spec{ShortAPDU: true}},
		"the card":   {openpgpcardtest.Options{NoExtended: true}, usbccidtest.Spec{}},
	} {
		m := newMachine(t)
		p := m.plug(chosenPort, tc.card, tc.spec)
		if s, err := m.open(chosenPort, "1", openpgpapp.Options{NeedExtended: true}); s != nil || !errors.Is(err, openpgpapp.ErrNoExtended) || p.card.Powered() {
			t.Errorf("%s: %v, powered %v", name, err, p.card.Powered())
		}
		s, err := m.open(chosenPort, "1", openpgpapp.Options{})
		if err != nil {
			t.Fatalf("%s: a session that does not need them: %v", name, err)
		}
		if err := reads(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		_ = s.Close()
	}
}
