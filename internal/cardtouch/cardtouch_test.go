package cardtouch

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"atoom.id/key/usbhid"
	"atoom.id/key/usbhid/ctaphid"
	"atoom.id/key/usbhid/usbhidtest"
)

// The CTAPHID command WINK, which is never sent.
const hidWink = 0x08

// sim are simulated passkey sides, by port.
type sim struct {
	clock *usbhidtest.Clock
	keys  map[string]*usbhidtest.Key
	fail  map[string]error
}

func newSim() *sim {
	return &sim{clock: usbhidtest.NewClock(), keys: map[string]*usbhidtest.Key{}, fail: map[string]error{}}
}

// card puts a simulated key at a port. Its clock is virtual, so each frame waits a moment of real time.
func (s *sim) card(port string, serial uint32, spec usbhidtest.Spec) Card {
	spec.Serial = serial
	k := usbhidtest.NewKey(s.clock, spec)
	k.OnFrame(func(int) { time.Sleep(time.Millisecond) })
	s.keys[port] = k
	return Card{At: At{Port: port}, Serial: serial}
}

func (s *sim) Open(at At) (*usbhid.Device, ctaphid.Clock, error) {
	if err := s.fail[at.Port]; err != nil {
		return nil, nil, err
	}
	k := s.keys[at.Port]
	if k == nil {
		return nil, nil, errNotThere
	}
	return k.Device(), s.clock, nil
}

// closed checks that every device was closed, that no card blinks and that no WINK was sent.
func (s *sim) closed(t *testing.T) {
	t.Helper()
	for port, k := range s.keys {
		if len(k.Sent()) > 0 && !k.Closed() {
			t.Errorf("%s is still open", port)
		}
		for _, m := range k.Sent() {
			if m.Cmd == hidWink {
				t.Errorf("%s got a WINK", port)
			}
		}
	}
}

func soon(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(t.Context(), d)
}

// run blinks and does then when n cards wait.
func run(ctx context.Context, side Side, cards []Card, n int, then func()) []State {
	waiting := 0
	return Blink(ctx, side, cards, func(_ int, s State) {
		if s == Waiting {
			if waiting++; waiting == n && then != nil {
				go then()
			}
		}
	})
}

func want(t *testing.T, got []State, states ...State) {
	t.Helper()
	if len(got) != len(states) {
		t.Fatalf("states %v, want %v", got, states)
	}
	for i := range got {
		if got[i] != states[i] {
			t.Errorf("states %v, want %v", got, states)
			return
		}
	}
}

func TestATouchPicksOneCardOfThree(t *testing.T) {
	before := runtime.NumGoroutine()
	s := newSim()
	cards := []Card{s.card("1-1", 11, usbhidtest.Spec{}), s.card("1-2", 22, usbhidtest.Spec{}), s.card("1-3", 33, usbhidtest.Spec{})}
	ctx, cancel := soon(t, 10*time.Second)
	defer cancel()
	want(t, run(ctx, s, cards, 3, s.keys["1-2"].Touch), Waited, Touched, Waited)
	for port, k := range s.keys {
		if k.Waiting() {
			t.Errorf("%s still blinks", port)
		}
	}
	s.closed(t)
	for end := time.Now().Add(2 * time.Second); runtime.NumGoroutine() > before && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines stayed", n-before)
	}
}

func TestACancelEndsEveryRequest(t *testing.T) {
	s := newSim()
	cards := []Card{s.card("1-1", 11, usbhidtest.Spec{}), s.card("1-2", 22, usbhidtest.Spec{})}
	ctx, cancel := soon(t, 10*time.Second)
	want(t, run(ctx, s, cards, 2, cancel), Waited, Waited)
	s.closed(t)
}

func TestNoTouchEndsAtTheDeadline(t *testing.T) {
	s := newSim()
	cards := []Card{s.card("1-1", 11, usbhidtest.Spec{})}
	ctx, cancel := soon(t, 300*time.Millisecond)
	defer cancel()
	want(t, Blink(ctx, s, cards, nil), Waited)
	s.closed(t)
}

func TestWhatCannotBlink(t *testing.T) {
	s := newSim()
	other := s.card("1-1", 11, usbhidtest.Spec{})
	other.Serial = 99 // the smart card side said another number
	none := s.card("1-2", 22, usbhidtest.Spec{NoSerial: true})
	busy := s.card("1-3", 33, usbhidtest.Spec{})
	s.keys["1-3"].Occupy(true)
	gone := Card{At: At{Port: "1-4"}, Serial: 44}
	locked := Card{At: At{Port: "1-5"}, Serial: 55}
	s.fail["1-5"] = &fs.PathError{Op: "open", Path: "hidraw0", Err: fs.ErrPermission}
	taken := Card{At: At{Port: "1-6"}, Serial: 66}
	s.fail["1-6"] = usbhid.ErrBusyElsewhere
	last := s.card("1-7", 77, usbhidtest.Spec{})
	ctx, cancel := soon(t, 10*time.Second)
	defer cancel()
	got := run(ctx, s, []Card{other, none, busy, gone, locked, taken, last}, 1, s.keys["1-7"].Touch)
	want(t, got, Cannot, Cannot, Busy, Cannot, NoAccess, Busy, Touched)
	s.closed(t)
	for _, port := range []string{"1-1", "1-2"} {
		if s.keys[port].Waiting() {
			t.Errorf("%s was asked to blink", port)
		}
	}
}

func TestAPulledOutCard(t *testing.T) {
	s := newSim()
	cards := []Card{s.card("1-1", 11, usbhidtest.Spec{}), s.card("1-2", 22, usbhidtest.Spec{})}
	ctx, cancel := soon(t, 10*time.Second)
	defer cancel()
	want(t, run(ctx, s, cards, 2, func() {
		s.keys["1-1"].Unplug()
		s.keys["1-2"].Touch()
	}), Cannot, Touched)
	s.closed(t)
}

// A key that lost its answer is said to be stuck, and the program does not wait for it for ever.
func TestAKeyThatNoLongerHears(t *testing.T) {
	s := newSim()
	cards := []Card{s.card("1-1", 11, usbhidtest.Spec{Quiet: true})}
	ctx, cancel := soon(t, 500*time.Millisecond)
	defer cancel()
	got := Blink(ctx, s, cards, nil)
	want(t, got, Stuck)
	s.closed(t)
}

// usbTree is a made-up sysfs tree with one card.
func usbTree(t *testing.T, port string, bus, address string) (string, string) {
	t.Helper()
	sys, dev := t.TempDir(), t.TempDir()
	write := func(path, text string) {
		t.Helper()
		full := filepath.Join(sys, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(port+"/idVendor", "1050\n")
	write(port+"/idProduct", "0407\n")
	write(port+"/busnum", bus+"\n")
	write(port+"/devnum", address+"\n")
	in := port + "/" + port + ":1.1"
	write(in+"/bInterfaceClass", "03\n")
	write(in+"/bInterfaceNumber", "01\n")
	hid := in + "/0003:1050:0407.0001"
	write(hid+"/report_descriptor", "\x06\xd0\xf1\x09\x01\xa1\x01\xc0")
	write(hid+"/hidraw/hidraw0/dev", "240:0\n")
	if err := os.WriteFile(filepath.Join(dev, "hidraw0"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return sys, dev
}

func TestTheCardIsFoundByItsPlace(t *testing.T) {
	sys, dev := usbTree(t, "1-2", "1", "7")
	where := tree{sys: sys, dev: dev}
	// the node of the made-up tree is a file: it is found and refused
	if _, _, err := where.Open(At{Port: "1-2", Bus: 1, Address: 7}); !errors.Is(err, usbhid.ErrNotHIDNode) {
		t.Errorf("found: %v", err)
	}
	for name, at := range map[string]At{
		"another port":                       {Port: "1-3", Bus: 1, Address: 7},
		"the same port after a new plugging": {Port: "1-2", Bus: 1, Address: 6},
		"another bus":                        {Port: "1-2", Bus: 2, Address: 7},
		"no port":                            {},
	} {
		if _, _, err := where.Open(at); !errors.Is(err, errNotThere) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheComputerIsNotReachedByATest(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	_, _, _ = Host().Open(At{Port: "1-1"})
}
