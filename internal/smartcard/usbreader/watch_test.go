//go:build linux && !android && (amd64 || arm64)

package usbreader

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"atoom.id/key/usbccid"
	"atoom.id/key/usbccid/usbccidtest"

	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
)

// The tests of the watch run on the made-up time of testing/synctest, over the made-up tree of [machine].

// set writes one attribute of the device at a port.
func (m *machine) set(port, name, value string) {
	m.t.Helper()
	if err := os.WriteFile(filepath.Join(m.sysfs, port, name), []byte(value+"\n"), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

// insert plugs a card of the maker in. number is the one that the system gives the device: another at each plugging in.
func (m *machine) insert(port, number string, card usbccidtest.Card) *usbccidtest.Device {
	m.t.Helper()
	m.write(port, "0b")
	m.set(port, "idVendor", "1050")
	m.set(port, "devnum", number)
	dev := usbccidtest.NewDevice(m.clock, card, usbccidtest.Spec{VendorID: vendorYubico})
	m.plugs[port] = &plug{dev: dev}
	return dev
}

// remove takes the device at a port out.
func (m *machine) remove(port string) {
	m.t.Helper()
	if err := os.RemoveAll(filepath.Join(m.sysfs, port)); err != nil {
		m.t.Fatal(err)
	}
}

// watched is a watch that runs, and what it told.
type watched struct {
	stop context.CancelFunc

	mu    sync.Mutex
	count int
	told  []Change
	ended bool
	err   error
}

// watch starts a watch and returns in the middle between its first look and its second. A test that sleeps for whole
// looks from there changes the tree only while nobody reads it.
func (m *machine) watch(tell func(Change)) *watched {
	w := &watched{}
	s := m.system()
	scan := s.discover
	s.discover = func(f usbccid.Filter) ([]usbccid.Candidate, error) {
		w.mu.Lock()
		w.count++
		w.mu.Unlock()
		return scan(f)
	}
	ctx, stop := context.WithCancel(m.t.Context())
	w.stop = stop
	go func() {
		err := s.watch(ctx, func(c Change) {
			w.mu.Lock()
			w.told = append(w.told, c)
			w.mu.Unlock()
			if tell != nil {
				tell(c)
			}
		})
		w.mu.Lock()
		defer w.mu.Unlock()
		w.ended, w.err = true, err
	}()
	time.Sleep(lookEvery / 2)
	return w
}

func (w *watched) looks() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.count
}

func (w *watched) end() (bool, error) {
	synctest.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ended, w.err
}

// take returns what was told since the last call.
func (w *watched) take() []Change {
	synctest.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	told := w.told
	w.told = nil
	return told
}

// words are changes as a test reads them.
func words(changes []Change) []string {
	var out []string
	for _, c := range changes {
		out = append(out, map[Kind]string{WasThere: "was there ", Came: "came ", Left: "left "}[c.Kind]+c.Plug.Port)
	}
	return out
}

func TestWatchTellsWhatCameAndWhatLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMachine(t)
		a, b := mgmtcardtest.New(mgmtcardtest.Options{Serial: 1}), mgmtcardtest.New(mgmtcardtest.Options{Serial: 2})
		m.insert(chosenPort, "4", a)
		m.write("1-1", "03") // a keyboard
		m.write("1-3", "0b") // a reader of another maker
		w := m.watch(nil)
		first := w.take()
		if got := words(first); !slices.Equal(got, []string{"was there " + chosenPort}) {
			t.Fatalf("the start: %q", got)
		}
		expect := func(what string, want ...string) []Change {
			t.Helper()
			time.Sleep(lookEvery)
			told := w.take()
			if got := words(told); !slices.Equal(got, want) {
				t.Fatalf("%s: %q, want %q", what, got, want)
			}
			return told
		}
		expect("nothing happened")

		m.insert(otherPort, "5", b)
		expect("a card came", "came "+otherPort)
		expect("and stays")

		// Both are taken out, and each is put into the port of the other, between two looks.
		m.insert(chosenPort, "6", b)
		m.insert(otherPort, "7", a)
		told := expect("they changed places", "left "+chosenPort, "left "+otherPort, "came "+chosenPort, "came "+otherPort)
		if told[0].Plug != first[0].Plug || told[2].Plug == first[0].Plug {
			t.Error("the card that left is not the one that was there, or the one that came is")
		}

		m.remove(chosenPort)
		expect("a card left", "left "+chosenPort)
		// The tree shows a device before it shows its interfaces: that is no card yet.
		m.write(chosenPort, "03")
		m.set(chosenPort, "idVendor", "1050")
		expect("half there")
		m.insert(chosenPort, "8", a)
		expect("then whole", "came "+chosenPort)

		w.stop()
		if ended, err := w.end(); !ended || !errors.Is(err, context.Canceled) {
			t.Errorf("after the stop: ended %v, %v", ended, err)
		}
		looks := w.looks()
		m.remove(chosenPort)
		expect("after the stop")
		if w.looks() != looks {
			t.Error("a watch that was stopped looked again")
		}

		if len(m.opened) != 0 || len(a.Log())+len(b.Log()) != 0 || a.Powered() || b.Powered() {
			t.Errorf("the watch opened %v", m.opened)
		}
		for port, p := range m.plugs {
			if p.dev.ClaimAttempts() != 0 || len(p.dev.Log()) != 0 {
				t.Errorf("the device at %s got something", port)
			}
		}
	})
}

func TestWatchLooksTwiceASecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newMachine(t).watch(nil)
		time.Sleep(10 * time.Second)
		if n := w.looks(); n != 21 { // the first one and 20 more
			t.Errorf("%d looks in 10 seconds", n)
		}
		w.stop()
	})
}

// A caller that is slow loses nothing: what happened in the meantime is told at the next look.
func TestWatchWaitsForItsCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMachine(t)
		m.insert(chosenPort, "4", nil)
		w := m.watch(func(Change) { time.Sleep(10 * lookEvery) })
		m.insert(otherPort, "5", nil)
		time.Sleep(9 * lookEvery)
		if told := w.take(); len(told) != 1 || w.looks() != 1 {
			t.Errorf("%d told in %d looks while the caller was busy", len(told), w.looks())
		}
		time.Sleep(2 * lookEvery)
		if got := words(w.take()); !slices.Equal(got, []string{"came " + otherPort}) {
			t.Errorf("then: %q", got)
		}
		w.stop()
		time.Sleep(10 * lookEvery)
	})
}

func TestWatchStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMachine(t)
		m.insert(chosenPort, "4", nil)
		m.insert(otherPort, "5", nil)

		ctx, stop := context.WithCancel(t.Context())
		stop()
		s := m.system()
		s.discover = func(usbccid.Filter) ([]usbccid.Candidate, error) { t.Error("it looked"); return nil, nil }
		if err := s.watch(ctx, func(Change) { t.Error("it told") }); !errors.Is(err, context.Canceled) {
			t.Errorf("stopped before the start: %v", err)
		}

		// Stopped by the caller while it hears of the first of two cards.
		ctx, stop = context.WithCancel(t.Context())
		told := 0
		if err := m.system().watch(ctx, func(Change) { told++; stop() }); !errors.Is(err, context.Canceled) || told != 1 {
			t.Errorf("stopped by the caller: told %d, %v", told, err)
		}
	})
}

// A tree that cannot be read ends the watch with an error. It is no word that the cards left.
func TestWatchThatCannotLook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMachine(t)
		m.insert(chosenPort, "4", nil)
		w := m.watch(nil)
		if err := os.RemoveAll(m.sysfs); err != nil {
			t.Fatal(err)
		}
		time.Sleep(lookEvery)
		ended, err := w.end()
		if got := words(w.take()); !slices.Equal(got, []string{"was there " + chosenPort}) || !ended || err == nil {
			t.Errorf("%q, ended %v, %v", got, ended, err)
		}
		w.stop()
	})
}
