package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// Every test here works on made-up ports and the model card: no device is listed or opened.

const (
	modelSerial = "87654321"
	otherSerial = openpgpapp.Serial(12345678)
)

// fakeCards is a machine with cards at some ports. It records what it was asked.
type fakeCards struct {
	ports     []string
	listErr   error
	openErr   error
	onList    func()
	lists     int
	opened    []usbreader.Choice
	options   []openpgpapp.Options
	model     *openpgpcardtest.Card
	transport *openpgpcardtest.Transport
}

func newFakeCards(ports ...string) *fakeCards {
	return &fakeCards{ports: ports, model: openpgpcardtest.New(openpgpcardtest.Options{Serial: modelSerial})}
}

func (f *fakeCards) list() ([]string, error) {
	f.lists++
	if f.onList != nil {
		f.onList()
	}
	return slices.Clone(f.ports), f.listErr
}

func (f *fakeCards) open(c usbreader.Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
	f.opened = append(f.opened, c)
	f.options = append(f.options, o)
	if f.openErr != nil {
		return nil, f.openErr
	}
	serial, err := openpgpapp.ParseSerial(c.Serial)
	if err != nil {
		return nil, err
	}
	f.transport = f.model.Transport()
	return openpgpapp.Open(f.transport, serial, o)
}

func modelNumber(t *testing.T) openpgpapp.Serial {
	t.Helper()
	n, err := openpgpapp.ParseSerial(modelSerial)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTheOneCardOrTheNamedOneIsOpened(t *testing.T) {
	for name, tc := range map[string]struct {
		port  string
		ports []string
		want  string
	}{
		"the only card":            {"", []string{"1-2.4"}, "1-2.4"},
		"the only card, named":     {"1-2.4", []string{"1-2.4"}, "1-2.4"},
		"the named one of several": {"3-1", []string{"1-2", "3-1", "3-2"}, "3-1"},
	} {
		f := newFakeCards(tc.ports...)
		s, err := cardOpening(tc.port, f.list, f.open, nil)(context.Background(), modelNumber(t))
		if err != nil || s == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := []usbreader.Choice{{Port: tc.want, Serial: modelSerial}}; !slices.Equal(f.opened, want) || f.lists != 1 {
			t.Errorf("%s: opened %v after %d lists", name, f.opened, f.lists)
		}
		if f.options[0] != (openpgpapp.Options{}) {
			t.Errorf("%s: the options are %+v", name, f.options[0])
		}
		if got := s.Identity().Serial; got != modelNumber(t) {
			t.Errorf("%s: the session is of card %s", name, got)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestNoCardIsOpenedWhenTheChoiceIsNotClear(t *testing.T) {
	for name, tc := range map[string]struct {
		port  string
		ports []string
		want  string
	}{
		"no card":                        {"", nil, "no card is connected: plug in the day-to-day card and run this command again"},
		"no card, a port named":          {"1-2", nil, `no card at USB port "1-2": no card is connected`},
		"two cards":                      {"", []string{"1-2", "3-1"}, "2 cards are connected, at USB ports 1-2, 3-1; name one with `--card-port PORT` (none was opened)"},
		"another port than the one card": {"3-1", []string{"1-2"}, `no card at USB port "3-1": one card is connected, at USB port 1-2`},
		"a port that is in no list":      {"1-2.1", []string{"1-2", "3-1"}, `no card at USB port "1-2.1": 2 cards are connected, at USB ports 1-2, 3-1`},
		"a port with control bytes":      {"1-2\x1b", []string{"1-2"}, `no card at USB port "1-2\x1b": one card is connected, at USB port 1-2`},
	} {
		f := newFakeCards(tc.ports...)
		s, err := cardOpening(tc.port, f.list, f.open, nil)(context.Background(), modelNumber(t))
		var usage UsageError
		if s != nil || !errors.As(err, &usage) || err.Error() != tc.want {
			t.Errorf("%s: %v", name, err)
		}
		if code, _ := ExitFor(err); code != ExitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
		if len(f.opened) != 0 {
			t.Errorf("%s: opened %v", name, f.opened)
		}
	}
}

func TestACardThatAnotherProgramHolds(t *testing.T) {
	f := newFakeCards("1-2")
	f.openErr = fmt.Errorf("%w: claim interface 2", usbreader.ErrBusy)
	s, err := cardOpening("", f.list, f.open, nil)(context.Background(), modelNumber(t))
	const want = "another program holds the card at USB port 1-2, such as scdaemon of GnuPG or a PC/SC service; to let go of it, " +
		"run `gpgconf --kill scdaemon` or end that service, then run this command again (ritueel does not do that for you)"
	var refused BackendRefusal
	if s != nil || !errors.As(err, &refused) || err.Error() != want || !slices.Equal(refused.Reasons, []string{"card-held"}) {
		t.Fatalf("%v", err)
	}
	if code, _ := ExitFor(err); code != ExitBackend || len(f.opened) != 1 {
		t.Errorf("exit %d, %d opens", code, len(f.opened))
	}
}

// The wanted card is named by its name and serial number; the serial number of the card that was found is not printed.
func TestAnotherCardIsRefusedWithNoSerialNumberOfItsOwn(t *testing.T) {
	f := newFakeCards("1-2")
	s, err := cardOpening("", f.list, f.open, func() string { return "day-a" })(context.Background(), otherSerial)
	want := "the card at USB port 1-2 is not the card that this ceremony is for. Put in the card day-a, serial " + otherSerial.String() +
		". The card at the port was only asked which card it is: no PIN of it was asked, and none was sent to it"
	var refused Refusal
	if s != nil || !errors.As(err, &refused) || err.Error() != want || !slices.Equal(refused.Reasons, []string{"card-unknown"}) {
		t.Fatalf("%v", err)
	}
	if code, _ := ExitFor(err); code != ExitRefused {
		t.Errorf("exit %d", code)
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v %#v", err, err)} {
		if strings.Contains(text, modelSerial) {
			t.Error("the serial number of the card at the port is in the error")
		}
	}
	if f.model.Powered() || f.transport.Closed() != 1 {
		t.Error("the other card is left open")
	}
}

func TestOtherFaultsOfTheChoiceStayWhatTheyAre(t *testing.T) {
	f := newFakeCards("1-2")
	f.listErr = errors.New("a fault of the tree")
	s, err := cardOpening("", f.list, f.open, nil)(context.Background(), modelNumber(t))
	if code, _ := ExitFor(err); s != nil || !errors.Is(err, f.listErr) || code != ExitFailure || len(f.opened) != 0 {
		t.Errorf("list: %v", err)
	}

	f = newFakeCards("1-2")
	f.openErr = usbreader.ErrNoPermission
	s, err = cardOpening("", f.list, f.open, nil)(context.Background(), modelNumber(t))
	// s == nil also holds that no nil session of the layer is given out as a session.
	if code, _ := ExitFor(err); s != nil || !errors.Is(err, usbreader.ErrNoPermission) || code != ExitFailure ||
		!strings.HasPrefix(err.Error(), "the card at USB port 1-2 could not be opened: ") {
		t.Errorf("open: %v", err)
	}
}

func TestAContextThatEndedOpensNoCard(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := newFakeCards("1-2")
	if s, err := cardOpening("", f.list, f.open, nil)(ctx, modelNumber(t)); s != nil || !errors.Is(err, context.Canceled) || f.lists != 0 || len(f.opened) != 0 {
		t.Errorf("before: %v, %d lists, opened %v", err, f.lists, f.opened)
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	f = newFakeCards("1-2")
	f.onList = cancel
	if s, err := cardOpening("", f.list, f.open, nil)(ctx, modelNumber(t)); s != nil || !errors.Is(err, context.Canceled) || len(f.opened) != 0 {
		t.Errorf("after the list: %v, opened %v", err, f.opened)
	}
}
