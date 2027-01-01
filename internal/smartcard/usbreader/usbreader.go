package usbreader

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"time"

	"atoom.id/key/usbccid"
	"atoom.id/key/usbccid/ccid"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

var (
	// ErrBadPort marks a port that is not written as Linux names one. No device was looked at.
	ErrBadPort = errors.New("usbreader: not the name of a USB port, such as 1-2.4")
	// ErrNoSuchPort marks a port with no card reader in it: nothing is plugged in there, or a device that
	// has no smart-card interface.
	ErrNoSuchPort = errors.New("usbreader: no card at this USB port")
	// ErrNoPermission marks a device that this user may not open. A rule of the system (udev) gives the right.
	ErrNoPermission = errors.New("usbreader: this user may not open the USB device")
	// ErrBusy marks a card that another program holds. Nothing was sent to the card, and the other program
	// keeps it.
	ErrBusy = errors.New("usbreader: another program holds the card, such as scdaemon of GnuPG (`gpgconf --kill scdaemon` ends it) or a PC/SC service")
	// ErrUnplugged marks a card that is gone: it was taken out, or the device failed for good. What the
	// last command did is not known.
	ErrUnplugged = errors.New("usbreader: the card was unplugged")
	// ErrNoAnswer marks a card that gave no answer within the budget of a command. The card may have
	// carried it out.
	ErrNoAnswer = errors.New("usbreader: the card gave no answer in time")
)

// Choice names one card. Both members are required.
type Choice struct {
	// Port is the USB port, as Linux names it, for example 1-2.4.
	Port string
	// Serial is the serial number of the card, 1 to 10 decimal digits.
	Serial string
}

// Open opens the chosen card and returns a session on its OpenPGP application. The session has checked the
// serial number and owns the device: [openpgpapp.Session.Close] powers the card off and gives it back.
//
// The errors that a caller tells apart, with errors.Is, are those of this package, [openpgpapp.ErrBadSerial],
// [openpgpapp.ErrWrongSerial] and [openpgpapp.ErrNoExtended]. After any error nothing is held. On a system
// other than Linux on amd64 or arm64 the error wraps [usbccid.ErrNotSupported].
//
// A test never calls Open: a machine that runs the tests may have a card in daily use plugged in. A test of
// this package scans for it.
func Open(c Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
	return host().openCard(c, o)
}

// OpenManagement is [Open] for the management application: it returns a session of package mgmtapp on the
// chosen card. The errors are those of [Open] and of [mgmtapp.Open]. A test never calls it.
func OpenManagement(c Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
	return host().openManagement(c, o)
}

// OpenForReset opens the chosen card for a reset of its OpenPGP application: see [mgmtapp.OpenForReset]. The card is
// claimed once, for both of its applications, until the session is closed. The errors are those of [Open] and of
// [mgmtapp.OpenForReset]. A test never calls it.
func OpenForReset(c Choice, o openpgpapp.Options) (mgmtapp.Info, *openpgpapp.ResetSession, error) {
	return host().openForReset(c, o)
}

// host is the real machine.
func host() system {
	return system{
		discover: usbccid.DiscoverHost,
		open: func(c usbccid.Candidate) (usbccid.Port, error) {
			d, err := c.Open()
			if err != nil {
				return nil, err // not d: a nil *Device in a Port is not a nil Port
			}
			return d, nil
		},
	}
}

func (s system) openManagement(c Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
	serial, r, err := s.claim(c)
	if err != nil {
		return nil, err
	}
	return mgmtapp.Open(r, serial, o)
}

func (s system) openForReset(c Choice, o openpgpapp.Options) (mgmtapp.Info, *openpgpapp.ResetSession, error) {
	serial, r, err := s.claim(c)
	if err != nil {
		return mgmtapp.Info{}, nil, err
	}
	return mgmtapp.OpenForReset(r, serial, o)
}

// vendorYubico is the number of the maker Yubico in the USB tree (idVendor).
const vendorYubico = 0x1050

// List returns the names of the USB ports that hold a device of the maker Yubico with a smart-card interface, each
// as [Choice] takes it, in the order of the USB tree. It reads the tree of the system (sysfs) and nothing else: no
// device is opened, claimed or asked, so a card in daily use is not disturbed. The list says nothing about which
// card sits in a port, because the tree holds no serial number, and it chooses none.
//
// No port is an empty list and no error. On a system other than Linux on amd64 or arm64 the error wraps
// [usbccid.ErrNotSupported]. A test never calls List, as it never calls [Open].
func List() ([]string, error) { return system{discover: usbccid.DiscoverHost}.list() }

func (s system) list() ([]string, error) {
	found, err := s.cards()
	if err != nil {
		return nil, err
	}
	var ports []string
	for _, c := range found {
		ports = append(ports, c.PortPath)
	}
	return ports, nil
}

// cards returns the devices of the maker with a smart-card interface, from the USB tree alone.
func (s system) cards() ([]usbccid.Candidate, error) {
	found, err := s.discover(usbccid.Filter{VendorID: vendorYubico})
	if err != nil {
		return nil, fmt.Errorf("usbreader: the USB ports were not read: %w", err)
	}
	var cards []usbccid.Candidate
	for _, c := range found {
		// A port that Open would refuse is no choice.
		if c.VendorID == vendorYubico && portName.MatchString(c.PortPath) {
			cards = append(cards, c)
		}
	}
	return cards, nil
}

// system is the machine that the devices are on: the real one in the exported functions, a made-up one in the tests.
type system struct {
	discover func(usbccid.Filter) ([]usbccid.Candidate, error)
	open     func(usbccid.Candidate) (usbccid.Port, error)
	clock    ccid.Clock // nil is the real clock
}

// portName is how Linux names a USB port.
var portName = regexp.MustCompile(`^[1-9][0-9]{0,2}-[1-9][0-9]{0,2}(\.[1-9][0-9]{0,2})*$`)

func (s system) openCard(c Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
	serial, r, err := s.claim(c)
	if err != nil {
		return nil, err
	}
	return openpgpapp.Open(r, serial, o)
}

// claim reads the choice and opens the reader of the named port, and of no other. The serial number is not
// yet compared with the card: the session that takes the reader does that.
func (s system) claim(c Choice) (openpgpapp.Serial, *reader, error) {
	serial, err := openpgpapp.ParseSerial(c.Serial)
	if err != nil {
		return 0, nil, err
	}
	if !portName.MatchString(c.Port) {
		return 0, nil, fmt.Errorf("%w: %q", ErrBadPort, c.Port)
	}
	found, err := s.discover(usbccid.Filter{PortPath: c.Port})
	if err != nil {
		return 0, nil, translate(err)
	}
	// A port holds one device. The name is compared again: nothing but the chosen port is ever opened.
	if len(found) != 1 || found[0].PortPath != c.Port {
		return 0, nil, fmt.Errorf("%w: %s", ErrNoSuchPort, c.Port)
	}
	r, err := s.openReader(found[0])
	if err != nil {
		return 0, nil, err
	}
	return serial, r, nil
}

// openReader opens one device and claims its smart-card interface. The card gets nothing yet.
func (s system) openReader(c usbccid.Candidate) (*reader, error) {
	port, err := s.open(c)
	if err != nil {
		return nil, translate(err)
	}
	// From here the reader owns the port and closes it on every error.
	r, err := ccid.Open(port, ccid.Options{Candidate: &c, Clock: s.clock})
	if err != nil {
		return nil, translate(err)
	}
	return &reader{r: r}, nil
}

// reader is the CCID reader as a [openpgpapp.Transport]. It is not exported, so that no caller holds a card
// whose serial number was not checked.
type reader struct{ r *ccid.Reader }

var _ openpgpapp.Transport = (*reader)(nil)

func (r *reader) PowerOn(budget time.Duration) ([]byte, error) {
	atr, err := r.r.PowerOn(budget)
	return atr, translate(err)
}

func (r *reader) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	resp, err := r.r.Transmit(command, budget)
	return resp, translate(err)
}

func (r *reader) PowerOff(budget time.Duration) error { return translate(r.r.PowerOff(budget)) }

func (r *reader) Close() error { return translate(r.r.Close()) }

func (r *reader) ExtendedAPDU() bool { return r.r.Info().ExtendedAPDU }

// translate puts the error of this package in front of an error of the USB transport that has one. The
// texts of the transport hold numbers of the messages and never a byte of a command.
func translate(err error) error {
	var is error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, usbccid.ErrBusy):
		is = ErrBusy
	case errors.Is(err, usbccid.ErrGone), errors.Is(err, fs.ErrNotExist):
		is = ErrUnplugged // a node that is not there any more was there when the tree was read
	case errors.Is(err, fs.ErrPermission):
		is = ErrNoPermission
	case errors.Is(err, ccid.ErrBudgetExhausted), errors.Is(err, usbccid.ErrTimeout):
		is = ErrNoAnswer
	default:
		return fmt.Errorf("usbreader: %w", err)
	}
	return fmt.Errorf("%w: %w", is, err)
}
