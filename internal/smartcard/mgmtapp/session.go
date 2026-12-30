package mgmtapp

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Transport is what this layer needs from a card reader: one command in, one response out. The contract is
// that of [openpgpapp.Transport], and one reader serves both.
type Transport interface {
	PowerOn(budget time.Duration) ([]byte, error)
	Transmit(command []byte, budget time.Duration) ([]byte, error)
	PowerOff(budget time.Duration) error
	Close() error
}

// Options are the settings of a [Session].
type Options struct {
	// Budget is the time one exchange may take. Zero means [openpgpapp.DefaultBudget].
	Budget time.Duration
	// ReadOnly makes a session that cannot write.
	ReadOnly bool
}

// Session owns a [Transport] with the management application selected on the card that was named. Calls run
// one at a time.
type Session struct {
	mu       sync.Mutex
	t        Transport
	budget   time.Duration
	readOnly bool
	serial   openpgpapp.Serial
	opened   Info
	// ended is why nothing more is sent: nil while the session lives.
	ended             error
	powered, released bool
}

// The bytes of the commands. See the package comment for where they come from.
const (
	insSelect      = 0xA4
	insReadConfig  = 0x1D
	insWriteConfig = 0x1C
)

var applicationID = []byte{0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}

// The names of the operations, as an error shows them.
const (
	opSelect = "select-application"
	opRead   = "read-device-information"
	opWrite  = "write-device-configuration"
)

// Open powers the card on, selects the management application, reads the device information and returns a
// session when the card is the one that want names; another card is [openpgpapp.ErrWrongSerial] and gets
// only those reads. Open owns the transport: with an error it has closed it.
func Open(t Transport, want openpgpapp.Serial, o Options) (*Session, error) {
	if t == nil {
		return nil, ErrNoTransport
	}
	s := &Session{t: t, budget: o.Budget, readOnly: o.ReadOnly, serial: want}
	if err := s.begin(o); err != nil {
		// The cause is what the caller reads; a failed close adds nothing that they can act on.
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Session) begin(o Options) error {
	if err := s.settle(o); err != nil {
		return err
	}
	if s.serial == 0 {
		return fmt.Errorf("%w: no card was named", openpgpapp.ErrBadSerial)
	}
	if err := s.start(); err != nil {
		return err
	}
	info, err := s.read()
	if err != nil {
		return err
	}
	if info.Serial != s.serial {
		return fmt.Errorf("%w: it is %s, not %s", openpgpapp.ErrWrongSerial, info.Serial, s.serial)
	}
	s.opened = info
	return nil
}

// settle checks the options and sets the budget. Nothing is sent.
func (s *Session) settle(o Options) error {
	if o.Budget < 0 || o.Budget > openpgpapp.MaxBudget {
		return ErrBadOptions
	}
	if s.budget == 0 {
		s.budget = openpgpapp.DefaultBudget
	}
	return nil
}

// start powers the card on and selects the management application.
func (s *Session) start() error {
	if _, err := s.t.PowerOn(s.budget); err != nil {
		s.ended = ErrSessionDead
		return &LostError{Op: "power-on", Err: err}
	}
	s.powered = true
	// The answer is a text with a version. The version is read from the device information instead.
	_, err := s.send(opSelect, apdu.Command{INS: insSelect, P1: 0x04, Data: applicationID, Le: apdu.MaxShortLe})
	return err
}

// Opened is the device information that [Open] read.
func (s *Session) Opened() Info { return s.opened }

// Read reads the device information again.
func (s *Session) Read() (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended != nil {
		return Info{}, s.ended
	}
	return s.read()
}

// read reads every page of the device information.
func (s *Session) read() (Info, error) {
	var c collector
	for page := range maxPages {
		more, err := s.page(page, &c)
		if err != nil {
			return Info{}, err
		}
		if !more {
			return c.info()
		}
	}
	return Info{}, bad("there are more than %d pages", maxPages)
}

// page reads one page of the device information into c, and reports whether the card says that another follows.
func (s *Session) page(n int, c *collector) (more bool, err error) {
	data, err := s.send(opRead, apdu.Command{INS: insReadConfig, P1: byte(n), Le: apdu.MaxShortLe})
	if err != nil {
		return false, err
	}
	return c.page(data)
}

// Close powers the card off, when the session still knows it, and releases the transport. A second call does
// nothing.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released {
		return nil
	}
	s.released = true
	restarting := errors.Is(s.ended, ErrRestarting)
	var off error
	if s.powered && s.ended == nil {
		off = s.t.PowerOff(s.budget)
	}
	s.ended = ErrSessionClosed
	err := s.t.Close()
	if restarting {
		return nil // the card has left the bus or is about to, so the release can fail for that alone
	}
	return errors.Join(off, err)
}

// send sends one command and returns the data of the answer. A status word other than 9000 is a
// [*StatusError]; no answer is followed and nothing is retried. An error of the transport, or an answer that
// cannot be read, ends the session with a [*LostError].
func (s *Session) send(op string, cmd apdu.Command) ([]byte, error) {
	if s.ended != nil {
		return nil, s.ended
	}
	enc, err := cmd.Encode(false)
	if err != nil {
		return nil, err
	}
	returned := false
	defer func() {
		if !returned {
			s.ended = ErrSessionDead // the transport panicked
		}
	}()
	raw, err := s.t.Transmit(enc, s.budget)
	returned = true
	switch {
	case err != nil:
	case len(raw) > apdu.MaxShortLe+2:
		err = ErrResponseTooLong
	}
	var resp apdu.Response
	if err == nil {
		if resp, err = apdu.ParseResponse(raw); err != nil {
			err = ErrMalformedResponse
		}
	}
	// A 61xx to the write would say that the card ran it and holds more: the outcome is then not known.
	if _, more := resp.Status.MoreData(); err == nil && more && op == opWrite {
		err = &StatusError{Op: op, SW: uint16(resp.Status)}
	}
	if err != nil {
		s.ended = ErrSessionDead
		return nil, &LostError{Op: op, OutcomeUnknown: op == opWrite, Err: err}
	}
	if !resp.Status.IsSuccess() {
		return nil, &StatusError{Op: op, SW: uint16(resp.Status)}
	}
	return resp.Data, nil
}
