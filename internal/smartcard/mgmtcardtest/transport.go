package mgmtcardtest

import (
	"errors"
	"sync"
	"time"
)

var (
	// ErrUnplugged is the error of a [Transport] whose card is gone.
	ErrUnplugged = errors.New("mgmtcardtest: the card is unplugged")
	// ErrMisuse marks a call after Close, or a command to a card without power.
	ErrMisuse = errors.New("mgmtcardtest: the call does not fit the state of the reader")
)

// Stop is what goes wrong at one command.
type Stop int

// The stops.
const (
	// GoneBefore takes the card out before it gets the command.
	GoneBefore Stop = iota + 1
	// GoneAfter lets the card carry out the command and loses the answer.
	GoneAfter
	// Refuses answers 6985 and the card does nothing.
	Refuses
	// Short answers one byte, after the card carried out the command.
	Short
)

// Transport is a reader with the card in it and no USB between.
type Transport struct {
	mu           sync.Mutex
	card         *Card
	stop         Stop
	at, n        int
	gone         bool
	closed, offs int
}

// Transport returns a reader that holds the card.
func (c *Card) Transport() *Transport { return &Transport{card: c} }

// StopAt makes the command with the index at (0 is the first) go wrong.
func (t *Transport) StopAt(at int, s Stop) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.at, t.stop = at, s
}

// Closed is the number of calls of Close, and PoweredOff that of PowerOff.
func (t *Transport) Closed() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// PoweredOff is the number of calls of PowerOff.
func (t *Transport) PoweredOff() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.offs
}

// PowerOn powers the card.
func (t *Transport) PowerOn(time.Duration) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed > 0 {
		return nil, ErrMisuse
	}
	if t.gone {
		return nil, ErrUnplugged
	}
	return t.card.PowerOn(), nil
}

// PowerOff powers the card off.
func (t *Transport) PowerOff(time.Duration) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.offs++
	if t.gone || t.card.Restarting() {
		return ErrUnplugged
	}
	t.card.PowerOff()
	return nil
}

// Transmit sends one command and returns the answer. After a restart the card is gone from this reader.
func (t *Transport) Transmit(command []byte, _ time.Duration) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.closed > 0:
		return nil, ErrMisuse
	case t.gone || t.card.Restarting():
		return nil, ErrUnplugged
	case !t.card.Powered():
		return nil, ErrMisuse
	}
	stop := Stop(0)
	if t.n == t.at {
		stop = t.stop
	}
	t.n++
	switch stop {
	case GoneBefore:
		t.gone = true
		return nil, ErrUnplugged
	case Refuses:
		return []byte{0x69, 0x85}, nil
	}
	out, _ := t.card.Exchange(command)
	switch stop {
	case GoneAfter:
		t.gone = true
		return nil, ErrUnplugged
	case Short:
		return out[:1], nil
	}
	return out, nil
}

// Close gives the reader back. It fails when the card is gone, as a real reader can.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed++
	if t.gone || t.card.Restarting() {
		return ErrUnplugged
	}
	return nil
}
