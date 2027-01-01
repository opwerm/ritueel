package openpgpcardtest

import (
	"errors"
	"sync"
	"time"
)

var (
	// ErrUnplugged is the error of a [Transport] whose card was taken out.
	ErrUnplugged = errors.New("openpgpcardtest: the card is unplugged")
	// ErrNoAnswer is the error of a command that took the card longer than its budget. The card has
	// carried it out.
	ErrNoAnswer = errors.New("openpgpcardtest: no answer within the budget")
	// ErrOccupied is the error of a card that another program holds ([Card.Occupy]).
	ErrOccupied = errors.New("openpgpcardtest: another program holds the card")
	// ErrMisuse marks a call that no reader serves: after Close, or a command to a card without power.
	ErrMisuse = errors.New("openpgpcardtest: the call does not fit the state of the reader")
)

// longestShort is the largest command of a reader that takes short commands only.
const longestShort = 4 + 1 + 255 + 1

// Transport is a reader with the card in it and no USB between. Its methods are those that package
// openpgpapp asks of a transport. No time passes: a command that takes the card longer than its budget is
// [ErrNoAnswer].
type Transport struct {
	mu        sync.Mutex
	card      *Card
	short     bool
	closed    int
	unplugged bool
	left      int // the commands that are answered before the card is unplugged; negative is no limit
	delivered bool
}

// Transport returns a reader that holds the card and takes extended commands.
func (c *Card) Transport() *Transport { return &Transport{card: c, left: -1} }

// ShortTransport returns a reader that takes short commands only.
func (c *Card) ShortTransport() *Transport { return &Transport{card: c, short: true, left: -1} }

// UnplugAfter takes the card out after n more commands: the one after them is lost.
func (t *Transport) UnplugAfter(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.left, t.delivered = n, false
}

// UnplugAnswerAfter is [Transport.UnplugAfter] for a card that carries out the one command more and is taken out before
// its answer arrives.
func (t *Transport) UnplugAnswerAfter(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.left, t.delivered = n, true
}

// Closed is the number of calls of Close.
func (t *Transport) Closed() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

func (t *Transport) usable() error {
	switch {
	case t.closed > 0:
		return ErrMisuse
	case t.unplugged:
		return ErrUnplugged
	}
	return nil
}

// PowerOn powers the card and returns its answer to reset.
func (t *Transport) PowerOn(time.Duration) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.usable(); err != nil {
		return nil, err
	}
	if t.card.isOccupied() {
		return nil, ErrOccupied
	}
	return t.card.PowerOn(), nil
}

// PowerOff powers the card off.
func (t *Transport) PowerOff(time.Duration) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.usable(); err != nil {
		return err
	}
	t.card.PowerOff()
	return nil
}

// Transmit sends one command and returns the answer.
func (t *Transport) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.usable(); err != nil {
		return nil, err
	}
	if !t.card.Powered() || (t.short && len(command) > longestShort) {
		return nil, ErrMisuse
	}
	if t.left == 0 {
		if t.delivered {
			t.card.Exchange(command)
		}
		t.unplugged = true
		t.card.PowerOff()
		return nil, ErrUnplugged
	}
	if t.left > 0 {
		t.left--
	}
	out, wait := t.card.Exchange(command)
	if wait > budget {
		return nil, ErrNoAnswer
	}
	return out, nil
}

// Close gives the reader back. The card keeps its power, as behind a real reader.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed++
	return nil
}

// ExtendedAPDU reports whether the reader takes extended commands.
func (t *Transport) ExtendedAPDU() bool { return !t.short }
