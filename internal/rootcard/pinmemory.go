package rootcard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
)

// PINMemory is what one run of the program remembers of the PINs and PUKs that a card refused, that a test sent and got
// no answer to, or that a change sent and could not settle, over all the cards that it opens: a salted digest of each,
// never the value. The caller makes one for the run, as
// new(PINMemory), gives it to every act by hand ([Card.TestPINByHand] and the others) and calls [PINMemory.Wipe] at
// the end of the run. It prints as a fixed word. It is safe for use from several goroutines.
//
// Only the acts by hand fill and ask it. A value that [Card.CheckPIN], [Card.Unlock] or an adoption sent is not in it.
type PINMemory struct {
	mu    sync.Mutex
	state *pinState // behind a pointer, so that a copy that is printed shows an address and no more
	wiped bool
}

type pinState struct {
	salt [32]byte
	seen map[[sha256.Size]byte]pinMark
}

// pinMark is what is known of one value.
type pinMark byte

const (
	markNone pinMark = iota
	// markRefused: the card refused it, or a test of it was not answered. It is not sent again.
	markRefused
	// markDoubtful: a change sent it, and nothing says what the card made of it. It is sent again only after a yes.
	markDoubtful
	// markAllowed: the person said yes to one more send of a doubtful value.
	markAllowed
)

const pinMemoryWord = "rootcard.PINMemory(not shown)"

// String gives the fixed word.
func (*PINMemory) String() string { return pinMemoryWord }

// GoString gives the fixed word, for the %#v verb.
func (*PINMemory) GoString() string { return pinMemoryWord }

// Format writes the fixed word for every verb.
func (*PINMemory) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(pinMemoryWord)) }

// Wipe overwrites the salt and drops the digests, which say nothing without it. The memory is not used again: a later
// act refuses it.
func (m *PINMemory) Wipe() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != nil {
		clear(m.state.salt[:])
		clear(m.state.seen)
		m.state = nil
	}
	m.wiped = true
}

func (m *PINMemory) ended() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wiped
}

// digest is the digest of one value of one card. m.mu is held. The buffer with the value is wiped.
func (m *PINMemory) digest(serial uint32, kind byte, value []byte) [sha256.Size]byte {
	if m.state == nil {
		m.state = &pinState{seen: map[[sha256.Size]byte]pinMark{}}
		_, _ = rand.Read(m.state.salt[:]) // it does not fail: the program stops instead
	}
	head := binary.BigEndian.AppendUint32(append(make([]byte, 0, len(m.state.salt)+4), m.state.salt[:]...), serial)
	defer clear(head)
	return sumAndWipe(block(head, kind, value))
}

// PersonSaysSendAgain is the yes of the person to one more send of a value that is doubtful ([ErrDoubtful]): the PIN,
// or with puk the PUK, of the card with the serial number. A caller makes it from the answer of a person, for the value
// that they typed after it, and never by itself. It is good for one send. A value that a card refused stays refused,
// and a value that is not doubtful is not changed. The value is the caller's.
func (m *PINMemory) PersonSaysSendAgain(serial uint32, puk bool, value []byte) {
	kind := byte(kindPIN)
	if puk {
		kind = kindPUK
	}
	if m.mark(serial, kind, value) == markDoubtful {
		m.set(serial, kind, value, markAllowed)
	}
}

// mark gives what is known of a value. A wiped memory refuses everything.
func (m *PINMemory) mark(serial uint32, kind byte, value []byte) pinMark {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wiped {
		return markRefused
	}
	d := m.digest(serial, kind, value)
	return m.state.seen[d]
}

// set remembers what is known of a value, and drops the value for [markNone].
func (m *PINMemory) set(serial uint32, kind byte, value []byte, mark pinMark) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wiped {
		return
	}
	d := m.digest(serial, kind, value)
	if mark == markNone {
		delete(m.state.seen, d)
		return
	}
	m.state.seen[d] = mark
}
