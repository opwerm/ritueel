package rootcard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
)

// PINMemory is what one run of the program remembers of the PINs and PUKs that a card refused or did not answer, over
// all the cards that it opens: a salted digest of each, never the value. The caller makes one for the run, as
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
	seen map[[sha256.Size]byte]struct{}
}

const pinMemoryWord = "rootcard.PINMemory(not shown)"

// String gives the fixed word.
func (*PINMemory) String() string { return pinMemoryWord }

// GoString gives the fixed word, for the %#v verb.
func (*PINMemory) GoString() string { return pinMemoryWord }

// Format writes the fixed word for every verb.
func (*PINMemory) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(pinMemoryWord)) }

// Wipe overwrites the salt and the digests. The memory is not used again: a later act refuses it.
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
		m.state = &pinState{seen: map[[sha256.Size]byte]struct{}{}}
		_, _ = rand.Read(m.state.salt[:]) // it does not fail: the program stops instead
	}
	head := binary.BigEndian.AppendUint32(append(make([]byte, 0, len(m.state.salt)+4), m.state.salt[:]...), serial)
	defer clear(head)
	return sumAndWipe(block(head, kind, value))
}

// has reports whether a value is remembered. A wiped memory remembers everything.
func (m *PINMemory) has(serial uint32, kind byte, value []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wiped {
		return true
	}
	d := m.digest(serial, kind, value)
	_, ok := m.state.seen[d]
	return ok
}

func (m *PINMemory) note(serial uint32, kind byte, value []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.wiped {
		d := m.digest(serial, kind, value)
		m.state.seen[d] = struct{}{}
	}
}

// forget drops a value: one that the card accepted, one that was not sent, or one that a change may have made right.
func (m *PINMemory) forget(serial uint32, kind byte, value []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.wiped {
		d := m.digest(serial, kind, value)
		delete(m.state.seen, d)
	}
}
