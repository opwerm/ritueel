package rootcard

import (
	"errors"
	"fmt"
)

// This file holds what a caller says about one card before an act by hand: that ritueel keeps its PUK in no sealed
// file, and what the management application of the card says its PIN is.

var (
	// ErrPINNotAlone marks an act by hand on a card of which nothing shows that its PIV PIN stands alone: no word, the
	// word of another card, a form that is not known, or a Bio Multi-protocol key. Nothing was sent.
	ErrPINNotAlone = errors.New("rootcard: nothing shows that the PIV PIN of this card stands alone, and nothing was sent: " +
		"on a Bio Multi-protocol key the same PIN also opens the website part")
	// ErrFIPS marks an act by hand on a key of the FIPS series. Nothing was sent.
	ErrFIPS = errors.New("rootcard: a FIPS key is not supported yet, and nothing was sent")
)

// NotKept is the word of the caller that ritueel keeps the PUK of one card in no sealed file: the list of the person
// was read, and no bundle has such a file for the card. Without it the PUK is not changed by hand, and it is good for
// the card with that serial number only. The zero value is the word of nobody, so a caller that does not know says
// nothing. It prints a fixed word, with no digit of the serial number: a window adds what it shows.
type NotKept struct {
	serial *uint32 // behind a pointer, so that a struct that holds the word does not print the number
}

// NotKeptByRitueel is that word for the card with the serial number.
func NotKeptByRitueel(serial uint32) NotKept { return NotKept{serial: &serial} }

// Format writes the fixed word for every verb.
func (NotKept) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("rootcard.NotKept(not shown)")) }

func (w NotKept) of(serial uint32) bool { return w.serial != nil && serial != 0 && *w.serial == serial }

// Covers is true when the word is that for the card with the serial number.
func (w NotKept) Covers(serial uint32) bool { return w.of(serial) }

// The form factors of the management application (yubikit/core: FORM_FACTOR) that have a PIV PIN of their own: the
// keychain and nano keys with USB-A, USB-C or Lightning. 6 and 7 are the Bio keys.
const (
	firstPlainForm = 0x01
	lastPlainForm  = 0x05
)

// PINAlone is the word that the PIV PIN of one card stands alone, made from what the management application of the
// card says. Every act by hand needs it. The zero value is the word of nobody. It prints a fixed word, with no digit of
// the serial number.
type PINAlone struct {
	serial *uint32
	alone  bool
	fips   bool
}

// PINAloneOf judges what the management application said of the card with the serial number: its form factor, the low
// four bits of the form factor byte, whether it is of the FIPS series, and its bits of what can be made FIPS. The caller
// reads all with a session that only reads, and gives them as they are. A Bio key and a form factor that is not known
// give a word that every act refuses ([ErrPINNotAlone]), and so does a key of the FIPS series or one with any such bit
// ([ErrFIPS]).
func PINAloneOf(serial uint32, formFactor byte, fipsSeries bool, fipsCapable uint16) PINAlone {
	return PINAlone{serial: &serial, fips: fipsSeries || fipsCapable != 0,
		alone: formFactor >= firstPlainForm && formFactor <= lastPlainForm}
}

// Format writes the fixed word for every verb.
func (PINAlone) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("rootcard.PINAlone(not shown)")) }

// holds says why the word does not let an act on the card with the serial number go on, or nil.
func (w PINAlone) holds(serial uint32) error {
	switch {
	case w.serial == nil || serial == 0 || *w.serial != serial:
		return ErrPINNotAlone
	case w.fips:
		return ErrFIPS
	case !w.alone:
		return ErrPINNotAlone
	}
	return nil
}
