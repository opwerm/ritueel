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
// nothing. It prints the last four digits of the serial number only.
type NotKept struct {
	serial *uint32 // behind a pointer, so that a struct that holds the word does not print the number
}

// NotKeptByRitueel is that word for the card with the serial number.
func NotKeptByRitueel(serial uint32) NotKept { return NotKept{serial: &serial} }

// Format writes the last four digits of the serial number for every verb.
func (w NotKept) Format(f fmt.State, _ rune) { lastFour(f, w.serial) }

func (w NotKept) of(serial uint32) bool { return w.serial != nil && serial != 0 && *w.serial == serial }

// The form factors of the management application (yubikit/core: FORM_FACTOR) that have a PIV PIN of their own: the
// keychain and nano keys with USB-A, USB-C or Lightning. 6 and 7 are the Bio keys.
const (
	firstPlainForm = 0x01
	lastPlainForm  = 0x05
)

// PINAlone is the word that the PIV PIN of one card stands alone, made from what the management application of the
// card says. Every act by hand needs it. The zero value is the word of nobody. It prints the last four digits of the
// serial number only.
type PINAlone struct {
	serial *uint32
	alone  bool
	fips   bool
}

// PINAloneOf judges what the management application said of the card with the serial number: its form factor, the low
// four bits of the form factor byte, and whether it is of the FIPS series. The caller reads both with a session that
// only reads, and gives them as they are. A Bio key and a form factor that is not known give a word that every act
// refuses ([ErrPINNotAlone]), and so does a FIPS key ([ErrFIPS]).
func PINAloneOf(serial uint32, formFactor byte, fipsSeries bool) PINAlone {
	return PINAlone{serial: &serial, fips: fipsSeries, alone: formFactor >= firstPlainForm && formFactor <= lastPlainForm}
}

// Format writes the last four digits of the serial number for every verb.
func (w PINAlone) Format(f fmt.State, _ rune) { lastFour(f, w.serial) }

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

// lastFour writes the last four digits of a serial number, or nothing of one that is not there.
func lastFour(f fmt.State, serial *uint32) {
	if serial == nil {
		_, _ = f.Write([]byte("…none"))
		return
	}
	_, _ = fmt.Fprintf(f, "…%04d", *serial%10000)
}
