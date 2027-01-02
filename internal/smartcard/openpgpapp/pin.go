package openpgpapp

import (
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// PINRef names what a PIN is verified for (section 7.2.2). The user PIN is one value with two uses, and
// the card keeps a verification for each.
type PINRef int

// The references.
const (
	// PINSignature is the user PIN for a signature (PW1 with P2 81). The attestation command needs it too
	// (yubikit's command line verifies this one before it attests any key).
	PINSignature PINRef = iota + 1
	// PINUser is the user PIN for authentication and decryption (PW1 with P2 82).
	PINUser
	// PINAdmin is the Admin PIN (PW3, P2 83), which every write of a key slot needs.
	PINAdmin
)

// String is the reference in words. It says nothing of any PIN.
func (r PINRef) String() string {
	switch r {
	case PINSignature:
		return "user PIN for signing"
	case PINUser:
		return "user PIN"
	case PINAdmin:
		return "Admin PIN"
	}
	return fmt.Sprintf("PINRef(%d)", int(r))
}

// PINOptions are the choices of one attempt of a PIN.
type PINOptions struct {
	// LastTry allows the attempt when only one try is left: a wrong PIN then blocks it.
	LastTry bool
}

// The least lengths of the PINs (section 7.2.2) and the most that seven bits of a length state.
const (
	minUserPIN  = 6
	minAdminPIN = 8
	maxPIN      = 127
)

// VerifyPIN verifies a PIN, once. The secret stays the caller's: it is not wiped here, so that the user PIN
// can be verified for both of its uses, and the caller wipes it. The copy in the encoded command is wiped by
// the session.
//
// Before anything is sent the length is checked, the card is asked that it takes a plain PIN
// ([ErrPINFormat]) and the tries that are left are read: with none the error is [ErrPINBlocked], and with one
// [ErrLastTry] unless [PINOptions.LastTry]. A wrong PIN is [ErrWrongPIN] and is never sent again. A
// read-only session refuses with [ErrReadOnly] and sends nothing.
func (s *Session) VerifyPIN(ref PINRef, pin apdu.Secret, o PINOptions) error {
	var p2 byte
	least := minUserPIN
	switch ref {
	case PINSignature:
		p2 = 0x81
	case PINUser:
		p2 = 0x82
	case PINAdmin:
		p2, least = 0x83, minAdminPIN
	default:
		return fmt.Errorf("%w: no such PIN", ErrBadArgument)
	}
	if err := s.writable("verify a PIN"); err != nil {
		return err
	}
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.readyPIN(ref == PINAdmin, least, o, pin); err != nil {
		return err
	}
	_, err := s.send(apdu.Command{INS: 0x20, P2: p2}.WithSecretData(pin))
	return pinError(err, "a try of the "+ref.String()+" may have been spent")
}

// ChangeUserPIN changes the user PIN (section 7.2.3). The rules of [Session.VerifyPIN] hold for the old PIN:
// a wrong one spends a try. The new PIN is checked for its length before anything is sent. Both secrets stay
// the caller's to wipe.
//
// The old PIN is verified first, with a command of its own, and stays verified. The command that changes a PIN
// holds the old and the new one with nothing between them, and the card splits them at the length of the PIN that
// it holds. An old PIN with a character too many would so pass, and its last character would become the first
// one of the new PIN, which nobody would know.
func (s *Session) ChangeUserPIN(old, replacement apdu.Secret, o PINOptions) error {
	return s.changePIN(false, old, replacement, o)
}

// ChangeAdminPIN is [Session.ChangeUserPIN] for the Admin PIN.
func (s *Session) ChangeAdminPIN(old, replacement apdu.Secret, o PINOptions) error {
	return s.changePIN(true, old, replacement, o)
}

func (s *Session) changePIN(admin bool, old, replacement apdu.Secret, o PINOptions) error {
	p2, least, name := byte(0x81), minUserPIN, "user PIN"
	if admin {
		p2, least, name = 0x83, minAdminPIN, "Admin PIN"
	}
	if err := s.writable("change a PIN"); err != nil {
		return err
	}
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.readyPIN(admin, least, o, old, replacement); err != nil {
		return err
	}
	if _, err := s.send(apdu.Command{INS: 0x20, P2: p2}.WithSecretData(old)); err != nil {
		return &notSentError{pinError(err, "the "+name+" was not changed, and a try may have been spent")}
	}
	_, err := s.send(apdu.Command{INS: 0x24, P2: p2}.WithSecretPair(old, replacement))
	return pinError(err, "the "+name+" may or may not have been changed, and a try may have been spent")
}

// ErrChangeNotSent marks an error of a change of a PIN that came from the verification of the old one: the command
// that changes the PIN was not sent. It is needed because a lost fetch of the rest of an answer does not say which
// command the answer was of.
var ErrChangeNotSent = errors.New("openpgpapp: the change of the PIN was not sent")

// notSentError is an error that is also [ErrChangeNotSent]. Its text is that of the error.
type notSentError struct{ err error }

func (e *notSentError) Error() string   { return e.err.Error() }
func (e *notSentError) Unwrap() []error { return []error{e.err, ErrChangeNotSent} }

// readyPIN is everything that is checked before a PIN is sent: the lengths of the secrets, the form that the
// card wants and the tries that are left.
func (s *Session) readyPIN(admin bool, least int, o PINOptions, pins ...apdu.Secret) error {
	for _, p := range pins {
		if n := p.Len(); n < least || n > maxPIN {
			return ErrPINLength
		}
	}
	status, err := s.object(tagPINStatus)
	if err != nil {
		return err
	}
	if len(status) != pinStatusLen {
		return unexpected("the PW status bytes", fmt.Sprintf("they are %d bytes, not %d", len(status), pinStatusLen))
	}
	// Bytes 2 to 4 are the longest PINs, bit 8 of each for PIN block format 2; bytes 5 to 7 the tries
	// (section 4.4.1, C4).
	longest, tries := status[1], int(status[4])
	if admin {
		longest, tries = status[3], int(status[6])
	}
	if longest&0x80 != 0 {
		return ErrPINFormat
	}
	for _, p := range pins {
		if p.Len() > int(longest) {
			return ErrPINLength
		}
	}
	if err := s.plainPINs(); err != nil {
		return err
	}
	switch {
	case tries == 0:
		return ErrPINBlocked
	case tries == 1 && !o.LastTry:
		return ErrLastTry
	}
	return nil
}

// plainPINs refuses a card with the key derivation function set (section 4.4.3, F9): it wants a hash of the
// PIN, and the plain PIN would be a wrong one. No object, and the object whose algorithm is none (81 01 00),
// are a card that takes the PIN as it is (yubikit, class Kdf).
func (s *Session) plainPINs() error {
	b, reported, err := s.optional(tagKDF)
	switch {
	case err != nil:
		return err
	case !reported, len(b) == 0, string(b) == "\x81\x01\x00", string(b) == "\xF9\x03\x81\x01\x00":
		return nil
	}
	return ErrPINFormat
}

// pinError names what a refusal of a command with a PIN means. The status words are 6982 for a wrong PIN and
// 6983 for a blocked one (yubikit, verify_pin), and 63Cx with the tries left (section 7.2.2).
func pinError(err error, lost string) error {
	var refused *StatusError
	var gone *LostError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &gone):
		return fmt.Errorf("openpgpapp: %s: %w", lost, err)
	case !errors.As(err, &refused):
		return err
	case refused.SW == 0x6983:
		return fmt.Errorf("%w: %w", ErrPINBlocked, err)
	case refused.SW == 0x6982, refused.SW&0xFFF0 == 0x63C0:
		return fmt.Errorf("%w: %w", ErrWrongPIN, err)
	}
	return err
}

// writable stops a method that writes, or uses a key or a PIN, in a read-only session, before anything is
// sent, the reads that such a method makes first included.
func (s *Session) writable(what string) error {
	if s.readOnly {
		return fmt.Errorf("%w: %s", ErrReadOnly, what)
	}
	return nil
}
