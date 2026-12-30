package mgmtapp

import (
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// A serial number that names no card, and a card with another one, are [openpgpapp.ErrBadSerial] and
// [openpgpapp.ErrWrongSerial]: one card is named one way.
var (
	// ErrNoTransport marks a session that was asked for without a transport.
	ErrNoTransport = errors.New("mgmtapp: no transport")
	// ErrBadOptions marks a budget that is out of range.
	ErrBadOptions = errors.New("mgmtapp: options out of range")
	// ErrReadOnly marks a change asked of a read-only session. Nothing was sent.
	ErrReadOnly = errors.New("mgmtapp: the session is read-only")
	// ErrSessionClosed marks a call on a session that was closed.
	ErrSessionClosed = errors.New("mgmtapp: the session is closed")
	// ErrSessionDead marks every call after an exchange failed. The caller opens the card again.
	ErrSessionDead = errors.New("mgmtapp: the session is dead: an earlier exchange failed")
	// ErrRestarting marks every call after a write that made the card restart. The caller opens it again.
	ErrRestarting = errors.New("mgmtapp: the card is restarting")
	// ErrResponseTooLong marks an answer longer than a page can be.
	ErrResponseTooLong = errors.New("mgmtapp: the answer is longer than the limit")
	// ErrMalformedResponse marks an answer with no status word.
	ErrMalformedResponse = errors.New("mgmtapp: the answer has no status word")
	// ErrUnexpectedData marks device information that is not of the expected form.
	ErrUnexpectedData = errors.New("mgmtapp: the card gave device information of an unexpected form")
	// ErrNoSerial marks a card that was asked which one it is and gave no serial number.
	ErrNoSerial = errors.New("mgmtapp: the card gives no serial number")
	// ErrOldFirmware marks a card with firmware below [MinFirmware]. Nothing was written.
	ErrOldFirmware = errors.New("mgmtapp: the firmware is older than 5.7.4")
	// ErrLocked marks a card with a configuration lock. Nothing was written.
	ErrLocked = errors.New("mgmtapp: a configuration lock is set on the card")
	// ErrResetBlocked marks a card that says that its applications can be switched only after a reset.
	// Nothing was written.
	ErrResetBlocked = errors.New("mgmtapp: the card says that it must be reset before an application is switched")
	// ErrOTPOff marks a card with OTP off already. Nothing was written.
	ErrOTPOff = errors.New("mgmtapp: OTP is off already")
	// ErrNoCCID marks a change that would leave the card without its CCID interface. Nothing was written.
	ErrNoCCID = errors.New("mgmtapp: without OTP the card would have no CCID interface")
	// ErrNotAsWritten marks a card that, read again, does not show the change and nothing but the change.
	ErrNotAsWritten = errors.New("mgmtapp: the card does not show OTP off and the rest as before")
)

// StatusError is a final status word of the card that is not success.
type StatusError struct {
	Op string
	SW uint16
}

// Error says which operation the card refused and with which word.
func (e *StatusError) Error() string {
	return fmt.Sprintf("mgmtapp: %s: the card answered %s", e.Op, apdu.Status(e.SW))
}

// LostError is the error of the exchange that lost the session. OutcomeUnknown is true for the write: the
// card may have changed, and the caller reads it before anything else.
type LostError struct {
	Op             string
	OutcomeUnknown bool
	Err            error
}

// Error says that the session was lost and whether the card may have changed.
func (e *LostError) Error() string {
	if e.OutcomeUnknown {
		return fmt.Sprintf("mgmtapp: %s: the session is lost and the card may have carried out the command: %v", e.Op, e.Err)
	}
	return fmt.Sprintf("mgmtapp: %s: the session is lost: %v", e.Op, e.Err)
}

// Unwrap gives the cause and [ErrSessionDead].
func (e *LostError) Unwrap() []error { return []error{e.Err, ErrSessionDead} }
