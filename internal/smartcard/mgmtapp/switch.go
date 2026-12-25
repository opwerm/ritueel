package mgmtapp

import (
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Outcome says what happened to the card in [Session.SwitchOTPOff].
type Outcome int

// The outcomes.
const (
	// Unchanged: nothing was written, or the card refused the write. The error says why.
	Unchanged Outcome = iota
	// Changed: the card took the write and stays.
	Changed
	// ChangedRestarting: the card took the write and restarts now. It leaves the bus, so the session is over.
	ChangedRestarting
	// Unknown: the write was sent and no answer was read. The card may have changed.
	Unknown
)

// String names the outcome.
func (o Outcome) String() string {
	switch o {
	case Unchanged:
		return "unchanged"
	case Changed:
		return "changed"
	case ChangedRestarting:
		return "changed, the card restarts"
	case Unknown:
		return "unknown"
	}
	return fmt.Sprintf("Outcome(%d)", int(o))
}

// SwitchOTPOff switches the OTP application off over USB and NFC. It reads the device information first and
// writes the enabled applications as read, without OTP. It refuses, and writes nothing, for a read-only
// session, another serial number, firmware below [MinFirmware], a configuration lock, a card that must be
// reset first, OTP off already, and a result without CCID over USB.
//
// It does not read the card again. The caller does, on a new session after [ChangedRestarting] and after
// [Unknown], and compares with [CheckOTPOff].
func (s *Session) SwitchOTPOff() (Outcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.ended != nil:
		return Unchanged, s.ended
	case s.readOnly:
		return Unchanged, ErrReadOnly
	}
	info, err := s.read()
	if err != nil {
		return Unchanged, err
	}
	data, restart, err := configuration(info, s.serial)
	if err != nil {
		return Unchanged, err
	}
	// No Le: the maker's source sends none and the answer holds no data.
	if _, err := s.send(opWrite, apdu.Command{INS: insWriteConfig, Data: data}); err != nil {
		if s.ended != nil {
			return Unknown, err
		}
		return Unchanged, err
	}
	if restart {
		s.ended = ErrRestarting
		return ChangedRestarting, nil
	}
	return Changed, nil
}

// configuration is the data of the write for a card, and whether the card is told to restart, or why there
// is none. The data is a length byte, the restart object when OTP leaves USB, and the enabled applications
// of each transport that changes, in two bytes.
func configuration(i Info, want openpgpapp.Serial) (data []byte, restart bool, err error) {
	usb := i.USB.Enabled &^ AppOTP
	restart = i.USB.Enabled&AppOTP != 0
	nfc := i.HasNFC && i.NFC.Enabled&AppOTP != 0
	switch {
	case i.Serial != want:
		return nil, false, fmt.Errorf("%w: it is %s, not %s", openpgpapp.ErrWrongSerial, i.Serial, want)
	case older(i.Firmware, MinFirmware):
		return nil, false, fmt.Errorf("%w: it is %d.%d.%d", ErrOldFirmware, i.Firmware[0], i.Firmware[1], i.Firmware[2])
	case i.Locked:
		return nil, false, ErrLocked
	case i.ResetBlocked != 0:
		return nil, false, ErrResetBlocked
	case !restart && !nfc:
		return nil, false, ErrOTPOff
	case usb&ccidApps == 0:
		return nil, false, ErrNoCCID
	}
	body := []byte{}
	if restart {
		body = append(body, tagReboot, 0, tagUSBEnabled, 2, byte(usb>>8), byte(usb))
	}
	if nfc {
		left := i.NFC.Enabled &^ AppOTP
		body = append(body, tagNFCEnabled, 2, byte(left>>8), byte(left))
	}
	return append([]byte{byte(len(body))}, body...), restart, nil
}

func older(a, b [3]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// CheckOTPOff compares the device information read before the change with the one read after it. It returns
// nil when both are of one card, OTP is off, and every other application is as before. Another card is
// [openpgpapp.ErrWrongSerial]; anything else is [ErrNotAsWritten].
func CheckOTPOff(before, after Info) error {
	if before.Serial != after.Serial {
		return fmt.Errorf("%w: it is %s, not %s", openpgpapp.ErrWrongSerial, after.Serial, before.Serial)
	}
	want := before
	want.USB.Enabled &^= AppOTP
	want.NFC.Enabled &^= AppOTP
	if after.USB != want.USB || after.NFC != want.NFC || after.HasNFC != want.HasNFC || after.Locked != want.Locked {
		return ErrNotAsWritten
	}
	return nil
}
