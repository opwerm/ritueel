// Package mgmtapp speaks the management application of a YubiKey over CCID: it reads what the card says
// about itself and which applications are enabled, and it switches the one-time-code (OTP) application off
// (record 0003, rule 16). It does nothing else: it sets no configuration lock, sends no lock code, changes
// no other application and resets nothing.
//
// Three commands exist: the selection of the application, the read of a page of the device information
// and the write of the device configuration. No caller gives the bytes of a command.
//
// [Open] is for a card that the caller names by its serial number. [Identify] is for one that was just plugged in
// and that nobody has named: it reads which card it is, once, and gives it free. [OpenForReset] reads a named card and
// hands the reader on, still held, to the session of package openpgpapp that can empty the OpenPGP application.
//
// # Switching OTP off
//
// [Session.SwitchOTPOff] writes the enabled applications as it has just read them, without the OTP bit.
// Every other bit stays. It writes only the transport (USB, NFC) that has OTP enabled.
//
// When OTP is enabled over USB the write removes a USB interface. The maker's tool then asks the card to
// restart, and so does this package. The card leaves the bus, and the answer is [ChangedRestarting]. The
// caller opens the card again, reads it and calls [CheckOTPOff]. A change over NFC alone needs no restart
// and answers [Changed]. An answer that was lost is [Unknown].
//
// # Where the constants come from
//
// "The source" is yubikey-manager 5.8.0 (github.com/Yubico/yubikey-manager): yubikit/management.py,
// yubikit/core/smartcard/__init__.py and ykman/_cli/config.py. "The reference" is the maker's Config
// Reference (developers.yubico.com/yubikey-manager/Config_Reference.html).
//
//   - The identifier of the application, and SELECT as 00 A4 04 00: the source.
//   - Read configuration 1D with the page number in P1, and write configuration 1C: both.
//   - The data of a page and of a write is one length byte and then the objects: the source.
//   - The tags and the bits of the applications: the source; the bits also in the reference.
//   - The restart object 0C with no value: both.
//   - The restart when the set of USB interfaces changes, and never for NFC: ykman/_cli/config.py.
//   - The bits that keep the CCID interface: CAPABILITY.usb_interfaces in the source.
//
// No real card has answered this code.
package mgmtapp
