// Package usbreader opens one card over USB, the one that a person named, and gives a session on its OpenPGP
// application. It joins the direct USB transport of atoom (the module atoom.id/key/usbccid: pure Go, no cgo, no
// PC/SC service) to the Transport that package openpgpapp asks for (records 0008, rule 13, and 0012).
//
// [OpenManagement] gives a session of package mgmtapp on a card that is chosen in the same way, and [OpenForReset] the
// session that can empty the OpenPGP application of such a card.
//
// # Which card
//
// A card is chosen by two things together, and both are required: the USB port that it sits in and its serial
// number. There is no "first card found". The system's USB tree holds no serial number of a card, so the port
// chooses the device, and the serial number is then read from the card and compared before anything else is
// asked. [Open], [OpenManagement] and [OpenForReset] are the only ways to a session, and they return one only after that check, so a
// program cannot use a card that it did not name. [List] names the ports that hold a reader of the maker, from the USB
// tree alone; it opens no device and chooses none.
//
// # A card that was just plugged in
//
// [Watch] tells which port got a card and which lost one. It opens nothing. [Identify] asks one card that Watch told for
// its serial number and its firmware, once, and gives it free (record 0018, rule 11). It returns no session: to use the
// card, a caller opens it by port and serial number.
//
// The name of the port is the one that Linux gives it: the bus, a dash, and the port numbers from the root hub
// down, for example 1-2.4. It stays the same while the card sits in the same port.
//
// Only the chosen device is opened. Another card is not claimed, not powered and not asked. Of the chosen
// one only the smart-card interface is claimed, so its passkey and one-time-code interfaces stay free.
//
// # What it does not do
//
// The claim is plain: a card that another program holds stays with that program, and the error is [ErrBusy].
// The package does not end the other program, does not wait and does not try again. A card that was unplugged is
// [ErrUnplugged] and the session is dead: the caller opens again.
//
// A real card has been read and written through it. The tests run the real CCID reader of atoom over its
// simulated USB device, with the model card of package openpgpcardtest in it. Two tests for a real card are
// written, behind the build tag realcard: one only reads (realcard_test.go) and one writes
// (realcard_writes_test.go). No recipe runs either. Watch and Identify have met made-up devices only.
package usbreader
