package mgmtapp

import "ritueel.id/ritueel/internal/smartcard/openpgpapp"

// Identity is which card it is, and nothing more: what [Identify] reads.
type Identity struct {
	Serial openpgpapp.Serial
	// Firmware is the version, or the zero value when the card gives none.
	Firmware [3]byte
	// FormFactor is the low four bits of the form factor byte, and 0 when the card gives none. It is read from the
	// pages that are read for the rest: no page is read for it.
	FormFactor byte
	// USB is the applications that the card has and that are switched on over USB, and HasUSB is false when the pages
	// that were read say nothing of them.
	USB    Interface
	HasUSB bool
	// HasNFC is true when the pages that were read name NFC. NoNFC is true when the whole device information was read
	// and says nothing of it. Both are false when that is not known.
	HasNFC, NoNFC bool
}

// Identify asks the card in t which one it is, once, and gives the reader back. It is for a card that nobody has
// named yet, so the card gets the selection of the application and the read of the first page of the device
// information, and nothing else. A further page is read only when the card says that there is one and the first
// did not hold both the serial number and the firmware.
//
// A card that answers and gives no serial number is [ErrNoSerial], such as a key of the maker that is made for
// websites only. One that refuses a command is a [*StatusError], and one that answers in another form is
// [ErrUnexpectedData]. With any error the identity is the zero value.
//
// Identify owns the transport and has closed it, and powered the card off when it still could. When that fails after a
// good answer, the error is returned, because the card may not be free. [Options.ReadOnly] says nothing here.
func Identify(t Transport, o Options) (Identity, error) {
	if t == nil {
		return Identity{}, ErrNoTransport
	}
	s := &Session{t: t, budget: o.Budget, readOnly: true}
	id, err := s.ask(o)
	if closed := s.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return Identity{}, err
	}
	return id, nil
}

func (s *Session) ask(o Options) (Identity, error) {
	if err := s.settle(o); err != nil {
		return Identity{}, err
	}
	if err := s.start(); err != nil {
		return Identity{}, err
	}
	return s.identify()
}

// identify reads pages until the serial number and the firmware are there, or the card has no further page.
func (s *Session) identify() (Identity, error) {
	var c collector
	for page := range maxPages {
		more, err := s.page(page, &c)
		if err != nil {
			return Identity{}, err
		}
		_, serial := c.values[tagSerial]
		_, firmware := c.values[tagVersion]
		if !more || serial && firmware {
			id, err := c.identity()
			if err == nil {
				_, nfc := c.values[tagNFCSupported]
				id.HasNFC, id.NoNFC = nfc, !nfc && !more
			}
			return id, err
		}
	}
	return Identity{}, bad("there are more than %d pages", maxPages)
}

// identity makes the identity of the pages that were read. It asks for less than [collector.info]: nothing is changed on
// this card, so what a change rests on may be missing.
func (c *collector) identity() (Identity, error) {
	serial, hasSerial := c.values[tagSerial]
	version, hasVersion := c.values[tagVersion]
	if hasSerial && len(serial) != 4 || hasVersion && len(version) != 3 {
		return Identity{}, bad("the serial number or the firmware version is of a wrong length")
	}
	var id Identity
	for _, b := range serial {
		id.Serial = id.Serial<<8 | openpgpapp.Serial(b)
	}
	if id.Serial == 0 {
		return Identity{}, ErrNoSerial
	}
	copy(id.Firmware[:], version)
	if form := c.values[tagFormFactor]; len(form) == 1 {
		id.FormFactor = form[0] & 0x0F
	}
	// What the card says of its applications decides for which role it can be used. In another form it says nothing.
	if usb, has, err := c.apps(tagUSBSupported, tagUSBEnabled); err == nil {
		id.USB, id.HasUSB = usb, has
	}
	return id, nil
}
