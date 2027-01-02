package mgmtcardtest

import (
	"bytes"
	"slices"
	"sync"
	"time"
)

// Options are the settings of a [Card]. The zero value is a card with NFC, firmware 5.7.4, every application
// enabled and no lock.
type Options struct {
	// Serial is the serial number. Zero means 1.
	Serial uint32
	// NoSerial makes a card that gives no serial number (A6).
	NoSerial bool
	// Firmware is the version. The zero value means 5.7.4.
	Firmware [3]byte
	// USB and NFC are the enabled applications. Nil means all that are supported.
	USB, NFC *uint16
	// SupportedUSB are the applications that the card has over USB. Nil means all of [Supported].
	SupportedUSB *uint16
	// FormFactor is the form factor byte. Zero means USB-A, full size.
	FormFactor byte
	// NoNFC makes a card that says nothing about NFC.
	NoNFC bool
	// Locked sets a configuration lock.
	Locked bool
	// ResetBlocked is the value of the object 18; zero gives no object, unless SaysAll is set.
	ResetBlocked uint16
	// SaysAll makes a card that gives the objects 14, 15 and 18 also when they are zero (A7), with the values FIPSCapable,
	// FIPSApproved and ResetBlocked. Without it the objects 14 and 15 are not there.
	SaysAll                   bool
	FIPSCapable, FIPSApproved uint16
	// Without are the tags, of 04, 14, 15 and 18, that the card leaves out all the same.
	Without []byte
	// Extra is added to the first page as it is: objects of the test's own.
	Extra []byte
	// TwoPages splits the device information into two pages.
	TwoPages bool
}

// Supported is the set of applications that the model supports: all of the seven.
const Supported uint16 = 0x033B

// Card is the model. It is safe for use from several goroutines.
type Card struct {
	mu                         sync.Mutex
	o                          Options
	usb, nfc                   uint16
	powered, selected, leaving bool
	log                        [][]byte
}

// New returns a card.
func New(o Options) *Card {
	if o.Serial == 0 {
		o.Serial = 1
	}
	if o.Firmware == [3]byte{} {
		o.Firmware = [3]byte{5, 7, 4}
	}
	c := &Card{o: o, usb: Supported, nfc: Supported}
	if o.USB != nil {
		c.usb = *o.USB
	}
	if o.NFC != nil {
		c.nfc = *o.NFC
	}
	return c
}

// Log is every command that the card got, as its bytes.
func (c *Card) Log() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.log)
}

// Enabled is the enabled applications over USB and NFC.
func (c *Card) Enabled() (usb, nfc uint16) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.usb, c.nfc
}

// Powered says whether the card has power.
func (c *Card) Powered() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.powered
}

// Restarting says that the card took a write with the restart object and was not powered on since.
func (c *Card) Restarting() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leaving
}

// PowerOn powers the card and returns its answer to reset.
func (c *Card) PowerOn() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.powered, c.selected, c.leaving = true, false, false
	return []byte{0x3B, 0x80, 0x01, 0x81}
}

// PowerOff takes the power away.
func (c *Card) PowerOff() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.powered, c.selected = false, false
}

func status(sw uint16, data ...byte) []byte { return append(data, byte(sw>>8), byte(sw)) }

// Exchange answers one command. No time passes.
func (c *Card) Exchange(command []byte) ([]byte, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, slices.Clone(command))
	if len(command) < 5 || command[0] != 0 {
		return status(0x6D00), 0
	}
	ins, p1, p2 := command[1], command[2], command[3]
	switch {
	case ins == 0xA4 && p1 == 0x04 && p2 == 0 && bytes.Contains(command, []byte{0xA0, 0, 0, 0x05, 0x27, 0x47, 0x11, 0x17}):
		c.selected = true
		return status(0x9000, []byte("Virtual mgr - FW version 5.7.4")...), 0 // A1
	case !c.selected:
		return status(0x6D00), 0
	case ins == 0x1D && p2 == 0 && len(command) == 5:
		return c.page(int(p1)), 0
	case ins == 0x1C && p1 == 0 && p2 == 0 && len(command) == 5+int(command[4]):
		return status(c.write(command[5:])), 0
	}
	return status(0x6D00), 0
}

func word(tag byte, v uint16) []byte { return []byte{tag, 2, byte(v >> 8), byte(v)} }

func (c *Card) page(n int) []byte {
	o := c.o
	var lock byte
	if o.Locked {
		lock = 1
	}
	serial := []byte{0x02, 4, byte(o.Serial >> 24), byte(o.Serial >> 16), byte(o.Serial >> 8), byte(o.Serial)}
	if o.NoSerial {
		serial = nil
	}
	supported, form := Supported, byte(0x01)
	if o.SupportedUSB != nil {
		supported = *o.SupportedUSB
	}
	if o.FormFactor != 0 {
		form = o.FormFactor
	}
	given := func(when bool, object []byte) []byte {
		if !when || bytes.IndexByte(o.Without, object[0]) >= 0 {
			return nil
		}
		return object
	}
	first := slices.Concat(
		word(0x01, supported),
		serial,
		word(0x03, c.usb),
		given(true, []byte{0x04, 1, form}),
		[]byte{0x05, 3, o.Firmware[0], o.Firmware[1], o.Firmware[2]},
		given(o.SaysAll, word(0x14, o.FIPSCapable)),
		given(o.SaysAll, word(0x15, o.FIPSApproved)),
		o.Extra,
	)
	second := []byte{0x0A, 1, lock}
	if !o.NoNFC {
		second = append(second, slices.Concat(word(0x0D, Supported), word(0x0E, c.nfc))...)
	}
	second = append(second, given(o.ResetBlocked != 0 || o.SaysAll, word(0x18, o.ResetBlocked))...)
	pages := [][]byte{slices.Concat(first, second)}
	if o.TwoPages {
		pages = [][]byte{append(first, 0x10, 1, 1), append(second, 0x10, 1, 0)}
	}
	if n >= len(pages) {
		return status(0x6A80)
	}
	return status(0x9000, append([]byte{byte(len(pages[n]))}, pages[n]...)...)
}

// write takes the data of a write (A2) and returns the status word. It changes the card only when the whole
// of it is read.
func (c *Card) write(d []byte) uint16 {
	if len(d) == 0 || int(d[0]) != len(d)-1 {
		return 0x6A80
	}
	usb, nfc, restart := c.usb, c.nfc, false
	seen := map[byte]bool{}
	for d = d[1:]; len(d) > 0; {
		if len(d) < 2 || len(d) < 2+int(d[1]) || seen[d[0]] {
			return 0x6A80
		}
		tag, v := d[0], d[2:2+int(d[1])]
		seen[tag], d = true, d[2+len(v):]
		switch {
		case tag == 0x0C && len(v) == 0:
			restart = true
		case tag == 0x03 && len(v) == 2:
			usb = uint16(v[0])<<8 | uint16(v[1])
		case tag == 0x0E && len(v) == 2 && !c.o.NoNFC:
			nfc = uint16(v[0])<<8 | uint16(v[1])
		default:
			return 0x6A80
		}
	}
	if c.o.Locked {
		return 0x6982 // A3
	}
	c.usb, c.nfc, c.leaving = usb, nfc, restart
	return 0x9000
}
