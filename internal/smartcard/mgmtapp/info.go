package mgmtapp

import (
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Apps is a set of applications, one bit for each (CAPABILITY in yubikit/management.py).
type Apps uint16

// The applications.
const (
	AppOTP     Apps = 0x0001
	AppU2F     Apps = 0x0002
	AppOpenPGP Apps = 0x0008
	AppPIV     Apps = 0x0010
	AppOATH    Apps = 0x0020
	AppHSMAuth Apps = 0x0100
	AppFIDO2   Apps = 0x0200
)

// ccidApps are the bits that keep the CCID interface over USB: the applications of the smart card, and the
// two bits for CCID itself and for management over CCID (CAPABILITY.usb_interfaces).
const ccidApps = AppOpenPGP | AppPIV | AppOATH | AppHSMAuth | 0x0004 | 0x0400

// Interface is what the card says about one transport, USB or NFC.
type Interface struct {
	Supported, Enabled Apps
}

// Info is the device information of a card.
type Info struct {
	Serial   openpgpapp.Serial
	Firmware [3]byte
	// FormFactor is the low four bits of the form factor byte, or 0 when the card gives none. FIPSSeries and
	// SecurityKey are its two high bits.
	FormFactor  byte
	FIPSSeries  bool
	SecurityKey bool
	USB         Interface
	// NFC is the zero value for a card without NFC, and HasNFC is false.
	NFC    Interface
	HasNFC bool
	// Locked says that a configuration lock is set.
	Locked        bool
	NFCRestricted bool
	PINComplexity bool
	// FIPSCapable and FIPSApproved are bits of the maker's own order, kept as given. ResetBlocked is a set
	// of applications.
	FIPSCapable  uint16
	FIPSApproved uint16
	ResetBlocked Apps
	// HasFIPS says that the card gave all that it says about FIPS: the form factor and both sets of bits. HasResetBlocked
	// says the same of ResetBlocked. While one is false, a zero above it means "the card did not say", and not "no".
	HasFIPS         bool
	HasResetBlocked bool
	DeviceFlags     byte
	// Unknown is the number of objects with a tag that this package does not know.
	Unknown int
}

// MinFirmware is the oldest firmware that the change is made on (record 0003, rule 13).
var MinFirmware = [3]byte{5, 7, 4}

// The tags of the device information (the TAG_ constants of yubikit/management.py).
const (
	tagUSBSupported  = 0x01
	tagSerial        = 0x02
	tagUSBEnabled    = 0x03
	tagFormFactor    = 0x04
	tagVersion       = 0x05
	tagAutoEject     = 0x06
	tagChalRespTime  = 0x07
	tagDeviceFlags   = 0x08
	tagAppVersions   = 0x09
	tagConfigLock    = 0x0A
	tagUnlock        = 0x0B
	tagReboot        = 0x0C
	tagNFCSupported  = 0x0D
	tagNFCEnabled    = 0x0E
	tagIAPDetection  = 0x0F
	tagMoreData      = 0x10
	tagFreeForm      = 0x11
	tagHIDInitDelay  = 0x12
	tagPartNumber    = 0x13
	tagFIPSCapable   = 0x14
	tagFIPSApproved  = 0x15
	tagPINComplexity = 0x16
	tagNFCRestricted = 0x17
	tagResetBlocked  = 0x18
	tagQualifier     = 0x19
	tagFPSVersion    = 0x20
	tagSTMVersion    = 0x21
)

// known is the set of the tags that are not counted as unknown.
var known = map[uint32]bool{
	tagUSBSupported: true, tagSerial: true, tagUSBEnabled: true, tagFormFactor: true, tagVersion: true,
	tagAutoEject: true, tagChalRespTime: true, tagDeviceFlags: true, tagAppVersions: true, tagConfigLock: true,
	tagUnlock: true, tagReboot: true, tagNFCSupported: true, tagNFCEnabled: true, tagIAPDetection: true,
	tagMoreData: true, tagFreeForm: true, tagHIDInitDelay: true, tagPartNumber: true, tagFIPSCapable: true,
	tagFIPSApproved: true, tagPINComplexity: true, tagNFCRestricted: true, tagResetBlocked: true,
	tagQualifier: true, tagFPSVersion: true, tagSTMVersion: true,
}

// The limits of the device information. A page is one length byte and at most 255 bytes of objects.
const (
	maxPage  = 256
	maxPages = 8
)

// collector gathers the objects of all pages.
type collector struct {
	values  map[uint32][]byte
	unknown int
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnexpectedData, fmt.Sprintf(format, a...))
}

// page reads one page and reports whether the card says that another follows.
//
// The objects are read here and not by package tlv: the management application uses the tags 20 and 21 for
// plain values, which BER reads as constructed.
func (c *collector) page(b []byte) (more bool, err error) {
	if len(b) == 0 || len(b) > maxPage || int(b[0]) != len(b)-1 {
		return false, bad("the length of a page is wrong")
	}
	if c.values == nil {
		c.values = map[uint32][]byte{}
	}
	seenMore := false
	for b = b[1:]; len(b) > 0; {
		tag, value, rest, ok := object(b)
		if !ok {
			return false, bad("an object is cut short or has a length of a form that is not read")
		}
		b = rest
		switch {
		case !known[tag]:
			c.unknown++
		case tag == tagMoreData:
			if seenMore || len(value) != 1 || value[0] > 1 {
				return false, bad("the mark of a further page is not one byte 00 or 01")
			}
			seenMore, more = true, value[0] == 1
		default:
			if _, twice := c.values[tag]; twice {
				return false, bad("the tag %02X appears twice", tag)
			}
			c.values[tag] = append([]byte{}, value...)
		}
	}
	return more, nil
}

// object splits the first object off b: a tag of one to three bytes, a length in the short form or in the
// form 81, and the value.
func object(b []byte) (tag uint32, value, rest []byte, ok bool) {
	tag, i := uint32(b[0]), 1
	if b[0]&0x1F == 0x1F {
		for {
			if i >= len(b) || i > 2 {
				return 0, nil, nil, false
			}
			tag = tag<<8 | uint32(b[i])
			i++
			if b[i-1]&0x80 == 0 {
				break
			}
		}
	}
	if i >= len(b) {
		return 0, nil, nil, false
	}
	n := int(b[i])
	i++
	switch {
	case n == 0x81:
		if i >= len(b) {
			return 0, nil, nil, false
		}
		n = int(b[i])
		i++
	case n >= 0x80:
		return 0, nil, nil, false
	}
	if n > len(b)-i {
		return 0, nil, nil, false
	}
	return tag, b[i : i+n], b[i+n:], true
}

// number reads a value of one or two bytes, big-endian. An absent value is zero.
func (c *collector) number(tag uint32) (uint16, error) {
	v, ok := c.values[tag]
	switch {
	case !ok:
		return 0, nil
	case len(v) == 1:
		return uint16(v[0]), nil
	case len(v) == 2:
		return uint16(v[0])<<8 | uint16(v[1]), nil
	}
	return 0, bad("the tag %02X does not hold one or two bytes", tag)
}

// has reports whether the card gave the object.
func (c *collector) has(tag uint32) bool { _, ok := c.values[tag]; return ok }

// flag reads a value of one byte 00 or 01. An absent value is false.
func (c *collector) flag(tag uint32) (bool, error) {
	v, ok := c.values[tag]
	if ok && (len(v) != 1 || v[0] > 1) {
		return false, bad("the tag %02X is not one byte 00 or 01", tag)
	}
	return ok && v[0] == 1, nil
}

// apps reads the two objects of one transport. present is false when the card gives neither.
func (c *collector) apps(supported, enabled uint32) (i Interface, present bool, err error) {
	_, s := c.values[supported]
	_, e := c.values[enabled]
	if s != e || (s && (len(c.values[supported]) == 0 || len(c.values[enabled]) == 0)) {
		return i, false, bad("the tags %02X and %02X do not both hold a value", supported, enabled)
	}
	sv, err := c.number(supported)
	if err != nil {
		return i, false, err
	}
	ev, err := c.number(enabled)
	if err != nil {
		return i, false, err
	}
	return Interface{Supported: Apps(sv), Enabled: Apps(ev)}, s, nil
}

// info makes the device information of the pages. The serial number, the firmware, the applications over USB
// and the configuration lock must be there: a change rests on each of them.
func (c *collector) info() (Info, error) {
	serial, version, lock := c.values[tagSerial], c.values[tagVersion], c.values[tagConfigLock]
	if len(serial) != 4 || len(version) != 3 || len(lock) != 1 {
		return Info{}, bad("the serial number, the firmware version or the configuration lock is missing or of a wrong length")
	}
	i := Info{
		Serial:   openpgpapp.Serial(uint32(serial[0])<<24 | uint32(serial[1])<<16 | uint32(serial[2])<<8 | uint32(serial[3])),
		Firmware: [3]byte(version),
		Unknown:  c.unknown,
	}
	var err error
	var usb bool
	if i.USB, usb, err = c.apps(tagUSBSupported, tagUSBEnabled); err != nil {
		return Info{}, err
	}
	if !usb {
		return Info{}, bad("the applications over USB are missing")
	}
	if i.NFC, i.HasNFC, err = c.apps(tagNFCSupported, tagNFCEnabled); err != nil {
		return Info{}, err
	}
	for tag, to := range map[uint32]*bool{tagConfigLock: &i.Locked, tagNFCRestricted: &i.NFCRestricted, tagPINComplexity: &i.PINComplexity} {
		if *to, err = c.flag(tag); err != nil {
			return Info{}, err
		}
	}
	var blocked uint16
	for tag, to := range map[uint32]*uint16{tagFIPSCapable: &i.FIPSCapable, tagFIPSApproved: &i.FIPSApproved, tagResetBlocked: &blocked} {
		if *to, err = c.number(tag); err != nil {
			return Info{}, err
		}
	}
	i.ResetBlocked = Apps(blocked)
	i.HasFIPS = c.has(tagFormFactor) && c.has(tagFIPSCapable) && c.has(tagFIPSApproved)
	i.HasResetBlocked = c.has(tagResetBlocked)
	for tag, to := range map[uint32]*byte{tagFormFactor: &i.FormFactor, tagDeviceFlags: &i.DeviceFlags} {
		if v, ok := c.values[tag]; ok {
			if len(v) != 1 {
				return Info{}, bad("the tag %02X does not hold one byte", tag)
			}
			*to = v[0]
		}
	}
	i.FIPSSeries, i.SecurityKey = i.FormFactor&0x80 != 0, i.FormFactor&0x40 != 0
	i.FormFactor &= 0x0F
	return i, nil
}
