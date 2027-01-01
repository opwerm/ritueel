package openpgpcardtest

// largest is the largest command and answer of a card that takes extended lengths (M5).
const largest = 3070

// getData gives one data object (section 7.2.6).
func (c *Card) getData(tag uint16) answer {
	switch tag {
	case 0x004F:
		return success(c.aid)
	case 0x5F52:
		return success(c.historical())
	case 0x006E:
		return success(c.related())
	case 0x007A:
		n := c.signatures
		return success(object(0x7A, object(0x93, []byte{byte(n >> 16), byte(n >> 8), byte(n)}))) // M3
	case 0x00C4:
		return success(c.pinStatus())
	case 0x00DE:
		return success(c.keyInformation())
	case 0x00D6, 0x00D7, 0x00D8:
		return success([]byte{c.keys[tag-0x00D5].touch, 0x20})
	case 0x00D9:
		return success([]byte{TouchOff, 0x20})
	case 0x7F21:
		s := []Slot{Authentication, Decryption, Signature}[c.certificate] // M14
		return success(c.keys[s].certificate)
	case 0x7F66:
		if c.o.NoExtended {
			return refuse(swNotFound)
		}
		return success(c.lengths())
	case 0x00FC:
		return success(c.attestCert)
	case 0x00F9:
		if c.kdf != nil {
			return success(c.kdf)
		}
		return refuse(swNotFound)
	case 0x00FA, 0x7F74:
		return refuse(swNotFound) // a real card has them; the model does not (see the package comment)
	}
	return c.off(swWrongParameter) // measured for C1, C5 and CD on firmware 5.2.6
}

// historical is the historical bytes (M5): the card capabilities announce command chaining (80), extended
// lengths (40) and the object 7F66 (20).
func (c *Card) historical() []byte {
	capabilities := byte(0xE0)
	if c.o.NoExtended {
		capabilities = 0x80
	}
	status := byte(0x05)
	if c.o.NoLifeCycle {
		status = 0x00
	}
	return []byte{0x00, 0x73, 0x00, 0x00, capabilities, status, 0x90, 0x00}
}

// lengths is the object 7F66: the largest command and the largest answer.
func (c *Card) lengths() []byte {
	n := []byte{largest >> 8, largest & 0xFF}
	return object(0x7F66, object(0x02, n), object(0x02, n))
}

func (c *Card) pinStatus() []byte {
	n := c.o.MaxPINLength
	return []byte{c.several, n, n, n, c.user.tries, c.resetTries, c.admin.tries}
}

// keyInformation is the origin of each key, with the attestation key as the reference 81.
func (c *Card) keyInformation() []byte {
	out := make([]byte, 0, 8)
	for s := Signature; s <= Authentication; s++ {
		out = append(out, byte(s), c.keys[s].origin)
	}
	return append(out, 0x81, keyGenerated)
}

// related is the application related data, 6E (M3, M4).
func (c *Card) related() []byte {
	k := &c.keys
	var fingerprints, times []byte
	for s := Signature; s <= Authentication; s++ {
		fingerprints = append(fingerprints, k[s].fingerprint[:]...)
		times = append(times, k[s].created[:]...)
	}
	fingerprints = append(fingerprints, make([]byte, 20)...)
	times = append(times, make([]byte, 4)...)
	var lengths []byte
	if !c.o.NoExtended {
		lengths = c.lengths()
	}
	return object(0x6E,
		object(0x4F, c.aid),
		object(0x5F52, c.historical()),
		lengths,
		object(0x7F74, object(0x81, []byte{0x20})),
		object(0x73,
			object(0xC0, []byte{0x7D, 0x00, 0x0B, 0xFE, 0x08, 0x00, 0x00, 0xFF, 0x00, 0x00}),
			object(0xC1, k[Signature].attributes),
			object(0xC2, k[Decryption].attributes),
			object(0xC3, k[Authentication].attributes),
			object(0xDA, attributesP384),
			object(0xC4, c.pinStatus()),
			object(0xC5, fingerprints),
			object(0xC6, make([]byte, 80)),
			object(0xCD, times),
			object(0xDE, c.keyInformation()),
			object(0xD6, []byte{k[Signature].touch, 0x20}),
			object(0xD7, []byte{k[Decryption].touch, 0x20}),
			object(0xD8, []byte{k[Authentication].touch, 0x20}),
			object(0xD9, []byte{TouchOff, 0x20}),
		),
	)
}
