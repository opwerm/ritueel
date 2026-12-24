package openpgpcardtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"time"
)

// The status words that the model answers with.
const (
	swSuccess        uint16 = 0x9000
	swWrongLength    uint16 = 0x6700
	swChaining       uint16 = 0x6884
	swSecurity       uint16 = 0x6982
	swBlocked        uint16 = 0x6983
	swConditions     uint16 = 0x6985
	swWrongData      uint16 = 0x6A80
	swNoFile         uint16 = 0x6A82
	swNotFound       uint16 = 0x6A88
	swWrongParameter uint16 = 0x6B00
	swNoInstruction  uint16 = 0x6D00
	swNoClass        uint16 = 0x6E00
)

// request is one command APDU, taken apart by the model's own reader (ISO/IEC 7816-3, clause 12.1), so that
// a fault of the layer's encoder is not repeated here.
type request struct {
	cla, ins, p1, p2 byte
	data             []byte
	le               int // 0 when the command has none
	extended         bool
}

func parseRequest(b []byte) (request, bool) {
	if len(b) < 4 {
		return request{}, false
	}
	r := request{cla: b[0], ins: b[1], p1: b[2], p2: b[3]}
	body := b[4:]
	wide := func(b []byte) int { return int(b[0])<<8 | int(b[1]) }
	orMax := func(n, most int) int {
		if n == 0 {
			return most
		}
		return n
	}
	switch {
	case len(body) == 0:
		return r, true
	case len(body) == 1:
		r.le = orMax(int(body[0]), 256)
		return r, true
	case body[0] != 0: // short, with data
		lc := int(body[0])
		switch len(body) {
		case 1 + lc:
		case 2 + lc:
			r.le = orMax(int(body[1+lc]), 256)
		default:
			return request{}, false
		}
		r.data = body[1 : 1+lc]
		return r, true
	case len(body) < 3:
		return request{}, false
	}
	r.extended = true
	n := wide(body[1:3])
	if len(body) == 3 {
		r.le = orMax(n, 65536)
		return r, true
	}
	switch {
	case n == 0:
		return request{}, false
	case len(body) == 3+n:
	case len(body) == 5+n:
		r.le = orMax(wide(body[3+n:]), 65536)
	default:
		return request{}, false
	}
	r.data = body[3 : 3+n]
	return r, true
}

// answer is what a command gives: the data, the status word and the time.
type answer struct {
	data []byte
	sw   uint16
	wait time.Duration
}

func refuse(sw uint16) answer    { return answer{sw: sw} }
func success(data []byte) answer { return answer{data: data, sw: swSuccess} }

// off counts a command that the model does not hold, and refuses it.
func (c *Card) off(sw uint16) answer {
	c.offList++
	return refuse(sw)
}

var (
	applicationID     = []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01}
	attributesP384    = []byte{0x13, 0x2B, 0x81, 0x04, 0x00, 0x22}
	attributesRSA2048 = []byte{0x01, 0x08, 0x00, 0x00, 0x11, 0x00} // M16
	selectCertificate = []byte{0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21}
)

// answer runs one command. c.mu is held.
func (c *Card) answer(r request) answer {
	params := uint16(r.p1)<<8 | uint16(r.p2)
	if r.ins == 0xC0 && r.cla == 0x00 {
		if params != 0 || len(r.data) != 0 {
			return c.off(swWrongParameter)
		}
		if len(c.pending) == 0 {
			return refuse(swConditions) // M19
		}
		return success(c.pending)
	}
	c.pending = nil
	switch {
	case !c.powered:
		return c.off(swNoInstruction)
	case r.cla&0x10 != 0:
		return c.off(swChaining) // not modelled
	case r.cla != 0x00 && (r.cla != 0x80 || r.ins != 0xFB):
		return c.off(swNoClass)
	}
	if r.ins == 0xA4 {
		c.endVerifications() // M8
		c.selected = params == 0x0400 && bytes.Equal(r.data, applicationID)
		c.certificate = 0
		if !c.selected {
			return c.off(swNoFile)
		}
		return success(nil)
	}
	if !c.selected {
		return refuse(swNoInstruction) // M9
	}
	switch r.ins {
	case 0xCA:
		if len(r.data) != 0 {
			return c.off(swWrongLength)
		}
		return c.getData(params)
	case 0xA5:
		if r.p1 > 2 || r.p2 != 0x04 || !bytes.Equal(r.data, selectCertificate) {
			return c.off(swWrongData)
		}
		c.certificate = int(r.p1)
		return success(nil)
	case 0xF1:
		if params != 0 || len(r.data) != 0 {
			return c.off(swWrongParameter)
		}
		return success(c.o.Firmware[:])
	case 0x20:
		return c.verify(r)
	case 0x24:
		return c.change(r)
	case 0xDA:
		return c.putData(params, r.data)
	case 0x47:
		return c.keyPair(params, r.data)
	case 0x2A:
		if params != 0x9E9A {
			return c.off(swWrongParameter)
		}
		return c.sign(r.data)
	case 0x88:
		if params != 0 {
			return c.off(swWrongParameter)
		}
		if !c.userOK {
			return refuse(swSecurity) // M12
		}
		return c.use(Authentication, r.data)
	case 0xFB:
		if r.cla != 0x80 || r.p2 != 0 || len(r.data) != 0 || (r.p1 != 1 && r.p1 != 3) {
			return c.off(swWrongParameter)
		}
		return c.attest(Slot(r.p1))
	}
	return c.off(swNoInstruction)
}

// try compares a PIN and keeps its counter (M7).
func (p *pin) try(value []byte) uint16 {
	if p.tries == 0 {
		return swBlocked
	}
	if !bytes.Equal(p.value, value) {
		p.tries--
		return swSecurity
	}
	p.tries = maxTries
	return swSuccess
}

func (c *Card) verify(r request) answer {
	var state *bool
	p := &c.user
	switch r.p2 {
	case 0x81:
		state = &c.signOK
	case 0x82:
		state = &c.userOK
	case 0x83:
		state, p = &c.admOK, &c.admin
	default:
		return c.off(swWrongParameter)
	}
	switch {
	case r.p1 == 0xFF && len(r.data) == 0:
		*state = false
		return success(nil)
	case r.p1 != 0x00 || len(r.data) == 0: // a verification with no PIN asks for the state; no layer needs it
		return c.off(swWrongParameter)
	}
	sw := p.try(r.data)
	*state = sw == swSuccess
	return refuse(sw)
}

func (c *Card) change(r request) answer {
	p, least := &c.user, 6
	switch {
	case r.p1 == 0 && r.p2 == 0x81:
	case r.p1 == 0 && r.p2 == 0x83:
		p, least = &c.admin, 8
	default:
		return c.off(swWrongParameter)
	}
	n := min(len(p.value), len(r.data)) // the card knows where the old PIN ends by its own length
	if sw := p.try(r.data[:n]); sw != swSuccess {
		return refuse(sw)
	}
	if next := r.data[n:]; len(next) >= least && len(next) <= 127 {
		p.value = append([]byte(nil), next...)
		return success(nil)
	}
	return refuse(swWrongData)
}

func (c *Card) putData(tag uint16, data []byte) answer {
	if !c.admOK {
		return refuse(swSecurity)
	}
	switch tag {
	case 0x00C1, 0x00C3:
		if !bytes.Equal(data, attributesP384) {
			return c.off(swWrongData)
		}
		k := &c.keys[tag-0x00C0]
		*k = key{attributes: attributesP384, touch: k.touch} // M18
	case 0x00C4:
		if len(data) != 1 || data[0] > 1 {
			return c.off(swWrongData)
		}
		c.several = data[0]
	case 0x00C7, 0x00C8, 0x00C9:
		if len(data) != 20 {
			return c.off(swWrongLength)
		}
		copy(c.keys[tag-0x00C6].fingerprint[:], data)
	case 0x00CE, 0x00CF, 0x00D0:
		if len(data) != 4 {
			return c.off(swWrongLength)
		}
		copy(c.keys[tag-0x00CD].created[:], data)
	case 0x00D6, 0x00D7, 0x00D8:
		if len(data) != 2 || data[1] != 0x20 || data[0] > TouchCachedFixed {
			return c.off(swWrongData)
		}
		k := &c.keys[tag-0x00D5]
		if k.touch == TouchFixed || k.touch == TouchCachedFixed {
			return refuse(swConditions) // M15
		}
		k.touch = data[0]
	default:
		return c.off(swWrongParameter)
	}
	return success(nil)
}

func (c *Card) keyPair(params uint16, template []byte) answer {
	var s Slot
	switch {
	case bytes.Equal(template, []byte{0xB6, 0x00}):
		s = Signature
	case bytes.Equal(template, []byte{0xB8, 0x00}):
		s = Decryption
	case bytes.Equal(template, []byte{0xA4, 0x00}):
		s = Authentication
	default:
		return c.off(swWrongData)
	}
	k := &c.keys[s]
	a := answer{sw: swSuccess}
	switch params {
	case 0x8100:
		if k.private == nil {
			return refuse(swNotFound) // M10
		}
	case 0x8000:
		if !c.admOK {
			return refuse(swSecurity)
		}
		if !bytes.Equal(k.attributes, attributesP384) {
			return c.off(swConditions) // a real card makes a key of the other kind; the model has none
		}
		k.private, k.origin, k.certificate = newKey(), keyGenerated, nil // M11
		if s == Signature {
			c.signatures = 0
		}
		a.wait = GenerateTime
	default:
		return c.off(swWrongParameter)
	}
	point, err := k.private.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	a.data = object(0x7F49, object(0x86, point))
	return a
}

func (c *Card) sign(digest []byte) answer {
	if !c.signOK {
		return refuse(swSecurity) // M12
	}
	a := c.use(Signature, digest)
	if a.sw == swSuccess {
		c.signatures++
		c.signOK = c.several == 1
	}
	return a
}

// use signs a SHA-384 digest with the key of a slot, after its touch: the answer is r and s, 48 bytes each
// (section 7.2.10).
func (c *Card) use(s Slot, digest []byte) answer {
	k := &c.keys[s]
	if k.private == nil {
		return refuse(swNotFound) // M10
	}
	if len(digest) != 48 {
		return c.off(swWrongData)
	}
	wait, touched := c.touch(k.touch)
	if !touched {
		return answer{sw: swSecurity, wait: wait}
	}
	x, y, err := ecdsa.Sign(rand.Reader, k.private, digest)
	if err != nil {
		panic(err)
	}
	out := make([]byte, 96)
	x.FillBytes(out[:48])
	y.FillBytes(out[48:])
	return answer{data: out, sw: swSuccess, wait: wait + SignTime}
}

// touch waits for the person when the setting asks for it: the time that it took and whether the command may go on.
func (c *Card) touch(setting byte) (time.Duration, bool) {
	if setting == TouchOff {
		return 0, true
	}
	if c.o.Touch != nil {
		if after, touched := c.o.Touch(); touched && after < MissedTouchTime {
			return after, true
		}
	}
	return MissedTouchTime, false
}

// attest writes the certificate of a key into its object 7F21 (M13).
func (c *Card) attest(s Slot) answer {
	k := &c.keys[s]
	switch {
	case !c.signOK:
		return refuse(swSecurity)
	case k.private == nil:
		return refuse(swNotFound) // M10
	case k.origin != keyGenerated:
		return refuse(swConditions)
	}
	k.certificate = c.certify("openpgpcardtest key", &k.private.PublicKey)
	return answer{sw: swSuccess, wait: SignTime}
}

// certify makes a certificate for a public key, signed by the key that attests.
func (c *Card) certify(name string, public *ecdsa.PublicKey) []byte {
	from := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: from, NotAfter: from.AddDate(20, 0, 0),
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "openpgpcardtest card"}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, public, c.attestKey)
	if err != nil {
		panic(err)
	}
	return der
}

// object is a data object: the tag, the length in its shortest form and the value.
func object(tag uint16, parts ...[]byte) []byte {
	value := bytes.Join(parts, nil)
	var out []byte
	if tag > 0xFF {
		out = append(out, byte(tag>>8))
	}
	out = append(out, byte(tag))
	switch n := len(value); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = binary.BigEndian.AppendUint16(append(out, 0x82), uint16(n)) //nolint:gosec // an object of the card is small
	}
	return append(out, value...)
}
