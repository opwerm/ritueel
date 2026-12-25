package attest

import "encoding/asn1"

// oidCommonName is the attribute of a common name in a subject.
var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}

// SoleCommonName reads the DER of a subject that is one relative name of one attribute, the common name, as a
// UTF8String or a PrintableString, and returns its value. It reports false for every other subject. The value
// is the text of the certificate as it stands: a caller compares it and does not print it.
func SoleCommonName(rawSubject []byte) (string, bool) {
	seq, ok := oneValue(rawSubject, asn1.TagSequence)
	if !ok {
		return "", false
	}
	set, ok := oneValue(seq, asn1.TagSet)
	if !ok {
		return "", false
	}
	atv, ok := oneValue(set, asn1.TagSequence)
	if !ok {
		return "", false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(atv, &oid)
	if err != nil || !oid.Equal(oidCommonName) {
		return "", false
	}
	var val asn1.RawValue
	rest, err = asn1.Unmarshal(rest, &val)
	if err != nil || len(rest) != 0 || val.Class != asn1.ClassUniversal || val.IsCompound {
		return "", false
	}
	if val.Tag != asn1.TagUTF8String && val.Tag != asn1.TagPrintableString {
		return "", false
	}
	return string(val.Bytes), true
}

// oneValue reads one universal, constructed value of the tag and nothing after it, and returns its content.
func oneValue(der []byte, tag int) ([]byte, bool) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(der, &v)
	if err != nil || len(rest) != 0 || v.Class != asn1.ClassUniversal || v.Tag != tag || !v.IsCompound {
		return nil, false
	}
	return v.Bytes, true
}

// Uint reads one DER INTEGER and nothing after it: not negative, in its shortest form, with at most 8 octets
// of content. It reports false for anything else.
func Uint(v []byte) (uint64, bool) {
	if len(v) < 3 || v[0] != asn1.TagInteger || int(v[1]) != len(v)-2 || v[1] > 8 {
		return 0, false
	}
	c := v[2:]
	if c[0]&0x80 != 0 {
		return 0, false
	}
	if len(c) > 1 && c[0] == 0 && c[1]&0x80 == 0 {
		return 0, false
	}
	var n uint64
	for _, b := range c {
		n = n<<8 | uint64(b)
	}
	return n, true
}
