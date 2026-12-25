package openpgpcard

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// The values that were measured on a YubiKey 5 with firmware 5.8.0 (the research note of 2026-12-24), with a
// made-up fingerprint, creation time and serial number.
func measured(t testing.TB) map[int][]byte {
	t.Helper()
	fp, err := hex.DecodeString("0414" + strings.Repeat("ab", 20))
	if err != nil {
		t.Fatal(err)
	}
	return map[int][]byte{
		extName:        {0x0c, 0x00},
		extSource:      {0x02, 0x01, 0x01},
		extFirmware:    {0x04, 0x03, 0x05, 0x08, 0x00},
		extFingerprint: fp,
		extCreated:     {0x04, 0x04, 0x67, 0x00, 0x00, 0x00},
		extCounter:     {0x02, 0x01, 0x03},
		extSerial:      {0x02, 0x04, 0x00, 0xbc, 0x61, 0x4e},
		extTouch:       {0x04, 0x01, 0x01},
		extFormFactor:  {0x04, 0x01, 0x01},
	}
}

func extensionsOf(values map[int][]byte) []pkix.Extension {
	var out []pkix.Extension
	for n := range 256 {
		if v, ok := values[n]; ok {
			out = append(out, pkix.Extension{Id: append(arc(), n), Value: v})
		}
	}
	return out
}

func TestTheMeasuredFieldsAreRead(t *testing.T) {
	f, err := parseFields(extensionsOf(measured(t)))
	if err != nil {
		t.Fatal(err)
	}
	if f.source != 1 || f.firmware != [3]byte{5, 8, 0} || f.serial != "12345678" || f.touch != "on" || f.formFactor != "1" || len(f.unread) != 0 {
		t.Errorf("fields %+v", f)
	}
	if f.fingerprintText() != strings.Repeat("ab", 20) {
		t.Errorf("fingerprint %s", f.fingerprintText())
	}
	if want := time.Unix(0x67000000, 0).UTC(); !f.createdTime().Equal(want) || f.createdTime().Location() != time.UTC {
		t.Errorf("created %v, want %v", f.createdTime(), want)
	}
}

// The authentication key's certificate has no signature counter, and the name and the form factor say nothing
// that is held to anything.
func TestTheFieldsThatMayBeLeftOut(t *testing.T) {
	for _, n := range []int{extName, extCounter, extFormFactor} {
		values := measured(t)
		delete(values, n)
		f, err := parseFields(extensionsOf(values))
		if err != nil {
			t.Errorf("without .%d: %v", n, err)
			continue
		}
		if (f.formFactor == "") != (n == extFormFactor) {
			t.Errorf("without .%d: form factor %q", n, f.formFactor)
		}
	}
}

func TestAMissingRequiredFieldIsRefused(t *testing.T) {
	for n, words := range map[int]string{
		extSource: "source", extFirmware: "firmware", extFingerprint: "fingerprint",
		extCreated: "creation time", extSerial: "serial number", extTouch: "touch setting",
	} {
		values := measured(t)
		delete(values, n)
		f, err := parseFields(extensionsOf(values))
		if f != nil || err == nil || !strings.Contains(err.Error(), "does not say the "+words) {
			t.Errorf("without .%d: %+v, %v", n, f, err)
		}
	}
	if f, err := parseFields(nil); f != nil || err == nil {
		t.Errorf("no extension: %+v, %v", f, err)
	}
}

// Every known extension with each value that is not its form is refused: another type, a constructed one, a
// value one byte too short and one too long, bytes after it, and nothing at all.
func TestAValueOfAnotherFormIsRefused(t *testing.T) {
	big65 := append([]byte{0x02, 0x09, 0x01}, make([]byte, 8)...)
	cases := map[int]map[string][]byte{
		extName: {
			"an OCTET STRING": {0x04, 0x00}, "a PrintableString": {0x13, 0x01, 'a'}, "not UTF-8": {0x0c, 0x01, 0xff}, "constructed": {0x2c, 0x02, 0x0c, 0x00},
		},
		extSource: {
			"an OCTET STRING": {0x04, 0x01, 0x01}, "empty": {0x02, 0x00}, "negative": {0x02, 0x01, 0xff}, "a leading zero": {0x02, 0x02, 0x00, 0x01},
			"over 64 bits": big65, "an ENUMERATED": {0x0a, 0x01, 0x01}, "context-specific": {0x82, 0x01, 0x01},
		},
		extFirmware: {
			"2 bytes": {0x04, 0x02, 5, 8}, "4 bytes": {0x04, 0x04, 5, 8, 0, 0}, "the raw bytes of a PIV slot": {5, 8, 0}, "an INTEGER": {0x02, 0x03, 5, 8, 0},
			"constructed": {0x24, 0x05, 0x04, 0x03, 5, 8, 0}, "a long length": {0x04, 0x81, 0x03, 5, 8, 0},
		},
		extFingerprint: {
			"19 bytes": append([]byte{0x04, 19}, make([]byte, 19)...), "21 bytes": append([]byte{0x04, 21}, make([]byte, 21)...),
			"32 bytes": append([]byte{0x04, 32}, make([]byte, 32)...), "the raw bytes": bytes.Repeat([]byte{0xab}, 20),
		},
		extCreated: {
			"3 bytes": {0x04, 0x03, 1, 2, 3}, "5 bytes": {0x04, 0x05, 0, 1, 2, 3, 4}, "an INTEGER": {0x02, 0x04, 0x67, 0, 0, 0},
		},
		extCounter: {
			"an OCTET STRING": {0x04, 0x01, 0x01}, "negative": {0x02, 0x01, 0x80}, "a leading zero": {0x02, 0x02, 0x00, 0x01},
		},
		extSerial: {
			"an OCTET STRING": {0x04, 0x04, 0x00, 0xbc, 0x61, 0x4e}, "zero": {0x02, 0x01, 0x00}, "negative": {0x02, 0x01, 0xff}, "over 64 bits": big65,
			"a leading zero": {0x02, 0x05, 0x00, 0x00, 0xbc, 0x61, 0x4e},
		},
		extTouch: {
			"no byte": {0x04, 0x00}, "2 bytes": {0x04, 0x02, 1, 0x20}, "an INTEGER": {0x02, 0x01, 0x01}, "a setting that is not known": {0x04, 0x01, 0x05}, "255": {0x04, 0x01, 0xff},
		},
		extFormFactor: {
			"no byte": {0x04, 0x00}, "2 bytes": {0x04, 0x02, 1, 1}, "an INTEGER": {0x02, 0x01, 0x01},
		},
	}
	if len(cases) != extFormFactor {
		t.Fatalf("%d extensions in the table, want %d", len(cases), extFormFactor)
	}
	for n, values := range cases {
		good := measured(t)[n]
		values["bytes after it"] = append(slices.Clone(good), 0x00)
		values["the value twice"] = append(slices.Clone(good), good...)
		values["nothing"] = []byte{}
		values["cut"] = good[:len(good)-1]
		for name, v := range values {
			all := measured(t)
			all[n] = v
			if f, err := parseFields(extensionsOf(all)); err == nil || f != nil {
				t.Errorf(".%d, %s (%x) is read: %+v", n, name, v, f)
			}
		}
	}
}

func TestTheTouchSettings(t *testing.T) {
	for b, want := range map[byte]string{0: "off", 1: "on", 2: "on, fixed", 3: "cached", 4: "cached, fixed"} {
		values := measured(t)
		values[extTouch] = []byte{0x04, 0x01, b}
		f, err := parseFields(extensionsOf(values))
		if err != nil || f.touch != want {
			t.Errorf("touch %d: %+v, %v, want %q", b, f, err, want)
		}
	}
	for b := 5; b < 256; b++ {
		if got := touchWords(byte(b)); got != "" {
			t.Errorf("touch %d is %q", b, got)
		}
	}
}

func TestAnExtensionThatStandsTwiceIsRefused(t *testing.T) {
	exts := extensionsOf(measured(t))
	for _, e := range exts {
		if f, err := parseFields(append(slices.Clone(exts), e)); err == nil || f != nil {
			t.Errorf("%v twice is read", e.Id)
		}
	}
	unknown := pkix.Extension{Id: append(arc(), 10), Value: []byte{1}}
	if f, err := parseFields(append(exts, unknown, unknown)); err == nil || f != nil {
		t.Error("an extension that is not known, twice, is read")
	}
}

// An extension of the arc that is not known is named and its value is not read; a critical one refuses, a known
// one too. An extension outside the arc is another reader's.
func TestUnknownAndCriticalExtensions(t *testing.T) {
	exts := extensionsOf(measured(t))
	more := func(id asn1.ObjectIdentifier, critical bool) []pkix.Extension {
		return append(slices.Clone(exts), pkix.Extension{Id: id, Critical: critical, Value: []byte{0xff}})
	}
	all := append(slices.Clone(exts),
		pkix.Extension{Id: append(arc(), 11), Value: []byte{1}},
		pkix.Extension{Id: append(arc(), 10), Value: []byte{1}},
		pkix.Extension{Id: append(arc(), 8, 1), Value: nil},
		pkix.Extension{Id: arc()},
		pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: []byte{1}},
		pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 3}, Value: []byte{1}},
	)
	f, err := parseFields(all)
	if err != nil {
		t.Fatal(err)
	}
	const a = "1.3.6.1.4.1.41482.5"
	if want := []string{a, a + ".8.1", a + ".10", a + ".11"}; !slices.Equal(f.unread, want) {
		t.Errorf("unread %v, want %v", f.unread, want)
	}
	for _, id := range []asn1.ObjectIdentifier{append(arc(), 10), append(arc(), 77), append(arc(), 8, 1), arc()} {
		if f, err := parseFields(more(id, true)); err == nil || f != nil {
			t.Errorf("the critical extension %v is read", id)
		}
	}
	for i := range exts {
		critical := slices.Clone(exts)
		critical[i].Critical = true
		if f, err := parseFields(critical); err == nil || f != nil {
			t.Errorf("the critical extension %v is read", critical[i].Id)
		}
	}
	// Outside the arc nothing is judged here: the chain refuses a critical one before.
	if _, err := parseFields(more(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 51}, true)); err != nil {
		t.Errorf("an extension outside the arc: %v", err)
	}
}

// FuzzParseFields reads any value as any extension beside the measured ones: what is read is in its form, and
// nothing is returned with an error.
func FuzzParseFields(f *testing.F) {
	for n, v := range measured(f) {
		f.Add(n, v)
	}
	f.Add(10, []byte{1})
	f.Fuzz(func(t *testing.T, n int, value []byte) {
		if n < 0 {
			return
		}
		values := extensionsOf(measured(t))
		values = slices.DeleteFunc(values, func(e pkix.Extension) bool { return e.Id[len(e.Id)-1] == n })
		got, err := parseFields(append(values, pkix.Extension{Id: append(arc(), n), Value: value}))
		if err != nil {
			if got != nil || err.Error() == "" {
				t.Fatalf("%+v beside %v", got, err)
			}
			return
		}
		if n, ok := new(big.Int).SetString(got.serial, 10); !ok || n.Sign() <= 0 || n.String() != got.serial {
			t.Fatalf("serial number %q", got.serial)
		}
		if got.touch == "" || (n > extFormFactor || n == 0) != (len(got.unread) == 1) {
			t.Fatalf("fields %+v", got)
		}
	})
}
