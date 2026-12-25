package mgmtapp

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// a page with the objects that must be there.
func pageOf(extra ...[]byte) []byte {
	body := slices.Concat(append([][]byte{
		{tagSerial, 4, 0, 0, 0, 1},
		{tagVersion, 3, 5, 7, 4},
		{tagConfigLock, 1, 0},
		{tagUSBSupported, 2, 0x03, 0x3B},
		{tagUSBEnabled, 1, 0x3B},
	}, extra...)...)
	return append([]byte{byte(len(body))}, body...)
}

func parse(pages ...[]byte) (Info, error) {
	var c collector
	for _, p := range pages {
		if _, err := c.page(p); err != nil {
			return Info{}, err
		}
	}
	return c.info()
}

func TestParse(t *testing.T) {
	i, err := parse(pageOf(
		[]byte{tagFormFactor, 1, 0xC3}, []byte{tagFIPSCapable, 1, 2}, []byte{tagFIPSApproved, 2, 1, 4},
		[]byte{tagPINComplexity, 1, 1}, []byte{tagNFCRestricted, 1, 1}, []byte{tagDeviceFlags, 1, 0x80},
		[]byte{tagPartNumber, 0x81, 1, 'x'}, []byte{tagSTMVersion, 3, 1, 2, 3},
	))
	if err != nil {
		t.Fatal(err)
	}
	want := Info{
		Serial: 1, Firmware: [3]byte{5, 7, 4}, FormFactor: 3, FIPSSeries: true, SecurityKey: true,
		USB:           Interface{Supported: 0x033B, Enabled: 0x3B},
		NFCRestricted: true, PINComplexity: true, FIPSCapable: 2, FIPSApproved: 0x0104, DeviceFlags: 0x80,
	}
	if i != want {
		t.Errorf("%+v", i)
	}
}

func TestParseRefuses(t *testing.T) {
	short := pageOf()
	for name, p := range map[string][]byte{
		"no byte":               {},
		"a length too small":    append([]byte{short[0] - 1}, short[1:]...),
		"a length too large":    append([]byte{short[0] + 1}, short[1:]...),
		"too long a page":       append([]byte{0}, make([]byte, maxPage)...),
		"a tag alone":           pageOf([]byte{0x7E}),
		"a long tag cut":        pageOf([]byte{0x5F, 0x80}),
		"a tag of four bytes":   pageOf([]byte{0x5F, 0x80, 0x80, 0x01, 0}),
		"a length 80":           pageOf([]byte{0x7E, 0x80}),
		"a length 82":           pageOf([]byte{0x7E, 0x82, 0, 0}),
		"a value past":          pageOf([]byte{0x7E, 2, 0}),
		"a flag of 2":           pageOf([]byte{tagPINComplexity, 1, 2}),
		"a number of 3 bytes":   pageOf([]byte{tagFIPSCapable, 3, 0, 0, 0}),
		"NFC enabled alone":     pageOf([]byte{tagNFCEnabled, 1, 1}),
		"NFC supported alone":   pageOf([]byte{tagNFCSupported, 1, 1}),
		"NFC empty":             pageOf([]byte{tagNFCSupported, 0}, []byte{tagNFCEnabled, 0}),
		"a form factor of two":  pageOf([]byte{tagFormFactor, 2, 0, 0}),
		"a mark of two bytes":   pageOf([]byte{tagMoreData, 2, 0, 1}),
		"two marks":             pageOf([]byte{tagMoreData, 1, 0}, []byte{tagMoreData, 1, 0}),
		"nothing but the count": {0},
	} {
		if _, err := parse(p); !errors.Is(err, ErrUnexpectedData) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Each object that a change rests on must be there.
	for _, tag := range []byte{tagSerial, tagVersion, tagConfigLock, tagUSBSupported, tagUSBEnabled} {
		var c collector
		if _, err := c.page(pageOf()); err != nil {
			t.Fatal(err)
		}
		delete(c.values, uint32(tag))
		if _, err := c.info(); !errors.Is(err, ErrUnexpectedData) {
			t.Errorf("without %02X: %v", tag, err)
		}
	}
}

// A card that always announces another page is not read for ever.
func TestReadStopsAfterTheLastPage(t *testing.T) {
	tr := &endless{}
	s := &Session{t: tr}
	if _, err := s.read(); !errors.Is(err, ErrUnexpectedData) {
		t.Error(err)
	}
	if tr.n != maxPages {
		t.Errorf("%d reads", tr.n)
	}
}

type endless struct {
	Transport
	n int
}

func (e *endless) Transmit([]byte, time.Duration) ([]byte, error) {
	e.n++
	return []byte{3, tagMoreData, 1, 1, 0x90, 0x00}, nil
}

func FuzzPage(f *testing.F) {
	f.Add(pageOf())
	f.Add([]byte{3, tagMoreData, 1, 1})
	f.Fuzz(func(_ *testing.T, b []byte) {
		var c collector
		if _, err := c.page(b); err == nil {
			_, _ = c.info()
		}
	})
}
