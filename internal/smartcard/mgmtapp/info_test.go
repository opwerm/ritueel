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
		HasFIPS: true,
	}
	if i != want {
		t.Errorf("%+v", i)
	}
}

// A zero that the card gave is told from an object that it left out.
func TestWhatTheCardDidNotSay(t *testing.T) {
	form, capable, approved, blocked := []byte{tagFormFactor, 1, 1}, []byte{tagFIPSCapable, 2, 0, 0}, []byte{tagFIPSApproved, 2, 0, 0}, []byte{tagResetBlocked, 2, 0, 0}
	for name, tc := range map[string]struct {
		objects       [][]byte
		fips, blocked bool
	}{
		"all":                {[][]byte{form, capable, approved, blocked}, true, true},
		"none":               {nil, false, false},
		"no form factor":     {[][]byte{capable, approved, blocked}, false, true},
		"no capable":         {[][]byte{form, approved, blocked}, false, true},
		"no approved":        {[][]byte{form, capable, blocked}, false, true},
		"no blocked":         {[][]byte{form, capable, approved}, true, false},
		"only what is no no": {[][]byte{blocked}, false, true},
	} {
		i, err := parse(pageOf(tc.objects...))
		if err != nil || i.HasFIPS != tc.fips || i.HasResetBlocked != tc.blocked || i.FIPSSeries || i.FIPSCapable != 0 || i.FIPSApproved != 0 || i.ResetBlocked != 0 {
			t.Errorf("%s: %+v, %v", name, i, err)
		}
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

// A further page is read only while the serial number or the firmware is missing.
func TestIdentifyReadsAsFewPagesAsItCan(t *testing.T) {
	const more = tagMoreData
	serial, version := []byte{tagSerial, 4, 0, 0, 0, 1}, []byte{tagVersion, 3, 5, 7, 4}
	for name, tc := range map[string]struct {
		pages [][]byte
		want  Identity
		err   error
		reads int
	}{
		"both on the first": {[][]byte{slices.Concat(serial, version, []byte{more, 1, 1}), {0x7E, 0}}, Identity{Serial: 1, Firmware: [3]byte{5, 7, 4}}, nil, 1},
		"one on each":       {[][]byte{slices.Concat(serial, []byte{more, 1, 1}), slices.Concat(version, []byte{more, 1, 1}), {0x7E, 0}}, Identity{Serial: 1, Firmware: [3]byte{5, 7, 4}}, nil, 2},
		"no firmware":       {[][]byte{serial}, Identity{Serial: 1, NoNFC: true}, nil, 1},
		"firmware cut":      {[][]byte{slices.Concat(serial, []byte{tagVersion, 2, 5, 7})}, Identity{}, ErrUnexpectedData, 1},
		"no serial number":  {[][]byte{slices.Concat(version, []byte{more, 1, 1}), {0x7E, 0}}, Identity{}, ErrNoSerial, 2},
	} {
		tr := &paged{pages: tc.pages}
		got, err := (&Session{t: tr}).identify()
		if got != tc.want || !errors.Is(err, tc.err) || tr.n != tc.reads {
			t.Errorf("%s: %+v, %v, %d reads", name, got, err, tr.n)
		}
	}
	tr := &endless{}
	if _, err := (&Session{t: tr}).identify(); !errors.Is(err, ErrUnexpectedData) || tr.n != maxPages {
		t.Errorf("a card without an end: %v, %d reads", err, tr.n)
	}
}

type paged struct {
	Transport
	pages [][]byte
	n     int
}

func (p *paged) Transmit([]byte, time.Duration) ([]byte, error) {
	page := p.pages[p.n]
	p.n++
	return slices.Concat([]byte{byte(len(page))}, page, []byte{0x90, 0x00}), nil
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
