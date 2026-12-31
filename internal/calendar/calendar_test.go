package calendar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// component and property are what the reader of these tests makes of a file. It is written from
// RFC 5545, sections 3.1, 3.3.11 and 3.4, and shares nothing with the writer.
type component struct {
	name  string
	props []property
	subs  []*component
}

type property struct{ name, params, value string }

func (c *component) value(t *testing.T, name string) string {
	t.Helper()
	var found []string
	for _, p := range c.props {
		if p.name == name {
			found = append(found, p.value)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s has %d properties %s, want 1", c.name, len(found), name)
	}
	return found[0]
}

// unfold checks the line ends and the line length and joins the folded lines.
func unfold(t *testing.T, data []byte) []string {
	t.Helper()
	text := string(data)
	if !strings.HasSuffix(text, "\r\n") {
		t.Fatal("the file does not end with CRLF")
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(text, "\r\n"), "\r\n") {
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("a bare CR or LF in %q", line)
		}
		if len(line) > 75 {
			t.Fatalf("a line of %d octets: %q", len(line), line)
		}
		if !utf8.ValidString(line) {
			t.Fatalf("a character is split: %q", line)
		}
		if strings.HasPrefix(line, " ") {
			if len(lines) == 0 {
				t.Fatal("the first line is a continuation")
			}
			lines[len(lines)-1] += line[1:]
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func unescape(t *testing.T, s string) string {
	t.Helper()
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ';', ',':
			t.Fatalf("%q holds a %c that is not escaped", s, s[i])
		case '\\':
			i++
			if i == len(s) || !strings.ContainsRune(`\;,nN`, rune(s[i])) {
				t.Fatalf("%q holds a wrong escape", s)
			}
			if s[i] == 'n' || s[i] == 'N' {
				out.WriteByte('\n')
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func read(t *testing.T, data []byte) *component {
	t.Helper()
	root := &component{}
	stack := []*component{root}
	for _, line := range unfold(t, data) {
		head, value, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("no colon in %q", line)
		}
		name, params, _ := strings.Cut(head, ";")
		top := stack[len(stack)-1]
		switch name {
		case "BEGIN":
			sub := &component{name: value}
			top.subs = append(top.subs, sub)
			stack = append(stack, sub)
		case "END":
			if len(stack) == 1 || top.name != value {
				t.Fatalf("END:%s does not close %q", value, top.name)
			}
			stack = stack[:len(stack)-1]
		default:
			top.props = append(top.props, property{name, params, value})
		}
	}
	if len(stack) != 1 || len(root.subs) != 1 || len(root.props) != 0 {
		t.Fatal("not one closed object")
	}
	return root.subs[0]
}

func day(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

var made = time.Date(2026, 12, 30, 15, 4, 5, 0, time.UTC)

func sample() []Date {
	return []Date{
		{Kind: End, At: day(2027, 12, 31)},
		{Kind: Renewal, At: day(2027, 11, 29)},
		{Kind: End, At: day(2028, 2, 28)},
	}
}

func file(t *testing.T, at time.Time, dates []Date) []byte {
	t.Helper()
	data, err := File(at, dates)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// events gives "UID start end" of each event, in the order of the file.
func events(t *testing.T, cal *component) []string {
	t.Helper()
	var out []string
	for _, e := range cal.subs {
		out = append(out, e.value(t, "UID")+" "+e.value(t, "DTSTART")+" "+e.value(t, "DTEND"))
	}
	return out
}

func TestFile(t *testing.T) {
	cal := read(t, file(t, made, sample()))
	if cal.name != "VCALENDAR" || cal.value(t, "VERSION") != "2.0" || cal.value(t, "PRODID") == "" {
		t.Fatalf("not a calendar: %+v", cal)
	}
	want := []string{
		"renewal-1@calendar.ritueel.id 20271129 20271130",
		"end-1@calendar.ritueel.id 20271231 20280101",
		"end-2@calendar.ritueel.id 20280228 20280229",
	}
	if got := events(t, cal); !slices.Equal(got, want) {
		t.Fatalf("events %q, want %q", got, want)
	}
	for i, triggers := range [][]string{{"PT9H"}, {"-P30D", "-P7D"}, {"-P30D", "-P7D"}} {
		e := cal.subs[i]
		if e.name != "VEVENT" || e.value(t, "DTSTAMP") != "20261230T150405Z" || e.value(t, "TRANSP") != "TRANSPARENT" {
			t.Errorf("event %d: %+v", i, e)
		}
		if got := unescape(t, e.value(t, "SUMMARY")); got != "Renew keys with ritueel" {
			t.Errorf("summary %q", got)
		}
		for _, p := range e.props {
			if (p.name == "DTSTART" || p.name == "DTEND") && p.params != "VALUE=DATE" {
				t.Errorf("%s is not a date: %q", p.name, p.params)
			}
		}
		var got []string
		for _, a := range e.subs {
			if a.name != "VALARM" || a.value(t, "ACTION") != "DISPLAY" || a.value(t, "DESCRIPTION") == "" {
				t.Errorf("alarm: %+v", a)
			}
			got = append(got, a.value(t, "TRIGGER"))
		}
		if !slices.Equal(got, triggers) {
			t.Errorf("event %d reminds at %q, want %q", i, got, triggers)
		}
	}
}

// The file has these members and no other, so nothing about an owner, a card, an address or a key
// can stand in it.
func TestFileHoldsNothingElse(t *testing.T) {
	allowed := map[string][]string{
		"VCALENDAR": {"VERSION", "PRODID"},
		"VEVENT":    {"UID", "DTSTAMP", "SEQUENCE", "DTSTART", "DTEND", "SUMMARY", "DESCRIPTION", "TRANSP"},
		"VALARM":    {"ACTION", "TRIGGER", "DESCRIPTION"},
	}
	var walk func(c *component)
	walk = func(c *component) {
		for _, p := range c.props {
			if !slices.Contains(allowed[c.name], p.name) {
				t.Errorf("%s holds %s", c.name, p.name)
			}
		}
		for _, s := range c.subs {
			walk(s)
		}
	}
	walk(read(t, file(t, made, sample())))
}

func TestSameInputSameBytes(t *testing.T) {
	first := file(t, made, sample())
	other := sample()
	slices.Reverse(other)
	before := slices.Clone(other)
	// Another zone and another hour of the same day in UTC are the same input.
	other[0].At = other[0].At.Add(20 * time.Hour).In(time.FixedZone("east", 7*3600))
	before[0] = other[0]
	if second := file(t, made.In(time.FixedZone("west", -5*3600)), other); !bytes.Equal(first, second) {
		t.Fatalf("not the same bytes:\n%s\n%s", first, second)
	}
	if !slices.Equal(other, before) {
		t.Fatal("the dates of the caller were changed")
	}
}

// After a renewal the dates are later. The identifiers stay and the sequence grows, so that a
// second import replaces the entries and adds none.
func TestLaterFileReplacesTheEntries(t *testing.T) {
	first := read(t, file(t, made, sample()))
	later := sample()
	for i := range later {
		later[i].At = later[i].At.AddDate(1, 0, 0)
	}
	second := read(t, file(t, made.Add(time.Second), later))
	if len(first.subs) != len(second.subs) {
		t.Fatal("another number of events")
	}
	for i := range first.subs {
		a, b := first.subs[i], second.subs[i]
		if a.value(t, "UID") != b.value(t, "UID") {
			t.Errorf("event %d has another identifier", i)
		}
		if a.value(t, "SEQUENCE") != "31417445" || b.value(t, "SEQUENCE") != "31417446" {
			t.Errorf("event %d: sequence %s then %s", i, a.value(t, "SEQUENCE"), b.value(t, "SEQUENCE"))
		}
	}
}

func TestRefusals(t *testing.T) {
	good := Date{Kind: End, At: day(2027, 1, 1)}
	for name, c := range map[string]struct {
		made  time.Time
		dates []Date
		want  error
	}{
		"no dates":             {made, nil, ErrNoDates},
		"too many":             {made, slices.Repeat([]Date{good}, MaxDates+1), ErrTooManyDates},
		"no kind":              {made, []Date{{At: good.At}}, ErrKind},
		"unknown kind":         {made, []Date{{Kind: 3, At: good.At}}, ErrKind},
		"no day":               {made, []Date{{Kind: End}}, ErrDay},
		"a day before 1970":    {made, []Date{{Kind: End, At: day(1969, 12, 31)}}, ErrDay},
		"a day with no next":   {made, []Date{{Kind: End, At: day(9999, 1, 1)}}, ErrDay},
		"no time of making":    {time.Time{}, []Date{good}, ErrMade},
		"made before 2026":     {day(2025, 12, 31), []Date{good}, ErrMade},
		"made after the range": {day(2095, 1, 1), []Date{good}, ErrMade},
	} {
		data, err := File(c.made, c.dates)
		if !errors.Is(err, c.want) || data != nil {
			t.Errorf("%s: %v and %d bytes, want %v", name, err, len(data), c.want)
		}
	}
	if _, err := File(made, slices.Repeat([]Date{good}, MaxDates)); err != nil {
		t.Errorf("the largest number of dates: %v", err)
	}
}

// The words of today are short and plain. The writer of a line escapes and folds any text, so that
// other words later stay right.
func TestTextLine(t *testing.T) {
	for _, text := range []string{
		`a\b; c, d` + "\nnext\r\nlast",
		strings.Repeat("x", 67),
		strings.Repeat("x", 68),
		strings.Repeat("é", 200),
		"a" + strings.Repeat("ж", 200),
		strings.Repeat(",", 120),
	} {
		var b bytes.Buffer
		writeText(&b, "SUMMARY", text)
		lines := unfold(t, b.Bytes())
		if len(lines) != 1 {
			t.Fatalf("%d lines", len(lines))
		}
		value, ok := strings.CutPrefix(lines[0], "SUMMARY:")
		if !ok {
			t.Fatalf("%q", lines[0])
		}
		if got, want := unescape(t, value), strings.ReplaceAll(text, "\r\n", "\n"); got != want {
			t.Errorf("read back %q, want %q", got, want)
		}
	}
}
