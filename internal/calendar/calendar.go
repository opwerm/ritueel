// Package calendar writes the one calendar file of the dates to act on, in the format of RFC 5545
// (record 0020, rule 16). [Read] takes the dates from the folders of the owners, [File] writes them and
// [Save] puts the file in its place.
//
// The file is written from days and nothing else, so it cannot name an owner, a card, an address or
// a key. Every entry has the same title, takes a whole day and has its reminders.
//
// A second import changes the entries and does not double them: the identifier of an entry is its
// kind and its place among the days of that kind, not its day and not its key. A later file with as
// many days therefore replaces every entry. ritueel keeps nothing of an earlier file, so an entry of
// an earlier file that has no successor, after a day was dropped, stays in the calendar.
package calendar

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind says what a date is. It decides when the calendar reminds.
type Kind int

const (
	// Renewal is the day from which a renewal can be made.
	Renewal Kind = iota + 1
	// End is the day on which something ends.
	End
)

// Date is one day to act on. Only the day in UTC of At is used.
type Date struct {
	Kind Kind
	At   time.Time
	// Files is only of the renewal of a company's root: the day by which its machines need the new files. It is zero
	// for every other date.
	Files time.Time
}

// MaxDates is the largest number of dates of one file.
const MaxDates = 1000

// The refusals of File.
var (
	ErrNoDates      = errors.New("calendar: there is no date to write")
	ErrTooManyDates = errors.New("calendar: there are too many dates for one file")
	ErrKind         = errors.New("calendar: a date has no known kind")
	ErrDay          = errors.New("calendar: a date has no day that a calendar file can hold")
	ErrMade         = errors.New("calendar: the time of the file is not between 2026 and 2093")
)

const (
	summary = "Renew keys with ritueel"
	// lineOctets is the longest line without its end (RFC 5545, section 3.1).
	lineOctets = 75
)

// sequenceStart is where the revision numbers of the entries begin.
var sequenceStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// kinds holds, for each kind, the word of its identifiers and when it reminds, from the start of
// the day (RFC 5545, section 3.8.6.3).
var kinds = map[Kind]struct {
	word     string
	triggers []string
}{
	Renewal: {"renewal", []string{"PT9H"}},
	End:     {"end", []string{"-P30D", "-P7D"}},
}

// File gives the calendar file of the dates, as made at the given time. The same time and the same
// dates, in any order, give the same bytes. A file made later counts as a newer revision of the
// entries.
func File(made time.Time, dates []Date) ([]byte, error) {
	// The revision number is the seconds since sequenceStart and has to fit an INTEGER
	// (RFC 5545, section 3.3.8).
	sequence := made.Unix() - sequenceStart.Unix()
	if sequence < 0 || sequence > math.MaxInt32 {
		return nil, ErrMade
	}
	sorted, err := days(dates)
	if err != nil {
		return nil, err
	}

	stamp := made.UTC().Format("20060102T150405Z")
	var b bytes.Buffer
	writeLine(&b, "BEGIN:VCALENDAR")
	writeLine(&b, "VERSION:2.0")
	writeText(&b, "PRODID", "-//ritueel//calendar//EN")
	place := map[Kind]int{}
	for _, d := range sorted {
		kind := kinds[d.Kind]
		place[d.Kind]++
		writeLine(&b, "BEGIN:VEVENT")
		writeText(&b, "UID", fmt.Sprintf("%s-%d@calendar.ritueel.id", kind.word, place[d.Kind]))
		writeLine(&b, "DTSTAMP:"+stamp)
		writeLine(&b, fmt.Sprintf("SEQUENCE:%d", sequence))
		writeLine(&b, "DTSTART;VALUE=DATE:"+d.At.Format("20060102"))
		writeLine(&b, "DTEND;VALUE=DATE:"+d.At.AddDate(0, 0, 1).Format("20060102"))
		writeText(&b, "SUMMARY", summary)
		if !d.Files.IsZero() {
			writeText(&b, "DESCRIPTION", "After the renewal of a company's root, your machines need the new files by "+
				d.Files.UTC().Format("2 January 2006")+".")
		}
		// The day is a note and does not make the person busy.
		writeLine(&b, "TRANSP:TRANSPARENT")
		for _, trigger := range kind.triggers {
			writeLine(&b, "BEGIN:VALARM")
			writeLine(&b, "ACTION:DISPLAY")
			writeLine(&b, "TRIGGER:"+trigger)
			writeText(&b, "DESCRIPTION", summary)
			writeLine(&b, "END:VALARM")
		}
		writeLine(&b, "END:VEVENT")
	}
	writeLine(&b, "END:VCALENDAR")
	return b.Bytes(), nil
}

// days checks the dates and gives a copy of them as days in UTC, in order.
func days(dates []Date) ([]Date, error) {
	// A calendar object holds at least one component (RFC 5545, section 3.6).
	if len(dates) == 0 {
		return nil, ErrNoDates
	}
	if len(dates) > MaxDates {
		return nil, ErrTooManyDates
	}
	out := make([]Date, 0, len(dates))
	for _, d := range dates {
		if _, ok := kinds[d.Kind]; !ok {
			return nil, ErrKind
		}
		y, m, day := d.At.UTC().Date()
		// A year has four digits, also the year of the day after (section 3.3.4).
		if d.At.IsZero() || y < 1970 || y > 9998 {
			return nil, ErrDay
		}
		out = append(out, Date{Kind: d.Kind, At: time.Date(y, m, day, 0, 0, 0, 0, time.UTC), Files: d.Files})
	}
	slices.SortFunc(out, func(a, b Date) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		if c := int(a.Kind) - int(b.Kind); c != 0 {
			return c
		}
		return a.Files.Compare(b.Files)
	})
	return out, nil
}

// textEscapes are the escapes of a TEXT value (RFC 5545, section 3.3.11).
var textEscapes = strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\r\n", `\n`, "\n", `\n`)

// writeText writes a property with a TEXT value.
func writeText(b *bytes.Buffer, name, text string) {
	writeLine(b, name+":"+textEscapes.Replace(text))
}

// writeLine writes one content line, folded so that no line is longer than lineOctets, and never
// inside a character (RFC 5545, section 3.1).
func writeLine(b *bytes.Buffer, line string) {
	room := lineOctets
	for len(line) > room {
		cut := room
		for cut > 0 && !utf8.RuneStart(line[cut]) {
			cut--
		}
		b.WriteString(line[:cut])
		b.WriteString("\r\n ")
		line = line[cut:]
		// The space of a continuation counts.
		room = lineOctets - 1
	}
	b.WriteString(line)
	b.WriteString("\r\n")
}
