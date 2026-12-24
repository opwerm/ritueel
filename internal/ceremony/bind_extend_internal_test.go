package ceremony

import (
	"testing"
	"time"
)

// The rule of the extension, with a key that has no end among its cases: such a key is never extended.
func TestExtendedEnd(t *testing.T) {
	t.Parallel()
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	noon := day(2027, 12, 27).Add(12 * time.Hour)
	for name, c := range map[string]struct {
		hasEnd      bool
		end, needed time.Time
		wanted      time.Time
		want        time.Time // zero when the key is not extended
	}{
		"no end":                             {false, time.Time{}, noon, day(2029, 11, 26), time.Time{}},
		"it ends after the subkey":           {true, day(2029, 11, 26), noon, day(2029, 11, 26), time.Time{}},
		"it ends with the subkey":            {true, noon, noon, day(2029, 11, 26), time.Time{}},
		"it ends a second before":            {true, noon.Add(-time.Second), noon, day(2027, 12, 27), day(2027, 12, 28)},
		"the wanted end is long enough":      {true, day(2027, 1, 1), noon, day(2028, 5, 1), day(2028, 5, 1)},
		"the wanted end is the end itself":   {true, day(2027, 1, 1), noon, day(2027, 1, 1), day(2027, 12, 28)},
		"the subkey ends at the start of it": {true, day(2027, 1, 1), day(2027, 12, 27), day(2027, 1, 1), day(2027, 12, 27)},
		"the last day of a year":             {true, day(2027, 1, 1), day(2027, 12, 31).Add(time.Hour), day(2027, 1, 1), day(2028, 1, 1)},
	} {
		got, extend := extendedEnd(c.hasEnd, c.end, c.needed, c.wanted)
		if extend == c.want.IsZero() || !got.Equal(c.want) {
			t.Errorf("%s: %v, %v, want %v", name, got, extend, c.want)
		}
	}
}

// The reader of a plan holds the end of the key to its subkeys: "never" with no extension, long enough with none, and too short only with one.
func TestTheEndOfTheKeyInAPlanFitsItsSubkeys(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	last := at.AddDate(0, 13, 0)
	text := "Quokka Tester <quokka@example.org>"
	good := &KeyExtension{End: "2027-12-28T00:00:00Z", UserIDs: []ExtendedUserID{{SHA256: digestHex([]byte(text)), Text: text, Primary: true}}}
	for name, c := range map[string]struct {
		end string
		ext *KeyExtension
		ok  bool
	}{
		"never":                          {endNever, nil, true},
		"never, extended":                {endNever, good, false},
		"long enough":                    {"2029-11-26T00:00:00Z", nil, true},
		"long enough, extended":          {"2029-11-26T00:00:00Z", good, false},
		"too short":                      {"2027-01-01T00:00:00Z", nil, false},
		"too short, extended":            {"2027-01-01T00:00:00Z", good, true},
		"ended, extended":                {"2026-01-01T00:00:00Z", good, true},
		"extended by more than the rule": {"2027-01-01T00:00:00Z", &KeyExtension{End: "2029-11-28T00:00:00Z", UserIDs: good.UserIDs}, false},
		"extended with no primary":       {"2027-01-01T00:00:00Z", &KeyExtension{End: good.End, UserIDs: []ExtendedUserID{{SHA256: good.UserIDs[0].SHA256, Text: text}}}, false},
	} {
		if err := (&Bindings{End: c.end, Extension: c.ext}).checkEnd(at, last); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
