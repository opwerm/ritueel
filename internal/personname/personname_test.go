package personname_test

import (
	"strings"
	"testing"
	"unicode"

	"ritueel.id/ritueel/internal/personname"
)

func TestTheLettersOfAName(t *testing.T) {
	for _, c := range [][2]string{
		{"", ""},
		{"Ada Example", ""},
		{"D. O'Tester-Smith 2", ""},
		{"Zo\u00e9 Example", ""},
		{"\u0141ukasz \u017b\u00f3\u0142\u0107", ""},
		{"\u015eule I\u015f\u0131k", ""},
		{"Nguy\u1ec5n Th\u1ecb \u00c1nh", ""},
		{"\u0416\u0430\u043d\u043d\u0430 \u041f\u0440\u0438\u043c\u0435\u0440", ""},
		{"\u0395\u03bb\u03ad\u03bd\u03b7", ""},
		// the letter and its accent apart
		{"Zoe\u0301 Example", "U+0301"},
		// letters of two scripts: the second letter is a Cyrillic a
		{"A\u0434a Example", "Latin and Cyrillic"},
		{"\u0410da Example", "Cyrillic and Latin"},
		{"Ad\u03b1", "Latin and Greek"},
		// a name of Cyrillic letters that reads as "Capa", and one of Greek capitals that reads as "TOM"
		{"\u0421\u0430\u0440\u0430", "only Cyrillic letters"},
		{"\u03a4\u039f\u039c", "only Greek letters"},
		// not seen, or read in another direction
		{"Ada\u202e", "U+202E"},
		{"Ada\u200bExample", "U+200B"},
		{"Ada\u00a0Example", "U+00A0"},
		{"\u05d0\u05d1", "U+05D0"},
		{"\u0627\u0628", "U+0627"},
		// letters with a second spelling, or with the form of another sign
		{"\uff21da", "U+FF21"},
		{"\u212bsa", "U+212B"},
		{"\ufb01n", "U+FB01"},
		{"\u017fam", "U+017F"},
		{"\u0133s", "U+0133"},
		{"Hi\u01c3", "U+01C3"},
		{"\U0001d400da", "U+1D400"},
		{"Ada\u00d7", "U+00D7"},
		{"Ada\xff", "U+FFFD"},
	} {
		name, want := c[0], c[1]
		got := personname.Problem(name)
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("%+q: %q, want %q in it", name, got, want)
		}
		if strings.ContainsFunc(got, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Errorf("%+q: the text is not printable ASCII: %+q", name, got)
		}
	}
}

// Every character that a name may hold is a letter that is seen, has one form and stands in one script of the standard tables.
func TestEveryLetterOfTheTablesIsALetterOfItsScript(t *testing.T) {
	n := 0
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if !personname.Allowed(r) {
			continue
		}
		n++
		if !unicode.In(r, unicode.Lu, unicode.Ll) || !unicode.In(r, unicode.Latin, unicode.Greek, unicode.Cyrillic) {
			t.Errorf("U+%04X is not a letter of the three scripts", r)
		}
	}
	if n < 500 {
		t.Errorf("the tables hold %d letters", n)
	}
	for _, r := range "éèüßøåłńşğőžÉЖжёйїєґѣΩώς" {
		if !personname.Allowed(r) {
			t.Errorf("U+%04X is refused", r)
		}
	}
	for _, r := range "a7 -" {
		if personname.Allowed(r) {
			t.Errorf("%q is of ASCII, which the caller judges", r)
		}
	}
}
