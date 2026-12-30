// Package personname holds the one rule for the letters of a person's name that ritueel puts into a new user ID of an
// OpenPGP key: the name in ritueel.yaml, the names in want/openpgp.yaml and the check before a signature read it here.
//
// A name may hold the letters of the Latin, the Greek or the Cyrillic script, such as é or ж. A person compares a user
// ID by eye, so the rule keeps out what an eye cannot tell apart: letters of two scripts in one name, a name of another
// script that is made only of letters that look like Latin ones, a letter that is written as two characters, letters
// that are read from right to left, and every character that is not seen.
package personname

import (
	"fmt"
	"strings"
	"unicode"
)

// script is one script that a name may be written in.
type script int

const (
	none script = iota
	latin
	greek
	cyrillic
)

// words are the names of the scripts, in a refusal.
var words = map[script]string{latin: "Latin", greek: "Greek", cyrillic: "Cyrillic"}

// letters are the letters outside ASCII that a name may hold. Each is one character with one spelling: Unicode gives no
// other form of it that a normalisation would put in its place. Left out are the letters that are two letters in one
// character, the long s, the clicks and every other letter that a keyboard for a name does not write.
var letters = []struct {
	from, to rune
	script   script
}{
	{0x00C0, 0x00D6, latin}, {0x00D8, 0x00F6, latin}, {0x00F8, 0x0131, latin}, {0x0134, 0x013E, latin},
	{0x0141, 0x0148, latin}, {0x014A, 0x017E, latin}, {0x018F, 0x018F, latin}, {0x01A0, 0x01A1, latin},
	{0x01AF, 0x01B0, latin}, {0x01CD, 0x01DC, latin}, {0x0218, 0x021B, latin}, {0x0259, 0x0259, latin},
	{0x1E00, 0x1E99, latin}, {0x1E9E, 0x1E9E, latin}, {0x1EA0, 0x1EF9, latin},
	{0x0386, 0x0386, greek}, {0x0388, 0x038A, greek}, {0x038C, 0x038C, greek}, {0x038E, 0x03A1, greek},
	{0x03A3, 0x03CE, greek},
	{0x0400, 0x0481, cyrillic}, {0x048A, 0x04FF, cyrillic},
}

// lookLatin are the Greek and the Cyrillic letters that have the form of a Latin letter.
const lookLatin = "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧΆΈΉΊΌΎΪΫνορό" +
	"АВЕЅІЈКМНОРСТУХҮӀԌЁЇЀӐӒӖӢӮӰ" + "аеѕіјорсухүһӏёїѐӑӓӗ"

// scriptOf is the script of a letter that a name may hold, or none.
func scriptOf(r rune) script {
	if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' {
		return latin
	}
	for _, l := range letters {
		if r >= l.from && r <= l.to {
			return l.script
		}
	}
	return none
}

// Allowed reports whether a name may hold the character outside ASCII.
func Allowed(r rune) bool { return r >= 0x80 && scriptOf(r) != none }

// Problem is what is wrong with the letters of a name, or "" when nothing is. It judges letters and characters outside
// ASCII only: the length, the spaces and the signs of ASCII are for the caller. The text is ASCII and holds no letter of
// the name but its number, so it is safe to print.
func Problem(name string) string {
	var first script
	plain := true // whether every letter has the form of a Latin one
	for _, r := range name {
		s := scriptOf(r)
		switch {
		case s == none && r < 0x80:
			continue
		case s == none && unicode.In(r, unicode.M):
			return fmt.Sprintf("holds an accent that is a character of its own (U+%04X): write the letter with its accent as one character", r)
		case s == none:
			return fmt.Sprintf("holds the character U+%04X, which a name does not hold: use letters of the Latin, the Greek or the Cyrillic script", r)
		case first == none:
			first = s
		case s != first:
			return "mixes " + words[first] + " and " + words[s] + " letters, and some of them look the same: write a name in one script"
		}
		plain = plain && strings.ContainsRune(lookLatin, r)
	}
	if first != none && first != latin && plain {
		return "holds only " + words[first] + " letters that look like Latin ones: write it with Latin letters, or write more of the name"
	}
	return ""
}
