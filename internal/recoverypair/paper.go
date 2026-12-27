// Package recoverypair is the two halves of a backup recovery key:
// an ML-KEM-1024 key whose seed a person writes on paper, and a P-384 key that a
// card holds. The form of the paper is docs/reference/recovery-paper.md.
//
// The birth of a company's root on two root cards uses it, and that birth is not offered yet.
//
// A seed and a line of it are []byte, never a string, and the caller wipes them
// with Wipe. Go keeps copies that nothing can wipe: mlkem.DecapsulationKey1024
// holds the seed and the key expanded from it until the garbage collector frees
// the memory, and frees it without clearing it.
package recoverypair

import (
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// The form of the paper, version 1.
const (
	Version   = 1
	SeedSize  = mlkem.SeedSize // d and z of FIPS 203, as mlkem's Bytes gives them
	LineCount = 8
	LineSize  = SeedSize / LineCount // bytes of the seed on one line
	lineChars = 16
	dataChars = 13 // one zero bit and the 64 bits of the line
)

const (
	alphabet    = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32: no I, L, O, U
	checkDomain = "ritueel recovery paper v1"
)

// Why a typed line is refused.
var (
	ErrLength    = errors.New("the line has not 16 characters")
	ErrCharacter = errors.New("a character that the line cannot have")
	ErrCheck     = errors.New("the check digits do not fit")
)

type lineError struct {
	kind error
	text string
}

func (e *lineError) Error() string { return e.text }
func (e *lineError) Unwrap() error { return e.kind }

func refuse(kind error, format string, args ...any) error {
	return &lineError{kind, fmt.Sprintf(format, args...)}
}

// Wipe overwrites the buffers with zeros.
func Wipe(buffers ...[]byte) {
	for _, b := range buffers {
		clear(b)
	}
}

// Lines gives the eight lines of a seed, line 1 first, each as four groups of
// four characters.
func Lines(seed []byte) ([][]byte, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("a seed has %d bytes, not %d", SeedSize, len(seed))
	}
	lines := make([][]byte, LineCount)
	for i := range lines {
		lines[i] = writeLine(i+1, seed[i*LineSize:(i+1)*LineSize])
	}
	return lines, nil
}

func writeLine(number int, data []byte) []byte {
	v := binary.BigEndian.Uint64(data)
	check := checkDigits(number, data)
	var chars [lineChars]byte
	defer clear(chars[:])
	for i := range dataChars {
		chars[i] = alphabet[v>>(5*(dataChars-1-i))&31]
	}
	for i := range lineChars - dataChars {
		chars[dataChars+i] = alphabet[check>>(5*(lineChars-dataChars-1-i))&31]
	}
	line := make([]byte, 0, lineChars+3)
	for i, c := range chars {
		if i > 0 && i%4 == 0 {
			line = append(line, ' ')
		}
		line = append(line, c)
	}
	return line
}

// checkDigits is the first 15 bits of SHA-256 over the domain text, the line
// number as one byte and the eight bytes of the line.
func checkDigits(number int, data []byte) uint16 {
	var in [len(checkDomain) + 1 + LineSize]byte
	n := copy(in[:], checkDomain)
	in[n] = byte(number)
	copy(in[n+1:], data)
	sum := sha256.Sum256(in[:])
	defer clear(sum[:])
	defer clear(in[:])
	return binary.BigEndian.Uint16(sum[:]) >> 1
}

// value reads one typed character: lower case as upper case, O as 0, I and L as 1.
func value(r rune) (byte, bool) {
	if r >= 'a' && r <= 'z' {
		r -= 'a' - 'A'
	}
	switch r {
	case 'O':
		r = '0'
	case 'I', 'L':
		r = '1'
	}
	for i := range len(alphabet) {
		if rune(alphabet[i]) == r {
			return byte(i), true
		}
	}
	return 0, false
}

// ReadLine gives the eight bytes of line number (1 to 8) as a person typed it.
// Spaces and hyphens may stand anywhere. A refusal names the line, and counts the
// place of a character without the spaces and hyphens.
func ReadLine(number int, typed []byte) ([]byte, error) {
	if number < 1 || number > LineCount {
		return nil, fmt.Errorf("there is no line %d: the paper has %d lines", number, LineCount)
	}
	var values [lineChars]byte
	defer clear(values[:])
	n := 0
	for rest := typed; len(rest) > 0; {
		r, size := utf8.DecodeRune(rest)
		rest = rest[size:]
		if r == ' ' || r == '-' {
			continue
		}
		v, ok := value(r)
		if !ok {
			return nil, refuse(ErrCharacter, "line %d: character %d is %q, which the paper never has", number, n+1, r)
		}
		if n < lineChars {
			values[n] = v
		}
		n++
	}
	if n != lineChars {
		return nil, refuse(ErrLength, "line %d has %d characters, not %d", number, n, lineChars)
	}
	if values[0] > 15 {
		return nil, refuse(ErrCharacter, "line %d: character 1 must be 0 to 9 or A to F", number)
	}
	var v uint64
	for _, c := range values[:dataChars] {
		v = v<<5 | uint64(c)
	}
	var check uint16
	for _, c := range values[dataChars:] {
		check = check<<5 | uint16(c)
	}
	data := binary.BigEndian.AppendUint64(make([]byte, 0, LineSize), v)
	if checkDigits(number, data) != check {
		clear(data)
		return nil, refuse(ErrCheck, "line %d is wrong: its check digits do not fit", number)
	}
	return data, nil
}

// Read gives the seed of the eight typed lines, line 1 first. It refuses at the
// first wrong line.
func Read(lines [][]byte) ([]byte, error) {
	if len(lines) != LineCount {
		return nil, fmt.Errorf("the paper has %d lines, not %d", LineCount, len(lines))
	}
	seed := make([]byte, 0, SeedSize)
	for i, typed := range lines {
		data, err := ReadLine(i+1, typed)
		if err != nil {
			clear(seed)
			return nil, err
		}
		seed = append(seed, data...)
		clear(data)
	}
	return seed, nil
}
