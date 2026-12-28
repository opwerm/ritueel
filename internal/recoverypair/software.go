package recoverypair

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/strictjson"
)

// The pair in software is one file with both private halves, closed with a passphrase of its own (record 0015). Its form
// is docs/reference/recovery-software.md. The birth of a company's root makes it, behind the switch, and new
// recovery-pair makes it alone.
//
// Each half is made from random bytes of its own. The 32-byte seed from which the HPKE draft derives both halves is never
// made, stored or used.

const (
	// SoftwareVersion is the version of the form of the file. It is not the version of the HPKE draft.
	SoftwareVersion = 1
	// scalarSize is the length of a P-384 private key, big-endian, with leading zeros.
	scalarSize = 48
)

// What a refusal of [OpenSoftware] is besides [software.ErrRecoveryFile], so that a caller can say it in its own words.
var (
	// ErrOtherPair marks a file that opens and is not the pair of the public record.
	ErrOtherPair = errors.New("recoverypair: the file is not the pair of the public record")
	// ErrOtherVersion marks a file or a public record of another version.
	ErrOtherVersion = errors.New("recoverypair: another version")
)

// marked is an error with a mark that [errors.Is] finds; its text is that of the error.
type marked struct {
	error
	mark error
}

func (e marked) Unwrap() []error { return []error{e.error, e.mark} }

// softwareContent is the JSON inside the file.
type softwareContent struct {
	Version   int    `json:"version"`
	Seed      []byte `json:"mlkem1024_seed"` // d then z, 64 bytes
	Scalar    []byte `json:"p384_private"`   // 48 bytes
	MLKEM1024 []byte `json:"mlkem1024"`      // as in [Pair]
	P384      []byte `json:"p384"`           // as in [Pair]
}

// Software is a recovery pair with both private halves in memory. The caller wipes it. crypto/mlkem, crypto/ecdh and the
// JSON packages keep copies that nothing can wipe.
type Software struct {
	seed, scalar []byte
	pair         Pair
}

// Format prints fixed words for every verb of the formatter.
func (Software) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "recoverypair.Software") }

// Pair is the public halves.
func (s *Software) Pair() Pair {
	return Pair{s.pair.Version, slices.Clone(s.pair.MLKEM1024), slices.Clone(s.pair.P384)}
}

// Wipe clears both private halves. It does nothing on a nil pointer.
func (s *Software) Wipe() {
	if s != nil {
		Wipe(s.seed, s.scalar)
	}
}

// NewSoftware makes a new pair.
func NewSoftware() (*Software, error) {
	seed := make([]byte, SeedSize)
	_, _ = rand.Read(seed) // never fails
	card, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		Wipe(seed)
		return nil, errors.New("no P-384 key could be made")
	}
	return softwareOf(seed, card.Bytes())
}

// softwareOf takes over the two private halves and derives the public ones. It wipes both when it refuses.
func softwareOf(seed, scalar []byte) (*Software, error) {
	refused := func(why string) (*Software, error) {
		Wipe(seed, scalar)
		return nil, errors.New(why)
	}
	if len(seed) != SeedSize {
		return refused("the ML-KEM-1024 seed has not 64 bytes")
	}
	// NewPrivateKey refuses another length, zero and a number that is not below the order of the curve
	key, err := ecdh.P384().NewPrivateKey(scalar)
	if err != nil {
		return refused("the P-384 private key is not 48 bytes of a number from 1 to below the order of the curve")
	}
	pair, err := NewPair(seed, key.PublicKey())
	if err != nil {
		return refused("the public halves cannot be derived")
	}
	return &Software{seed, scalar, pair}, nil
}

// Test closes 32 random bytes to the public pair and opens them with both private halves, as [Pair.Test] does with a
// paper and a card.
func (s *Software) Test() error {
	key, err := ecdh.P384().NewPrivateKey(s.scalar)
	if err != nil {
		return errors.New("the P-384 private key is not a key")
	}
	if err := s.pair.Test(s.seed, key); err != nil {
		return fmt.Errorf("the pair in software does not open its own test file: %w", err)
	}
	return nil
}

// Seal returns the file of the pair: an age file with the passphrase, which is held to the rules of every passphrase.
func (s *Software) Seal(pass []byte) ([]byte, error) {
	data, err := canonjson.Marshal(&softwareContent{SoftwareVersion, s.seed, s.scalar, s.pair.MLKEM1024, s.pair.P384})
	if err != nil {
		return nil, errors.New("the content of the file cannot be written")
	}
	defer clear(data)
	return software.SealRecoveryFile(pass, data)
}

// OpenSoftware opens the file of a pair. Before the pair is returned, both public halves are computed from the private
// ones and compared with those of the file and with record, the public halves that the caller keeps.
func OpenSoftware(pass, file []byte, record Pair) (*Software, error) {
	data, err := software.OpenRecoveryFile(pass, file)
	if err != nil {
		return nil, err
	}
	defer clear(data[:cap(data)])
	return readSoftware(data, record)
}

// OpenSoftwareAlone opens the file of a pair when the caller keeps no public record of it, only its label. Both public
// halves are computed from the private ones and compared with those of the file; the caller compares the label.
func OpenSoftwareAlone(pass, file []byte) (*Software, error) {
	data, err := software.OpenRecoveryFile(pass, file)
	if err != nil {
		return nil, err
	}
	defer clear(data[:cap(data)])
	return readContent(data)
}

func readSoftware(data []byte, record Pair) (*Software, error) {
	s, err := readContent(data)
	if err != nil {
		return nil, err
	}
	switch {
	case record.Version != s.pair.Version:
		s.Wipe()
		return nil, marked{fmt.Errorf("%w: the public record is of another version", software.ErrRecoveryFile), ErrOtherVersion}
	case !bytes.Equal(s.pair.MLKEM1024, record.MLKEM1024) || !bytes.Equal(s.pair.P384, record.P384):
		s.Wipe()
		return nil, marked{fmt.Errorf("%w: the file is not the pair of the public record", software.ErrRecoveryFile), ErrOtherPair}
	}
	return s, nil
}

// readContent reads the content of an opened file.
func readContent(data []byte) (*Software, error) {
	var c softwareContent
	if err := software.ReadRecoveryContent(data, SoftwareVersion, &c); err != nil {
		Wipe(c.Seed, c.Scalar)
		if n, ok, perr := strictjson.PeekInt(data, "version", len(data)); perr == nil && ok && n != SoftwareVersion {
			err = marked{err, ErrOtherVersion}
		}
		return nil, err
	}
	s, err := softwareOf(c.Seed, c.Scalar)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", software.ErrRecoveryFile, err)
	}
	refused := func(why string) (*Software, error) {
		s.Wipe()
		return nil, fmt.Errorf("%w: %s", software.ErrRecoveryFile, why)
	}
	switch {
	case !bytes.Equal(s.pair.MLKEM1024, c.MLKEM1024):
		return refused("the ML-KEM-1024 public half of the file is not that of its private half")
	case !bytes.Equal(s.pair.P384, c.P384):
		return refused("the P-384 public half of the file is not that of its private half")
	}
	return s, nil
}
