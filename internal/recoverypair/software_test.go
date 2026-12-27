package recoverypair

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/testrepo"
)

const testPassphrase = "ritueel test passphrase, not a secret"

func newSoftware(t *testing.T) *Software {
	t.Helper()
	s, err := NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// content is the JSON inside the file of s.
func content(t *testing.T, s *Software) []byte {
	t.Helper()
	data, err := canonjson.Marshal(&softwareContent{SoftwareVersion, s.seed, s.scalar, s.pair.MLKEM1024, s.pair.P384})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSoftwarePairIsClosedAndOpened(t *testing.T) {
	s, other := newSoftware(t), newSoftware(t)
	if bytes.Equal(s.seed, other.seed) || bytes.Equal(s.scalar, other.scalar) {
		t.Fatal("two pairs have one half")
	}
	if len(s.seed) != 64 || len(s.scalar) != 48 {
		t.Fatalf("%d and %d bytes", len(s.seed), len(s.scalar))
	}
	if err := s.Test(); err != nil {
		t.Fatal(err)
	}
	file, err := s.Seal([]byte(testPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(file, []byte("age-encryption.org/v1\n-> scrypt ")) || !bytes.Contains(file[:100], []byte(" 18\n")) {
		t.Error("not a binary age file of the work factor 18")
	}
	back, err := OpenSoftware([]byte(testPassphrase), file, s.Pair())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.seed, s.seed) || !bytes.Equal(back.scalar, s.scalar) || back.Test() != nil {
		t.Error("another pair came out")
	}
	shown := fmt.Sprintf("%v %+v %#v %x %s", s, *s, s, s, s)
	if strings.Contains(shown, fmt.Sprintf("%x", s.seed[:8])) || !strings.Contains(shown, "recoverypair.Software") {
		t.Error("a formatted pair shows more than its name")
	}
	seed, scalar := back.seed, back.scalar
	back.Wipe()
	if len(bytes.Trim(seed, "\x00"))+len(bytes.Trim(scalar, "\x00")) != 0 {
		t.Error("not wiped")
	}
	(*Software)(nil).Wipe()

	if _, err := OpenSoftware([]byte("another passphrase of this test"), file, s.Pair()); !errors.Is(err, software.ErrWrongPassphrase) {
		t.Error(err)
	}
	if got, err := OpenSoftware([]byte(testPassphrase), file, other.Pair()); got != nil || !errors.Is(err, software.ErrRecoveryFile) {
		t.Error("the file opened for another record:", err)
	}
	if _, err := s.Seal([]byte("short")); !errors.Is(err, software.ErrPassphrase) {
		t.Error("a weak passphrase:", err)
	}
	if _, err := OpenSoftware([]byte("short"), file, s.Pair()); !errors.Is(err, software.ErrPassphrase) {
		t.Error("a weak passphrase at opening:", err)
	}
	for name, damaged := range map[string][]byte{
		"cut":      file[:len(file)-1],
		"too long": append(bytes.Clone(file), make([]byte, software.MaxRecoveryFileSize)...),
		"no age":   content(t, s),
		"empty":    nil,
	} {
		if got, err := OpenSoftware([]byte(testPassphrase), damaged, s.Pair()); got != nil || !errors.Is(err, software.ErrRecoveryFile) {
			t.Error(name, err)
		}
	}
}

func TestSoftwareContentRefusals(t *testing.T) {
	s, other := newSoftware(t), newSoftware(t)
	record := s.Pair()
	if _, err := readSoftware(content(t, s), record); err != nil {
		t.Fatal(err)
	}
	order := elliptic.P384().Params().N.Bytes()
	above := bytes.Repeat([]byte{0xff}, scalarSize)
	// edit changes a member of the content and writes it canonically again.
	edit := func(member string, value any) []byte {
		var m map[string]any
		if err := json.Unmarshal(content(t, s), &m); err != nil {
			t.Fatal(err)
		}
		m["version"] = SoftwareVersion // as an integer, which canonical JSON writes
		if value == nil {
			delete(m, member)
		} else {
			m[member] = value
		}
		data, err := canonjson.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	short := func(b []byte) []byte { return b[:len(b)-1] }
	long := func(b []byte) []byte { return append(bytes.Clone(b), 0) }
	cases := map[string][]byte{
		"an unknown member":         edit("comment", "x"),
		"a member twice":            []byte(strings.Replace(string(content(t, s)), `"version":1`, `"version":1,"version":1`, 1)),
		"not canonical":             append(content(t, s), '\n'),
		"not JSON":                  []byte("x"),
		"another version":           edit("version", 2),
		"a scalar of zero":          edit("p384_private", make([]byte, scalarSize)),
		"a scalar of the order":     edit("p384_private", order),
		"a scalar above the order":  edit("p384_private", above),
		"another ML-KEM public":     edit("mlkem1024", other.pair.MLKEM1024),
		"another P-384 public":      edit("p384", other.pair.P384),
		"another seed":              edit("mlkem1024_seed", other.seed),
		"another private P-384 key": edit("p384_private", other.scalar),
	}
	for member, value := range map[string][]byte{"mlkem1024_seed": s.seed, "p384_private": s.scalar, "mlkem1024": s.pair.MLKEM1024, "p384": s.pair.P384} {
		cases["no "+member] = edit(member, nil)
		cases["a short "+member] = edit(member, short(value))
		cases["a long "+member] = edit(member, long(value))
	}
	cases["no version"] = edit("version", nil)
	for name, data := range cases {
		got, err := readSoftware(data, record)
		if got != nil || !errors.Is(err, software.ErrRecoveryFile) {
			t.Error(name, err)
			continue
		}
		for _, secret := range [][]byte{s.seed, s.scalar} {
			if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(secret)[:16]) {
				t.Error(name, ": the error holds a secret")
			}
		}
	}
	for name, change := range map[string]func(*Pair){
		"another version":           func(p *Pair) { p.Version = 2 },
		"another ML-KEM half":       func(p *Pair) { p.MLKEM1024 = other.pair.MLKEM1024 },
		"another P-384 half":        func(p *Pair) { p.P384 = other.pair.P384 },
		"a record with nothing set": func(p *Pair) { *p = Pair{} },
	} {
		p := s.Pair()
		change(&p)
		if got, err := readSoftware(content(t, s), p); got != nil || !errors.Is(err, software.ErrRecoveryFile) {
			t.Error("record,", name, err)
		}
	}
}

// Test holds both private halves to the public pair.
func TestSoftwareTestRefusesAHalfOfAnotherPair(t *testing.T) {
	s, other := newSoftware(t), newSoftware(t)
	for name, broken := range map[string]*Software{
		"another seed":   {other.seed, s.scalar, s.pair},
		"another scalar": {s.seed, other.scalar, s.pair},
		"no scalar":      {s.seed, make([]byte, scalarSize), s.pair},
	} {
		if broken.Test() == nil {
			t.Error(name)
		}
	}
}

// The recipient of a pair is its two public halves in this order.
func TestRecipientIsMLKEMThenP384(t *testing.T) {
	p := newSoftware(t).Pair()
	recipient := append(bytes.Clone(p.MLKEM1024), p.P384...)
	read, err := hpke.MLKEM1024P384().NewPublicKey(recipient)
	if err != nil || len(recipient) != 1665 {
		t.Fatal(len(recipient), err)
	}
	mine, err := p.publicKey()
	if err != nil || !bytes.Equal(read.Bytes(), mine.Bytes()) || !bytes.Equal(mine.Bytes(), recipient) {
		t.Error("not the same key", err)
	}
}

// The vectors are what another program is written from.
func TestSoftwareVectors(t *testing.T) {
	for set, leadingZero := range map[string]bool{"recovery-software": false, "recovery-software-leading-zero": true} {
		t.Run(set, func(t *testing.T) { softwareVectors(t, set, leadingZero) })
	}
}

// softwareVectors holds one set. leadingZero says that its P-384 private key begins with a zero byte, which a reader must keep.
func softwareVectors(t *testing.T, set string, leadingZero bool) {
	dir := filepath.Join(testrepo.Root(t), "testdata", set, "v1")
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	unbase := func(name string) []byte {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(read(name))))
		if err != nil {
			t.Fatal(name, err)
		}
		return data
	}
	var m struct {
		Passphrase, File, Content, Record string
		Message                           struct{ File, KDF, AEAD, Info, Plaintext string }
	}
	if err := json.Unmarshal(read("manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	record, err := ParsePair(read(m.Record))
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenSoftware([]byte(m.Passphrase), unbase(m.File), record)
	if err != nil {
		t.Fatal(err)
	}
	if got := content(t, s); !bytes.Equal(got, read(m.Content)) {
		t.Error("the content is not that of the file")
	}
	if (s.scalar[0] == 0) != leadingZero {
		t.Error("the first byte of the P-384 private key is not what the set is for")
	}
	dk, err := mlkem.NewDecapsulationKey1024(s.seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.P384().NewPrivateKey(s.scalar)
	if err != nil {
		t.Fatal(err)
	}
	private, err := join(dk, key)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := hpke.Open(private, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(m.Message.Info), unbase(m.Message.File))
	if err != nil || string(opened) != m.Message.Plaintext || m.Message.KDF != "HKDF-SHA384" || m.Message.AEAD != "AES-256-GCM" {
		t.Error("the message:", err)
	}
}
