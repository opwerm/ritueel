package recoverypair

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/testrepo"
)

// The labels of the two vector sets are what another program must show for them.
func TestLabelOfTheVectors(t *testing.T) {
	for set, want := range map[string]string{
		"recovery-software":              "626lhujid6ifnlktpt45fy5zuii2y52hy4h4c576ziqj47gmtana",
		"recovery-software-leading-zero": "inj37mvqd4v3kgk77litic5ctqxkn4quhucqxtslvuwg3tkcefma",
	} {
		data, err := os.ReadFile(filepath.Join(testrepo.Root(t), "testdata", set, "v1", "record.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParsePair(data)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Label(); got != want || len(got) != 52 {
			t.Errorf("%s: %s", set, got)
		}
		// The golden form of the public file, which the birth and new recovery-pair write.
		record, err := p.Record()
		// the fixture is a text file, which ends its line; a written file does not
		if err != nil || !bytes.Equal(append(record, '\n'), data) {
			t.Errorf("%s: the public record is written in another form (%v)", set, err)
		}
	}
}

func TestMakeSoftwareFile(t *testing.T) {
	made, step, err := MakeSoftwareFile([]byte(testPassphrase))
	if err != nil || step != 0 {
		t.Fatal(step, err)
	}
	record, err := made.Public.Record()
	if err != nil || !bytes.Equal(record, made.Record) {
		t.Fatal("the record is not that of the public halves", err)
	}
	s, err := OpenSoftware([]byte(testPassphrase), made.Sealed, made.Public)
	if err != nil {
		t.Fatal(err)
	}
	if got, step, err := MakeSoftwareFile([]byte("short")); got != nil || step != SoftwareSeal || !errors.Is(err, software.ErrPassphrase) {
		t.Error(step, err)
	}
	other := newSoftware(t).Pair()
	if _, err := readSoftware(content(t, s), other); !errors.Is(err, ErrOtherPair) || errors.Is(err, ErrOtherVersion) {
		t.Error("another pair:", err)
	}
	wrong := s.Pair()
	wrong.Version = 2
	if _, err := readSoftware(content(t, s), wrong); !errors.Is(err, ErrOtherVersion) || !errors.Is(err, software.ErrRecoveryFile) {
		t.Error("another version:", err)
	}
	if _, err := readSoftware([]byte(`{"version":2}`), s.Pair()); !errors.Is(err, ErrOtherVersion) || !errors.Is(err, software.ErrRecoveryFile) {
		t.Error("a file of another version:", err)
	}
}

// The public file comes from a place that a person chooses, so any bytes reach the reader.
func FuzzParsePair(f *testing.F) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "recovery-software", "v1", "record.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(`{"version":2}`))
	f.Add([]byte(`{"version":1,"mlkem1024":"","p384":""}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePair(data)
		if err != nil {
			return
		}
		if len(p.MLKEM1024) != 1568 || len(p.P384) != 97 || len(p.Label()) != 52 {
			t.Errorf("accepted halves of %d and %d bytes", len(p.MLKEM1024), len(p.P384))
		}
	})
}
