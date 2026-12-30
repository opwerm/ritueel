package ceremony_test

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
)

// cloudLine is the line of a step of a cloud key, and the line of the key itself for no step.
func cloudLine(t *testing.T, purpose, step string) []byte {
	t.Helper()
	account := strings.Repeat("1", 12)
	l := files.BirthLine{At: "2026-12-30T10:00:00Z", Label: "A", Purpose: purpose, Store: files.StoreAWSKMS, Step: step,
		Place: "arn:aws:kms:eu-west-1:" + account + ":key/mrk-" + strings.Repeat("ab", 16)}
	switch step {
	case "":
		l.PublicKeySHA256 = rep('a')
	case files.StepAsked:
		l.Place = "account " + account + ", Region eu-west-1"
	case files.StepReplicated:
		l.Place = files.CloudReplicaARN(l.Place, "eu-central-1")
	}
	raw, err := l.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Each line of a cloud key needs the one before it, so a journal with the name of a key always says too that the key was
// asked for. A refused line writes nothing.
func TestTheLinesOfACloudKeyComeInTheirOrder(t *testing.T) {
	b, fl := started(t)
	steps := []string{files.StepAsked, files.StepMade, files.StepReplicated, ""}
	want := 0
	for _, purpose := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary} {
		for i, step := range steps {
			for j, other := range steps {
				if j == i {
					continue // the one that comes next
				}
				if err := fl.tr.Births().Append(cloudLine(t, purpose, other)); !errors.Is(err, ceremony.ErrInvalidInput) {
					t.Errorf("%s: the step %q in place of %q: error %v", purpose, other, step, err)
				}
			}
			if err := fl.tr.Births().Append(cloudLine(t, purpose, step)); err != nil {
				t.Fatalf("%s: the step %q: %v", purpose, step, err)
			}
			want++
			if got := strings.Count(string(b.read("history", name1, "births.jsonl")), "\n"); got != want {
				t.Errorf("%s: the journal has %d lines after the step %q, want %d", purpose, got, step, want)
			}
		}
	}
}
