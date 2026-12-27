package ceremony

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
)

// The record of a company's birth takes a line recovery-proven right after the line of its recovery key, and only there.
func TestCompanyRecordLinesHoldTheRecoveryProof(t *testing.T) {
	line := func(label, purpose, place, pin string) []byte {
		raw, err := (&files.BirthLine{At: "2026-11-26T12:00:00Z", Label: label, Purpose: purpose, Store: files.StorePIV, Place: place,
			PublicKeySHA256: strings.Repeat(pin, 64)}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	key := line("B", port.PurposeBackupRecovery, "202/89", "a")
	proof := line("B", files.PurposeRecoveryProven, "202/89", "a")
	next := line("B", purposeX509Root, "202/86", "c")
	r := &recordReader{op: "record"}
	b := &files.CompanyBirthPlan{}
	if got, err := r.companyLines(b, [][]byte{next, key, proof}); err != nil || len(got) != 2 {
		t.Fatalf("%d lines, %v", len(got), err)
	}
	for name, lines := range map[string][][]byte{
		"no proof":      {key},
		"proof later":   {key, next, proof},
		"another key":   {key, line("B", files.PurposeRecoveryProven, "202/89", "b")},
		"another slot":  {key, line("B", files.PurposeRecoveryProven, "202/86", "a")},
		"another label": {key, line("A", files.PurposeRecoveryProven, "202/89", "a")},
	} {
		if _, err := r.companyLines(b, lines); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
