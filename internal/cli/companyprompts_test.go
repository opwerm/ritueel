//go:build linux

package cli

import (
	"context"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/prompt"
)

// The question for the yes of a company's birth shows our own words as they are, and each value from a card or a file
// stays escaped.
func TestTheQuestionForTheYesEscapesTheValuesAndNotOurWords(t *testing.T) {
	term := crTerm("yes")
	src, err := prompt.NewSource(term)
	if err != nil {
		t.Fatal(err)
	}
	plan := &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{{Slots: files.CompanySlots{BackupRecovery: "82"}}}}
	typed, err := (companyPrompts{src: src, plan: plan}).Fingerprints(context.Background(), []ceremony.CompanyKeyMade{
		{Label: "A\x1b", Card: "root-a", Serial: "101", Slot: "82", Purpose: port.PurposeOpenPGPPrimary, Fingerprint: "c8fe", Pin: "6b32"},
	})
	if err != nil || string(typed) != "yes" {
		t.Fatalf("%q, %v", typed, err)
	}
	for _, want := range []string{"    fingerprint c8fe\n    public key SHA-256 6b32\n", "OpenPGP primary key", `key A\u001b,`,
		"type yes in small letters", "The papers that you wrote in this run are then of no use"} {
		if !strings.Contains(term.written, want) {
			t.Errorf("the question does not say %q: %q", want, term.written)
		}
	}
	if strings.Contains(term.written, `\x20`) || strings.Contains(term.written, "\x1b") {
		t.Errorf("the question shows an escape of a space, or a control character: %q", term.written)
	}
}
