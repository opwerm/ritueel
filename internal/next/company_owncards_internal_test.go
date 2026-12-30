package next

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// A birth on cards that the bundle adopted asks the passphrase of each sealed file, and no hand-over passphrase.
func TestABirthOnOwnCardsAsksForTheSealedFiles(t *testing.T) {
	sealed := func(card string) *files.FileRef {
		return &files.FileRef{Path: "sealed/cards/" + card + "-55555555.age"}
	}
	plan := &ceremony.PlanOut{CompanyBirth: &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{
		{Card: "root-a", Serial: "101", Sealed: sealed("root-a")}, {Card: "root-b", Serial: "202", Sealed: sealed("root-b")}}}}
	n, err := (&Ceremony{kind: CompanyBirth, plan: plan}).Needs()
	if err != nil {
		t.Fatal(err)
	}
	for _, card := range []string{"root-a", "root-b"} {
		if !slices.ContainsFunc(n.Secrets, func(s Secret) bool {
			return s.Kind == SealedPassphrase && s.Card == card && s.Path == sealed(card).Path && !s.New
		}) {
			t.Errorf("%s: %+v", card, n.Secrets)
		}
	}
	if slices.ContainsFunc(n.Secrets, func(s Secret) bool { return s.Kind == HandOverPassphrase }) {
		t.Errorf("a hand-over passphrase is asked: %+v", n.Secrets)
	}
}
