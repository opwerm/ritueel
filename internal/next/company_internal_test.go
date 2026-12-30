package next

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// Every kind of the table is whole and stands once.
func TestCompanyKindsAreWhole(t *testing.T) {
	seen := map[Kind]bool{}
	for _, k := range companyCeremonies {
		if seen[k.kind] {
			t.Errorf("the kind %d is there twice", k.kind)
		}
		seen[k.kind] = true
		if k.found == nil || k.planned == nil || (k.plan == nil) == (k.planWith == nil) || k.needs == nil || k.inputs == nil {
			t.Errorf("the kind %d is not whole", k.kind)
		}
	}
	if !seen[CompanyBirth] || !seen[CompanyAdd] || !seen[CompanyRenewal] || TestRoot.company() != nil {
		t.Errorf("the kinds of a company are %v", seen)
	}
}

// The adding of a root key needs the card of every key that signs, and then the new one. It asks nothing about the pair in
// software of the company, also when the new key has a backup recovery key.
func TestTheNeedsOfAnAddedRootKey(t *testing.T) {
	a := &files.CompanyAddPlan{Signers: []files.CompanyAddSigner{{Label: "A", Card: "root-a", CardSerial: "101"}, {Label: "B", Card: "root-b", CardSerial: "202"}},
		Key: files.CompanyKeyPlan{Label: "C", Card: "root-c", Serial: "303", Answer: &files.FileRef{Path: "sealed/cards/root-c.age"}, Slots: files.CompanySlots{BackupRecovery: "89"}}}
	n := &Needs{}
	n.companyAdd(a)
	if want := []Card{{"root-a", "101", true}, {"root-b", "202", true}, {"root-c", "303", true}}; !slices.Equal(n.Cards, want) {
		t.Errorf("the cards %+v", n.Cards)
	}
	pins := 0
	for _, s := range n.Secrets {
		switch s.Kind {
		case RootCardPIN:
			pins++
		case HandOverPassphrase, SealedPassphrase:
			if s.Card != "root-c" {
				t.Errorf("%+v is of an old card", s)
			}
		default:
			t.Errorf("asked for %+v", s)
		}
	}
	if pins != 3 || len(n.Secrets) != 5 || !n.EndNotices || n.RecoveryFile {
		t.Errorf("the needs %+v", n)
	}
}

// A saved plan of a company is of one kind of the table, and says what it needs.
func TestASavedPlanOfACompanyIsOfOneKind(t *testing.T) {
	birth := &ceremony.PlanOut{CompanyBirth: &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{{Card: "root-a", Serial: "101"}, {Card: "root-b", Serial: "202"}}}}
	renewal := &ceremony.PlanOut{Plan: &files.Plan{Renewal: &files.RenewalPlan{CertificateSerial: "1f", Card: "root-a", CardSerial: "101"}}}
	signs := &ceremony.PlanOut{Plan: &files.Plan{Renewal: renewal.Plan.Renewal, Intermediate: &files.IntermediatePlan{Stem: "mesh"}}}
	adds := &ceremony.PlanOut{Plan: &files.Plan{CompanyAdd: &files.CompanyAddPlan{Key: files.CompanyKeyPlan{Card: "root-c", Serial: "303"},
		Signers: []files.CompanyAddSigner{{Label: "A", Card: "root-a", CardSerial: "101"}, {Label: "B", Card: "root-b", CardSerial: "202"}}}}}
	for _, c := range []struct {
		plan  *ceremony.PlanOut
		want  Kind
		cards int
	}{{birth, CompanyBirth, 2}, {adds, CompanyAdd, 3}, {renewal, CompanyRenewal, 1}, {signs, CompanyIntermediate, 1}} {
		taken := 0
		for _, k := range companyCeremonies {
			if k.planned(c.plan) {
				taken++
			}
		}
		if got := kindOfPlan(c.plan); taken != 1 || got != c.want {
			t.Errorf("the plan of the kind %d is taken by %d kinds and is of the kind %d", c.want, taken, got)
		}
		n, err := (&Ceremony{kind: c.want, plan: c.plan}).Needs()
		if err != nil || len(n.Cards) != c.cards || !n.Signs || n.KeyDir != NoKeyDir || n.EndNotices != (c.want == CompanyBirth || c.want == CompanyAdd) {
			t.Errorf("the kind %d needs %+v, %v", c.want, n, err)
		}
	}
	if got := kindOfPlan(&ceremony.PlanOut{}); got != TestRoot {
		t.Errorf("a plan of no company is of the kind %d", got)
	}
}
