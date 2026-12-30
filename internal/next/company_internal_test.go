package next

import (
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
		if k.found == nil || k.planned == nil || k.plan == nil || k.needs == nil || k.inputs == nil {
			t.Errorf("the kind %d is not whole", k.kind)
		}
	}
	if !seen[CompanyBirth] || !seen[CloudRoot] || !seen[CompanyIntermediate] || !seen[CompanyRenewal] || TestRoot.company() != nil {
		t.Errorf("the kinds of a company are %v", seen)
	}
}

// A saved plan of a company is of one kind of the table, and says what it needs.
func TestASavedPlanOfACompanyIsOfOneKind(t *testing.T) {
	birth := &ceremony.PlanOut{CompanyBirth: &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{{Card: "root-a", Serial: "101"}, {Card: "root-b", Serial: "202"}}}}
	renewal := &ceremony.PlanOut{Plan: &files.Plan{Renewal: &files.RenewalPlan{CertificateSerial: "1f", Card: "root-a", CardSerial: "101"}}}
	signs := &ceremony.PlanOut{Plan: &files.Plan{Renewal: renewal.Plan.Renewal, Intermediate: &files.IntermediatePlan{Stem: "mesh"}}}
	for _, c := range []struct {
		plan  *ceremony.PlanOut
		want  Kind
		cards int
	}{{birth, CompanyBirth, 2}, {renewal, CompanyRenewal, 1}, {signs, CompanyIntermediate, 1}} {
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
		if err != nil || len(n.Cards) != c.cards || !n.Signs || n.KeyDir != NoKeyDir || n.EndNotices != (c.want == CompanyBirth) {
			t.Errorf("the kind %d needs %+v, %v", c.want, n, err)
		}
	}
	if got := kindOfPlan(&ceremony.PlanOut{}); got != TestRoot {
		t.Errorf("a plan of no company is of the kind %d", got)
	}
}

// A root in the cloud key service needs sessions and no card. Only its birth makes keys, so only that takes a session of the admin role.
func TestACeremonyInTheCloudNeedsSessionsAndNoCard(t *testing.T) {
	birth := &ceremony.PlanOut{CloudBirth: &files.CloudBirthPlan{Label: "A"}}
	renewal := &ceremony.PlanOut{Plan: &files.Plan{Renewal: &files.RenewalPlan{CertificateSerial: "1f", Cloud: &files.CloudRenewal{}}}}
	signs := &ceremony.PlanOut{Plan: &files.Plan{Renewal: renewal.Plan.Renewal, Intermediate: &files.IntermediatePlan{Stem: "mesh"}}}
	for _, c := range []struct {
		plan  *ceremony.PlanOut
		want  Kind
		admin bool
	}{{birth, CloudRoot, true}, {renewal, CompanyRenewal, false}, {signs, CompanyIntermediate, false}} {
		k := &Ceremony{kind: c.want, plan: c.plan}
		n, err := k.Needs()
		if err != nil || kindOfPlan(c.plan) != c.want || !k.InCloud() || len(n.Cards) != 0 || !n.CeremonySession || n.AdminSession != c.admin || n.EndNotices != c.admin {
			t.Errorf("the kind %d needs %+v, %v", c.want, n, err)
		}
	}
	card := &ceremony.PlanOut{Plan: &files.Plan{Renewal: &files.RenewalPlan{CertificateSerial: "1f", Card: "root-a", CardSerial: "101"}}}
	if n, err := (&Ceremony{kind: CompanyRenewal, plan: card}).Needs(); err != nil || n.CeremonySession || n.AdminSession {
		t.Errorf("the renewal of a card needs %+v, %v", n, err)
	}
}
