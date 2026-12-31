package ceremony

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// Every kind of the table is whole. The birth has nothing to say once the root is made.
func TestCompanyKindsAreWhole(t *testing.T) {
	seen := map[planKind]bool{}
	for _, k := range companyCeremonies() {
		if k.kind == kindFirstApply || seen[k.kind] {
			t.Errorf("the kind %d is that of another ceremony, or there twice", k.kind)
		}
		seen[k.kind] = true
		if k.planned == nil || k.is == nil || k.completed == nil || k.run == nil {
			t.Errorf("the kind %d is not whole", k.kind)
		}
		if (k.due == nil) != (k.kind == kindCompany || k.kind == kindCloudRoot) {
			t.Errorf("the kind %d: what it says once the root is made", k.kind)
		}
		if k.kind.company() == nil {
			t.Errorf("the kind %d is not found in its table", k.kind)
		}
	}
	if kindAdoption.company() != nil {
		t.Error("an adoption is not a ceremony of a company's root")
	}
}

// A plan is of one kind at most, as Run and as the history see it, and a person's renewal is of none.
func TestCompanyKindTakesItsOwnPlan(t *testing.T) {
	renewal := func(serial, object string) *files.Plan {
		return &files.Plan{Renewal: &files.RenewalPlan{CertificateSerial: serial, Items: []files.RenewalItem{{Object: "roots/A"}, {Object: object}}}}
	}
	birth := &files.CompanyBirthPlan{}
	signs := renewal("1f", files.RenewRootList)
	signs.Intermediate = &files.IntermediatePlan{Stem: "mesh"}
	for name, c := range map[string]struct {
		out  *PlanOut
		plan *files.Plan
		want planKind
	}{
		"a birth":            {&PlanOut{CompanyBirth: birth}, &files.Plan{CompanyBirth: birth}, kindCompany},
		"a renewal":          {&PlanOut{Plan: renewal("1f", files.RenewRootList)}, renewal("1f", files.RenewRootList), kindCompanyRenewal},
		"an intermediate":    {&PlanOut{Plan: signs}, signs, kindCompanyIntermediate},
		"an added root key":  {&PlanOut{Plan: &files.Plan{CompanyAdd: &files.CompanyAddPlan{}}}, &files.Plan{CompanyAdd: &files.CompanyAddPlan{}}, kindCompanyAdd},
		"an ended root key":  {&PlanOut{Plan: &files.Plan{CompanyRetire: &files.CompanyRetirePlan{}}}, &files.Plan{CompanyRetire: &files.CompanyRetirePlan{}}, kindCompanyRetire},
		"a person's renewal": {&PlanOut{Plan: renewal("", "vouches/x.asc")}, renewal("", "vouches/x.asc"), kindChange},
		"no plan":            {nil, nil, kindFirstApply},
	} {
		planned, is := 0, 0
		for _, k := range companyCeremonies() {
			if k.planned(c.out) {
				planned++
			}
			if c.plan != nil && k.is(c.plan) {
				is++
			}
		}
		want := 0
		if c.want.company() != nil {
			want = 1
		}
		if planned != want || is != want {
			t.Errorf("%s: %d kinds take the plan and %d that of the history, want %d", name, planned, is, want)
		}
		if got := c.out.kind(); got != c.want {
			t.Errorf("%s: the kind is %d, want %d", name, got, c.want)
		}
		if k := companyCeremonyOfPlan(c.plan); (k != nil) != (want == 1) || k != nil && k.kind != c.want {
			t.Errorf("%s: the kind of the history is %+v", name, k)
		}
	}
}

// What a completed ceremony leaves: a birth makes the root once, and what the root signs counts for its key only.
func TestCompanyKindsTakeCompletedCeremoniesInTheirPlace(t *testing.T) {
	birth := &files.Plan{CompanyBirth: &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{{Label: "A"}, {Label: "B"}}}}
	signed := func(label string) companyCompleted {
		return companyCompleted{folder: "x", at: 5, rec: &files.Record{Root: &files.PlanRoot{Label: label}}}
	}
	past := companyPast{used: map[string]int{}}
	if signedByCompanyRoot(&past, signed("A")) {
		t.Error("a root that is not made signed")
	}
	take := companyCeremonyOfPlan(birth).completed
	if !take(&past, companyCompleted{folder: "first", at: 2, plan: birth}) || past.madeIn != "first" || past.used["A"] != 2 || past.used["B"] != 2 {
		t.Errorf("the birth: %+v", past)
	}
	if take(&past, companyCompleted{folder: "second", at: 3, plan: birth}) || past.madeIn != "first" {
		t.Errorf("a second birth: %+v", past)
	}
	if !signedByCompanyRoot(&past, signed("B")) || past.used["A"] != 2 || past.used["B"] != 5 {
		t.Errorf("a signature of B: %+v", past.used)
	}
	if signedByCompanyRoot(&past, signed("C")) || signedByCompanyRoot(&past, companyCompleted{rec: &files.Record{}}) {
		t.Error("a root that the birth did not make signed")
	}
}

// A change of the root keys comes after every other kind but the renewal, which answers when nothing is due: first a new
// key, then the end of one.
func TestTheAddingOfARootKeyIsOfferedLast(t *testing.T) {
	var order []planKind
	for _, k := range companyCeremonies() {
		order = append(order, k.kind)
	}
	if n := len(order); order[n-3] != kindCompanyAdd || order[n-2] != kindCompanyRetire || order[n-1] != kindCompanyRenewal {
		t.Errorf("the order of the kinds is %v", order)
	}
}

// Without a bundle and without a person the adding of a root key is refused, and so is the end of one.
func TestTheAddingOfARootKeyNeedsItsInputs(t *testing.T) {
	for _, kind := range []planKind{kindCompanyAdd, kindCompanyRetire} {
		if done, err := kind.company().run(&run{ctx: t.Context()}); done != nil || err == nil {
			t.Errorf("%d: %v %v", kind, done, err)
		}
	}
}

// Without a bundle the birth of a company's root is refused before anything is read.
func TestCompanyBirthWithoutABundleIsRefused(t *testing.T) {
	r := &run{ctx: t.Context()}
	if done, err := r.runCompanyBirth(); done != nil || err == nil || !strings.Contains(err.Error(), "there is no bundle to read") {
		t.Errorf("%v %v", done, err)
	}
}

// Once the root is made and no clock is given, the renewal says so: the table hands its error on.
func TestCompanyNextHandsOnTheErrorOfAKind(t *testing.T) {
	_, err := findCompanyNext(companyWanted{past: companyPast{made: &files.CompanyBirthPlan{}}})
	var usage *UsageError
	if err == nil || errors.As(err, &usage) || !strings.Contains(err.Error(), "there is no clock") {
		t.Errorf("%v", err)
	}
}
