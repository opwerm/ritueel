package history

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// Every kind of ceremony of a company's root says what its record and its plan are, and how it is judged.
func TestCompanyCeremoniesAreWhole(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range companyCeremonies() {
		if k.name == "" || seen[k.name] {
			t.Errorf("a name is missing or there twice: %q", k.name)
		}
		seen[k.name] = true
		if k.record == nil || k.plan == nil || k.judge == nil {
			t.Errorf("%s: record, plan and judge are not all there", k.name)
		}
		if k.newKeys != nil && k.makes == nil {
			t.Errorf("%s: a kind that names keys on cards makes them", k.name)
		}
	}
}

// A record and a plan are of one kind at most, and those of a person's bundle are of none.
func TestCompanyCeremonyOfARecordAndAPlan(t *testing.T) {
	change := func(change, object string) any { return map[string]any{"change": change, "object": object} }
	renewal := func(object string) *files.Plan {
		return &files.Plan{Renewal: &files.RenewalPlan{Items: []files.RenewalItem{{Object: "roots/A"}, {Object: object}}}}
	}
	for name, c := range map[string]struct {
		rec  *files.Record
		plan *files.Plan
		want string
	}{
		"a birth": {&files.Record{Applied: []any{change(files.ChangeMakeCompanyKey, "A"), change(files.ChangeMakeCompanyKey, "B")}},
			&files.Plan{CompanyBirth: &files.CompanyBirthPlan{}}, "a company's birth"},
		"a birth in the cloud": {&files.Record{Applied: []any{change(files.ChangeMakeCloudKey, "A")}},
			&files.Plan{CloudBirth: &files.CloudBirthPlan{Label: "A"}}, "the birth of a root in the cloud key service"},
		"a renewal": {&files.Record{Applied: []any{change(files.ChangeRenew, "roots/A"), change(files.ChangeRenew, files.RenewRootList)}},
			renewal(files.RenewRootList), "a renewal of a company's root"},
		"an intermediate": {&files.Record{Applied: []any{change(files.ChangeSignIntermediate, "delegations/mesh"), change(files.ChangeRenew, "roots/A"), change(files.ChangeRenew, files.RenewRootList)}},
			&files.Plan{Renewal: renewal(files.RenewRootList).Renewal, Intermediate: &files.IntermediatePlan{}}, "a ceremony that signs an intermediate"},
		"an added key": {&files.Record{Applied: []any{change(files.ChangeAddCompanyKey, "C")}},
			&files.Plan{CompanyAdd: &files.CompanyAddPlan{}}, "the adding of a root key"},
		"the end of a key": {&files.Record{Applied: []any{change(files.ChangeRetireCompanyKey, "A")}},
			&files.Plan{CompanyRetire: &files.CompanyRetirePlan{}}, "the end of a root key"},
		"a person's renewal": {&files.Record{Applied: []any{change(files.ChangeRenew, "roots/A")}}, renewal("vouches/x.asc"), ""},
		"nothing":            {&files.Record{}, &files.Plan{}, ""},
	} {
		records, plans := 0, 0
		for _, k := range companyCeremonies() {
			if k.record(c.rec) {
				records++
			}
			if k.plan(c.plan) {
				plans++
			}
		}
		want := 1
		if c.want == "" {
			want = 0
		}
		if records != want || plans != want {
			t.Errorf("%s: %d kinds take the record and %d the plan, want %d", name, records, plans, want)
		}
		for what, k := range map[string]*companyCeremony{"record": companyCeremonyOfRecord(c.rec), "plan": companyCeremonyOfPlan(c.plan)} {
			if (k == nil) != (c.want == "") || k != nil && k.name != c.want {
				t.Errorf("%s: the %s is of %+v, want %q", name, what, k, c.want)
			}
		}
	}
}

// The attempt of a birth names no root. An attempt of a kind that names one is held to its plan elsewhere.
func TestCompanyCeremonyHoldsItsAttempt(t *testing.T) {
	birth := &files.Plan{CompanyBirth: &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{{Label: "A"}, {Label: "B"}}}}
	k := companyCeremonyOfPlan(birth)
	if why := k.attemptDiffers(&files.Attempt{Root: "A"}, birth); why != "its attempt names a root, and a birth of a company's root uses none" {
		t.Errorf("%q", why)
	}
	if keys := k.companyKeysOf(birth); len(keys) != 2 {
		t.Errorf("%+v", keys)
	}
	if set := k.setFilesOf(birth); len(set) != 4 {
		t.Errorf("%q", set)
	}
	added := &files.Plan{CompanyAdd: &files.CompanyAddPlan{Key: files.CompanyKeyPlan{Label: "C"}, VouchedBy: "A"}}
	k = companyCeremonyOfPlan(added)
	if why := k.attemptDiffers(&files.Attempt{Root: "A"}, added); why != "its attempt names a root, and several keys sign when a root key is added" {
		t.Errorf("%q", why)
	}
	if why := k.attemptDiffers(&files.Attempt{}, added); why != "" {
		t.Errorf("%q", why)
	}
	if keys, set := k.companyKeysOf(added), k.setFilesOf(added); len(keys) != 1 || keys[0].Label != "C" || len(set) != 7 {
		t.Errorf("%+v %q", keys, set)
	}
	ended := &files.Plan{CompanyRetire: &files.CompanyRetirePlan{Label: "A", Writes: []string{"trust/3-*/crl-B.pem", "trust/3-*/root-list.json", "trust/3-*/vouches/x509-C-by-B.pem"}}}
	k = companyCeremonyOfPlan(ended)
	if why := k.attemptDiffers(&files.Attempt{Root: "A"}, ended); why != "its attempt names a root, and every root key signs the end of one" {
		t.Errorf("%q", why)
	}
	if why, keys, set := k.attemptDiffers(&files.Attempt{}, ended), k.companyKeysOf(ended), k.setFilesOf(ended); why != "" || keys != nil || len(set) != 6 {
		t.Errorf("%q %+v %q", why, keys, set)
	}
	renewal := &files.Plan{Renewal: &files.RenewalPlan{Items: []files.RenewalItem{{Object: files.RenewRootList}}}}
	k = companyCeremonyOfPlan(renewal)
	if why, keys := k.attemptDiffers(&files.Attempt{Root: "A"}, renewal), k.companyKeysOf(renewal); why != "" || keys != nil {
		t.Errorf("%q %+v", why, keys)
	}
}
