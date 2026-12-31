package next

import (
	"context"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
)

// companyCeremony is one kind of ceremony of a company's root. Every member is there.
type companyCeremony struct {
	kind Kind
	// found and planned report whether what was found, or a saved plan, is of this kind. At most one kind says yes.
	found   func(f *ceremony.Found) bool
	planned func(p *ceremony.PlanOut) bool
	// plan makes the plan of what was found. A ceremony that signs with a root in the cloud key service asks the service for
	// it, and one that signs an intermediate judges its request.
	plan func(ctx context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error)
	// needs adds what a person has to bring for the plan. It starts with a plan that signs.
	needs func(n *Needs, p *ceremony.PlanOut)
	// inputs hands the run what it uses of the inputs of the caller. The path of the bundle is there already.
	inputs func(run *ceremony.RunIn, p *ceremony.PlanOut, in Inputs)
}

// companyCeremonies is the table of the ceremonies of a company's root. The package comment of internal/ceremony says how a
// new kind is added.
var companyCeremonies = []companyCeremony{
	{
		kind:    CompanyBirth,
		found:   (*ceremony.Found).BearsCompanyBirth,
		planned: (*ceremony.PlanOut).BearsCompanyBirth,
		plan: func(_ context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error) {
			return ceremony.MakeCompanyPlan(f, in.Env)
		},
		needs: func(n *Needs, p *ceremony.PlanOut) { n.company(p.CompanyBirth) },
		inputs: func(run *ceremony.RunIn, p *ceremony.PlanOut, in Inputs) {
			run.Company = ceremony.CompanyRunIn{Prompts: in.Ask.Company(p.CompanyBirth), Management: in.Cards.Management,
				Open: in.Cards.Root, Sign: in.Cards.MainKeySign, Birth: in.Cards.CompanyBirth, SignKey: in.Cards.CompanySign,
				RevocationDir: in.EndNotices, SoftwareFile: in.RecoveryFile, SoftwareName: in.RecoveryName}
		},
	},
	{
		kind:    CloudRoot,
		found:   (*ceremony.Found).BearsCloudRoot,
		planned: (*ceremony.PlanOut).BearsCloudRoot,
		plan: func(_ context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error) {
			return ceremony.MakeCloudRootPlan(f, in.Env)
		},
		needs: func(n *Needs, _ *ceremony.PlanOut) {
			n.EndNotices, n.AdminSession, n.CeremonySession = true, true, true
		},
		inputs: func(run *ceremony.RunIn, _ *ceremony.PlanOut, in Inputs) {
			run.CloudRoot = ceremony.CloudRootRunIn{RevocationDir: in.EndNotices}
		},
	},
	{
		kind:    CompanyIntermediate,
		found:   (*ceremony.Found).SignsIntermediate,
		planned: (*ceremony.PlanOut).SignsIntermediate,
		plan: func(ctx context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error) {
			return ceremony.MakeCompanyIntermediatePlan(ctx, f, in.Change, in.Env)
		},
		needs: companySignerNeeds,
		inputs: func(run *ceremony.RunIn, p *ceremony.PlanOut, in Inputs) {
			run.Change = in.Change // the request is judged again after the yes
			companySignerInputs(run, p, in)
		},
	},
	{
		kind:    CompanyAdd,
		found:   (*ceremony.Found).AddsCompanyKey,
		planned: (*ceremony.PlanOut).AddsCompanyKey,
		plan: func(_ context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error) {
			return ceremony.MakeCompanyAddPlan(f, in.Env)
		},
		needs: func(n *Needs, p *ceremony.PlanOut) { n.companyAdd(p.Plan.CompanyAdd) },
		inputs: func(run *ceremony.RunIn, p *ceremony.PlanOut, in Inputs) {
			// the questions of a birth, for the one new key; the keys that stand sign as they do in a renewal
			run.Company = ceremony.CompanyRunIn{Prompts: in.Ask.Company(p.CompanyBorn()), Management: in.Cards.Management,
				Open: in.Cards.Root, Sign: in.Cards.MainKeySign, Birth: in.Cards.CompanyBirth, SignKey: in.Cards.CompanySign,
				Old: in.Cards.CompanyRenew, RevocationDir: in.EndNotices}
		},
	},
	{
		kind:    CompanyRetire,
		found:   (*ceremony.Found).RetiresCompanyKey,
		planned: (*ceremony.PlanOut).RetiresCompanyKey,
		plan: func(_ context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error) {
			return ceremony.MakeCompanyRetirePlan(f, in.Env)
		},
		needs: func(n *Needs, p *ceremony.PlanOut) {
			for _, s := range p.Plan.CompanyRetire.Signers { // every active key signs, the one that ends too
				n.signer(s.Card, s.CardSerial)
			}
		},
		inputs: func(run *ceremony.RunIn, _ *ceremony.PlanOut, in Inputs) {
			run.CompanyRetire = ceremony.CompanyRetireRunIn{Prompts: in.Ask.RootSigner(), Open: in.Cards.CompanyRenew, Swap: in.Swap}
		},
	},
	{
		kind:    CompanyRenewal,
		found:   (*ceremony.Found).RenewsCompany,
		planned: (*ceremony.PlanOut).RenewsCompany,
		plan: func(ctx context.Context, f *ceremony.Found, in PlanInputs) (*ceremony.PlanOut, error) {
			return ceremony.MakeCompanyRenewalPlan(ctx, f, in.Env)
		},
		needs:  companySignerNeeds,
		inputs: companySignerInputs,
	},
}

// companySignerNeeds says what the key that signs needs: a session in the cloud key service, or its root card.
func companySignerNeeds(n *Needs, p *ceremony.PlanOut) {
	if p.SignsInCloud() {
		n.CeremonySession = true
		return
	}
	n.signer(p.Plan.Renewal.Card, p.Plan.Renewal.CardSerial)
}

// companySignerInputs hands over the way to the root card that signs. For a root in the cloud key service the session is in
// the Env, and nobody is asked for a secret.
func companySignerInputs(run *ceremony.RunIn, p *ceremony.PlanOut, in Inputs) {
	if p.SignsInCloud() {
		return
	}
	run.CompanyRenewal = ceremony.CompanyRenewalRunIn{Prompts: in.Ask.RootSigner(), Open: in.Cards.CompanyRenew}
}

// companyCeremonyOf is the entry that the test takes, or nil when there is none.
func companyCeremonyOf(takes func(k companyCeremony) bool) *companyCeremony {
	if i := slices.IndexFunc(companyCeremonies, takes); i >= 0 {
		return &companyCeremonies[i]
	}
	return nil
}

// company is the entry of the kind, or nil when it is no ceremony of a company's root.
func (kind Kind) company() *companyCeremony {
	return companyCeremonyOf(func(k companyCeremony) bool { return k.kind == kind })
}
