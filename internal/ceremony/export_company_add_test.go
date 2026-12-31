package ceremony

import "context"

// FindCompanyAdd is [Find] for the tests of an added root key. plan makes the plan, and is nil when no key can be added now.
func FindCompanyAdd(in FindInput) (found *Found, plan func(Env) (*PlanOut, error), err error) {
	found, err = Find(context.Background(), in)
	if err != nil || !found.AddsCompanyKey() {
		return found, nil, err
	}
	return found, func(env Env) (*PlanOut, error) { return MakeCompanyAddPlan(found, env) }, nil
}

// CompanyAddWords are the words of a plan as an added root key says them, also when the plan is of another kind.
func (p *PlanOut) CompanyAddWords() []string { return p.companyAddWords() }
