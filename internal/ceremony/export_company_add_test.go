package ceremony

import "context"

// FindCompanyAdd is findCompanyAdd as the table of the ceremonies will call it. plan makes the plan, and is nil when nothing
// can be planned.
func FindCompanyAdd(in FindInput) (found *Found, plan func(Env) (*PlanOut, error), err error) {
	found, due, err := currentCompanyAdd(context.Background(), in)
	if err != nil || due == nil {
		return found, nil, err
	}
	return found, func(env Env) (*PlanOut, error) {
		b, err := newCompanyAddDoc(found, due, env)
		if err != nil {
			return nil, err
		}
		return ReadPlanOut(b)
	}, nil
}

// RunCompanyAdd is what [Run] will do with the plan of an added root key.
func RunCompanyAdd(ctx context.Context, in RunIn) (*Done, error) {
	r := &run{ctx: ctx, in: in}
	return r.runCompanyAdd()
}

// CompanyAddWords are the words of the plan of an added root key.
func (p *PlanOut) CompanyAddWords() []string { return p.companyAddWords() }
