package cardview

import "slices"

// Waiting is true while a stopped plan or an open ceremony may name the card, so no act on it is offered.
func Waiting(in Input, v View) bool {
	return !in.PlansRead || slices.ContainsFunc(slices.Concat(v.PIV.Verdict.Refusals, v.OpenPGP.Verdict.Refusals),
		func(r Refusal) bool { return r.Reason == ReasonInPlan })
}
