package status

import (
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
)

// This file judges the end of the CRL of each root key of a company: its next update, from which on a client that checks
// CRLs refuses it.

// KindCRL is the kind of a finding of the CRL of a root key.
const KindCRL = "crl"

// The names of the findings of a CRL. The label of the key is in [Finding.Key] and "roots/<label>" in [Finding.Object].
// They warn at 60, 30 and 14 days, as the root list does (docs/reference/cli.md, the exit codes).
const (
	NameCRLEnds  = "crl-ends"
	NameCRLEnded = "crl-ended"
)

// judgeCompanyCRLs adds the findings of the CRLs, after that of the root list. The CRL of the key of the year that ends on
// the day of the root list is one job with it, the renewal that this key signs: the finding of the root list then has the
// label of the key in Key, and the CRL has no finding of its own.
func (r *Result) judgeCompanyCRLs(c *ceremony.CompanyState, now time.Time) {
	for _, k := range c.Keys {
		if k.CRLEnd.IsZero() {
			continue
		}
		label := jsonset.EscapeExact(k.Label)
		i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Kind == KindRootList })
		if i >= 0 && k.Label == c.Year && sameDay(k.CRLEnd, c.ListEnd) && k.CRLEnd.After(now) == c.ListEnd.After(now) {
			r.Findings[i].Key = label
			continue
		}
		n := len(r.Findings)
		r.addEnd(KindCRL, NameCRLEnds, NameCRLEnded, "roots/"+k.Label, "", k.CRLEnd, now)
		if len(r.Findings) > n {
			r.Findings[n].Key, r.Findings[n].Published = label, false
		}
	}
}

func sameDay(a, b time.Time) bool {
	return a.UTC().Format(time.DateOnly) == b.UTC().Format(time.DateOnly)
}

// DueIntermediates are the wanted intermediates that are due for renewal at the time now: from four months before their
// end (record 0007, rule 18), also after it.
func (c *Company) DueIntermediates(now time.Time) []ceremony.CompanyIntermediate {
	return slices.DeleteFunc(slices.Clone(c.Intermediates), func(i ceremony.CompanyIntermediate) bool {
		return ceremony.RenewalFrom(i.End).After(now)
	})
}
