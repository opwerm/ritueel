package calendar

import (
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/status"
)

// signedRenewals gives end the ends of what a company's root keys signed beside the certificates and the root list, the
// CRLs and the intermediates, and returns the days from which each of them is made again. One that has ended has no date.
func signedRenewals(co *status.Company, today time.Time, end func(time.Time)) (dates []Date) {
	c := co.State
	renewal := func(at time.Time) { dates = append(dates, Date{Kind: Renewal, At: at}) }
	for _, k := range c.Keys {
		if k.CRLEnd.IsZero() || k.CRLEnd.Before(today) {
			continue
		}
		end(k.CRLEnd)
		// a CRL is made again in a renewal, and apply renews no earlier than from the day of the root
		at := ceremony.RenewalFrom(k.CRLEnd)
		if at.Before(c.RenewalFrom) {
			at = c.RenewalFrom
		}
		renewal(at)
	}
	for _, i := range co.Intermediates {
		if i.End.Before(today) {
			continue
		}
		end(i.End)
		if !i.RevokedOnly { // one that only a revoked key signed is to be signed again at once: no day to wait for
			renewal(ceremony.RenewalFrom(i.End))
		}
	}
	return dates
}
