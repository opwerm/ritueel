package ceremony

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// This file is what a company's bundle holds of its root, for status. It reads the bundle only, and it reads the trust
// set and the card of the year as the renewal does.

// CompanyState is what the ceremonies of a company's bundle say of its root.
type CompanyState struct {
	// Made is true once a birth completed. Every member below but HalfBorn is of a root that is made.
	Made bool
	// HalfBorn is how many slots of root cards the closed births, and the closed addings of a root key, may have left a
	// key in.
	HalfBorn int
	// Closed are the stopped ceremonies that a closing record settled, the oldest first.
	Closed []CompanyClosed
	// Name is the name of the company and Test its test mark, as the birth has them.
	Name string
	Test bool
	// CertificateOnly is true for a certificate root, which has no OpenPGP primary, as the plan of the birth says.
	CertificateOnly bool
	// Cloud is true for a root in the cloud key service: it has one key label and no card.
	Cloud bool
	// SetDir is the newest completed trust set, Sequence its number, and SignedAt and ListEnd the dates of its root list.
	SetDir            string
	Sequence          int64
	SignedAt, ListEnd time.Time
	// Keys are the active root keys, by label: two on cards after the birth, one after a revocation, or the one in the
	// cloud key service, whose Card is empty.
	Keys []CompanyStateKey
	// Revoked are the root keys that a later record revoked, the oldest first.
	Revoked []CompanyRevokedKey
	// Retired are the root keys that a later ceremony ended in good order, the oldest first.
	Retired []CompanyRetiredKey
	// Intermediates are the intermediates that stand, one for each delegation, in the order of the names.
	Intermediates []CompanyIntermediate
	// Year is the label of the card of the year and YearCard its card file.
	Year, YearCard string
	// First is the first end of what the next renewal is for, FirstWhat what it is of, and RenewalFrom the day from which
	// apply renews. Due is true from that day on, at the time that was asked.
	First, RenewalFrom time.Time
	FirstWhat          string
	Due                bool
}

// CompanyClosed is one stopped ceremony that was closed: the reason that the person gave, and the folder, without
// trust/, of a trust set that the closing record lists, or "". All are bytes of the bundle.
type CompanyClosed struct{ Ceremony, Reason, Set string }

// CompanyIntermediate is what stands of the intermediate of one delegation: the key that was signed last for it, with
// the certificate of that key that lasts longest among those of root keys that are active. Delegation is a word of the
// bundle.
type CompanyIntermediate struct {
	Delegation string
	End        time.Time
	// RevokedOnly is true when only root keys that were revoked, or that ended, since signed that key. End is then of those
	// certificates.
	RevokedOnly bool
	// SignedBy is the label of the root key whose certificate ends at End.
	SignedBy string
	// NoRequest is true when no new request stands in requests/ for the delegation (see [CompanyIntermediate.Missing]).
	NoRequest bool
}

// companyIntermediates are the intermediates of the signed requests, one for each delegation (record 0007, rules 11 and
// 18). active says of the label of a root key whether that key still signs for the company.
func companyIntermediates(signed []pastIntermediate, active func(label string) bool) []CompanyIntermediate {
	last := map[string]string{} // the key that was signed last for a delegation
	for _, q := range signed {
		last[q.DelegationName()] = q.Key
	}
	var out []CompanyIntermediate
	for _, name := range slices.Sorted(maps.Keys(last)) {
		one := CompanyIntermediate{Delegation: name, RevokedOnly: true}
		for _, q := range signed {
			if q.DelegationName() != name || q.Key != last[name] {
				continue
			}
			live := active(q.label)
			switch {
			case live && one.RevokedOnly:
				one.End, one.SignedBy, one.RevokedOnly = q.end, q.label, false
			case live == !one.RevokedOnly && q.end.After(one.End):
				one.End, one.SignedBy = q.end, q.label
			}
		}
		out = append(out, one)
	}
	return out
}

// CompanyStateKey is one root key of a company.
type CompanyStateKey struct {
	Label, Card string
	// Pin and Fingerprint name the X.509 root key and the OpenPGP primary. A certificate root has no Fingerprint.
	Pin, Fingerprint string
	// CertificateEnd and PrimaryEnd are their ends in the newest trust set. PrimaryEnd is zero for a certificate root.
	CertificateEnd, PrimaryEnd time.Time
	// CRLEnd is the next update of the CRL of the key in that set, zero for a key that has signed none.
	CRLEnd time.Time
	// SignsCRL is true when the key signs a CRL too in the next ceremony that it signs in, with a touch of its own: it has
	// one in that set, or it certified a key of a stopped adding that was closed.
	SignsCRL bool
	// SignedIn is the last completed ceremony that signed with the key.
	SignedIn string
}

// listedOnly is the state without the trust set of an open attempt: no record lists it and it is not trust, so it is not
// looked at.
func listedOnly(st *history.State) *history.State {
	listed := *st
	listed.Lists = slices.DeleteFunc(slices.Clone(st.Lists), func(l history.RootList) bool {
		return slices.ContainsFunc(st.Unlisted, func(u history.SetInfo) bool { return u.Name == l.Name })
	})
	return &listed
}

// ReadCompanyState reads what the bundle holds of a company's root at the time at. st is the state of a clean history.
// A history that is not that of a company's root made by ritueel, on two root cards or in the cloud key service, and not
// on the way to one, is an error that wraps [ErrNotFirst].
func ReadCompanyState(fsys fsx.FS, st *history.State, at time.Time) (*CompanyState, error) {
	if st == nil {
		return nil, errors.New("the history gave no state, and nothing was written")
	}
	past, err := readCompanyPast(fsys, listedOnly(st))
	if err != nil {
		return nil, err
	}
	out := &CompanyState{HalfBorn: len(past.halfBorn), Closed: past.closed}
	made := past.root()
	if made == nil {
		return out, nil
	}
	out.Cloud = past.cloud != nil
	r, err := newestCompanySet(fsys, made, st)
	if err != nil {
		return nil, err
	}
	out.Made, out.Name, out.Test, out.CertificateOnly = true, made.Name, made.Test, made.CertificateOnly
	out.SetDir, out.Sequence = r.setDir, st.NewestListed.Number
	out.Revoked, out.Retired = past.revoked, past.retired
	out.Intermediates = companyIntermediates(past.signed, func(label string) bool { _, ok := past.used[label]; return ok })
	if err := markRequests(fsys, out.Intermediates, past.signed); err != nil {
		return nil, err
	}
	for _, k := range past.active() {
		now, err := readCompanyKey(r, k.Label)
		if err != nil {
			return nil, err
		}
		signed, ok := past.used[k.Label]
		if !ok || signed >= len(st.Chain) {
			return nil, ownf("the history names no ceremony that signed with a root key; nothing was written")
		}
		out.ListEnd, out.SignedAt = now.list, now.signed
		crlEnd, err := companyCRLEnd(r.extras.crls[k.Label], now.root, k.Label)
		if err != nil {
			return nil, err
		}
		signsCRL := !crlEnd.IsZero()
		if !signsCRL {
			entries, err := NextCRLEntries(fsys, st, k.Label, nil)
			if err != nil {
				return nil, err
			}
			signsCRL = len(entries) > 0
		}
		out.Keys = append(out.Keys, CompanyStateKey{Label: k.Label, Card: k.Card, Pin: now.pin, Fingerprint: now.fingerprint,
			CertificateEnd: now.cert, PrimaryEnd: now.primary, CRLEnd: crlEnd, SignsCRL: signsCRL, SignedIn: st.Chain[signed].Folder})
	}
	slices.SortFunc(out.Keys, func(a, b CompanyStateKey) int { return strings.Compare(a.Label, b.Label) })
	out.Year = cardOfTheYear(past.used)
	i := slices.IndexFunc(out.Keys, func(k CompanyStateKey) bool { return k.Label == out.Year })
	if i < 0 {
		return nil, ownf("the birth of the history has no key of the card of the year; nothing was written")
	}
	year := out.Keys[i]
	out.YearCard = year.Card
	out.First, out.FirstWhat = firstEnd(year.CertificateEnd, year.PrimaryEnd, out.ListEnd, past.whose(year.Label, year.Card))
	out.RenewalFrom, out.Due = mustMonths(out.First, -renewalDueMonths), companyRenewalDue(out.First, at)
	return out, nil
}
