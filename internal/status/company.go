package status

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file judges a company's bundle whose root ritueel made on two root cards or in the cloud key service (record 0007, rule 18): the end of the
// root list and of the certificate and OpenPGP primary of each root key. It reads the bundle only. What the newest
// trust set holds, the card of the year and the day from which apply renews are what [ceremony.ReadCompanyState] says,
// which reads them as apply does: status has no second rule.

// KindRootList is the kind of a finding of the root list of a company, and KindRootSet that of a finding of the number
// of its active root keys.
const (
	KindRootList = "root-list"
	KindRootSet  = "root-set"
)

// The names of the findings of a company's root. Those of a certificate and of a primary have the kind root, the label
// of their key in [Finding.Key] and "roots/<label>" in [Finding.Object].
const (
	NameRootListEnds         = "root-list-ends"
	NameRootListEnded        = "root-list-ended"
	NameRootCertificateEnds  = "root-certificate-ends"
	NameRootCertificateEnded = "root-certificate-ended"
	NameRootPrimaryEnds      = "root-primary-ends"
	NameRootPrimaryEnded     = "root-primary-ended"
	// NameRootSet is a set of root keys with fewer active keys than the birth made: a key was revoked, and none is in its
	// place. Its key is the label of the revoked key.
	NameRootSet = "root-set"
	// NameClockBeforeCeremony is a clock that stands before the root list of the bundle was signed.
	NameClockBeforeCeremony = "clock-before-ceremony"
	// The findings of an intermediate have the kind intermediate and "delegations/<name>" in [Finding.Object]. They warn
	// at 60, 30 and 14 days (record 0007, rule 18). NameIntermediateRootRevoked is one that only a revoked root key
	// signed (record 0007, rule 11).
	NameIntermediateEnds        = "intermediate-ends"
	NameIntermediateEnded       = "intermediate-ended"
	NameIntermediateRootRevoked = "intermediate-root-revoked"
)

// The codes of the information of a company's root that is not made.
const (
	// InfoCompanyRootNotMade: apply plans the birth, or an open attempt of it stands.
	InfoCompanyRootNotMade = "company-root-not-made"
	// InfoCompanyCloudNotMade is the same for a root that is asked for in the cloud key service.
	InfoCompanyCloudNotMade = "company-cloud-root-not-made"
	// InfoRequestMissing: an intermediate is due and has no new request, so the renewal stops (record 0007, rule 19). Object
	// is "delegations/<name>" and At the end of the intermediate.
	InfoRequestMissing = "intermediate-request-missing"
	// InfoCompanyCardSecrets: the birth waits for the secrets of the root cards.
	InfoCompanyCardSecrets = "company-card-secrets-needed"
	// InfoCompanyNotJudged: the wanted files do not let apply plan the birth now.
	InfoCompanyNotJudged = "company-root-not-judged"
	// InfoCompanyHalfBorn: closed births may have left keys on the root cards. Count is the slots.
	InfoCompanyHalfBorn = "half-born-keys"
)

// Company is what the bundle says of a company's root. State.Made is false before the birth.
type Company struct {
	State *ceremony.CompanyState
	// Open is true while an attempt is open, so that apply plans nothing.
	Open bool
}

// judgeCompany judges a company's bundle whose root is on two root cards, made or asked for. It returns nil and no
// error for every other bundle, and for one whose history does not hold: that is told first, for every bundle.
func judgeCompany(ctx context.Context, fsys fsx.FS, now time.Time) (*Result, error) {
	settings, err := wanted.LoadSettings(fsys)
	if err != nil {
		// The records of a root that is made say what is judged, also when ritueel.yaml cannot be read.
		settings = nil
	} else if settings.Personal {
		return nil, nil
	}
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	if insp.Report == nil || !insp.Report.Clean() || insp.State == nil {
		return nil, nil
	}
	state, err := ceremony.ReadCompanyState(fsys, insp.State, now)
	asked := settings != nil && len(settings.RootKeys()) > 0
	// Without a ritueel.yaml that asks for root keys, a fault here is left to the other readers.
	if err != nil && asked && !errors.Is(err, ceremony.ErrNotFirst) {
		return nil, err
	}
	made := err == nil && state.Made
	// A bundle with no such root, made or asked for, is judged as before: its open attempts are told, and one that
	// holds a root list is refused.
	if !made && (err != nil || !asked) {
		return nil, nil
	}
	hs := insp.State
	res := &Result{History: historyOf(hs.Records, hs.End), Company: &Company{State: state, Open: len(hs.Unfinished) > 0}}
	for _, c := range state.Closed {
		res.Closed = append(res.Closed, Closed{Ceremony: c.Ceremony, Reason: c.Reason, Set: c.Set})
	}
	names := slices.Clone(hs.Unfinished)
	slices.Sort(names)
	for _, n := range names {
		res.add(Critical, KindAttempt, jsonset.Escape(n), nil, time.Time{})
	}
	if made {
		res.judgeCompanySet(state)
		err = res.judgeCompanyEnds(state, now)
		res.judgeIntermediates(wantedIntermediates(fsys, state.Intermediates), state.SignedAt, now)
	} else {
		_, cloud := settings.CloudRoot()
		err = res.judgeUnborn(ctx, fsys, state, now, cloud)
	}
	if err != nil {
		return nil, err
	}
	if n := len(insp.Report.Notices()); n > 0 {
		res.Info = append(res.Info, Info{Code: InfoHistoryNotices, Count: n})
	}
	slices.SortStableFunc(res.Findings, func(a, b Finding) int { return cmp.Compare(b.Level.rank(), a.Level.rank()) })
	return res, nil
}

// wantedIntermediates are the intermediates whose delegation has its wanted file still: one that a person took out is not
// to be renewed. A file that is there and cannot be read keeps its intermediate judged.
func wantedIntermediates(fsys fsx.FS, all []ceremony.CompanyIntermediate) []ceremony.CompanyIntermediate {
	return slices.DeleteFunc(slices.Clone(all), func(i ceremony.CompanyIntermediate) bool {
		_, err := fsx.ReadFile(fsys, wanted.DelegationsDir+"/"+i.Delegation+".yaml")
		return errors.Is(err, fs.ErrNotExist)
	})
}

// judgeIntermediates adds the findings of the intermediates. signedAt is the date of the root list: a clock before it
// judges no date, which the finding of the clock says already.
func (r *Result) judgeIntermediates(list []ceremony.CompanyIntermediate, signedAt, now time.Time) {
	if now.Before(signedAt.Add(-ClockSkewTolerance)) {
		return
	}
	for _, i := range list {
		object := "delegations/" + i.Delegation
		if i.Missing(now) {
			r.Info = append(r.Info, Info{Code: InfoRequestMissing, Object: jsonset.EscapeExact(object), At: i.End.UTC().Format(time.RFC3339)})
		}
		n := len(r.Findings)
		if i.RevokedOnly && i.End.After(now) {
			r.add(Critical, KindIntermediate, NameIntermediateRootRevoked, daysUntil(now, i.End), i.End)
			r.Findings[n].Object = jsonset.EscapeExact(object)
			continue
		}
		r.addEnd(KindIntermediate, NameIntermediateEnds, NameIntermediateEnded, object, "", i.End, now)
		if len(r.Findings) > n {
			r.Findings[n].Published = false
		}
	}
}

// judgeCompanySet adds the finding of a set of root keys that is short after a revocation (record 0007, rule 6). What only
// the revoked key had certified is critical by the same rule: [Result.judgeIntermediates] says it.
func (r *Result) judgeCompanySet(c *ceremony.CompanyState) {
	for _, k := range c.Revoked {
		r.add(Alert, KindRootSet, NameRootSet, nil, time.Time{})
		f := &r.Findings[len(r.Findings)-1]
		f.Key, f.Object = jsonset.EscapeExact(k.Label), "roots/"+jsonset.EscapeExact(k.Label)
	}
}

// judgeCompanyEnds adds the findings of the ends of a root that is made, and the information of a renewal that is due.
func (r *Result) judgeCompanyEnds(c *ceremony.CompanyState, now time.Time) error {
	if now.Before(c.SignedAt.Add(-ClockSkewTolerance)) {
		r.add(Critical, KindRoot, NameClockBeforeCeremony, nil, time.Time{})
		return nil
	}
	r.addEnd(KindRootList, NameRootListEnds, NameRootListEnded, "root-list", "", c.ListEnd, now)
	if n := len(r.Findings); n > 0 && r.Findings[n-1].Kind == KindRootList {
		r.Findings[n-1].Published = false
	}
	for _, k := range c.Keys {
		for _, e := range []struct {
			names endNames
			end   time.Time
		}{
			{endNames{ended: NameRootCertificateEnded, ends: NameRootCertificateEnds}, k.CertificateEnd},
			{endNames{ended: NameRootPrimaryEnded, ends: NameRootPrimaryEnds}, k.PrimaryEnd},
		} {
			if c.CertificateOnly && e.names.ends == NameRootPrimaryEnds {
				continue // a certificate root has no OpenPGP primary
			}
			n := len(r.Findings)
			if err := r.judgeEnd(e.names, e.end, true, now, true); err != nil {
				return err
			}
			if len(r.Findings) > n {
				r.Findings[n].Key = jsonset.EscapeExact(k.Label)
				r.Findings[n].Object = "roots/" + jsonset.EscapeExact(k.Label)
			}
		}
	}
	if c.Due && !r.Company.Open {
		r.Info = append(r.Info, Info{Code: InfoRenewalDue, Object: c.FirstWhat, At: c.First.UTC().Format(time.RFC3339),
			From: c.RenewalFrom.UTC().Format(time.RFC3339)})
	}
	return nil
}

// judgeUnborn says what stands before the birth: what apply would do now, and the keys that closed births may have
// left. It makes no finding of its own. cloud is true for a root that is asked for in the cloud key service.
func (r *Result) judgeUnborn(ctx context.Context, fsys fsx.FS, c *ceremony.CompanyState, now time.Time, cloud bool) error {
	code := InfoCompanyRootNotMade
	if cloud {
		code = InfoCompanyCloudNotMade
	}
	if !r.Company.Open {
		found, err := ceremony.Find(ctx, ceremony.FindInput{FS: fsys, Now: func() time.Time { return now }})
		switch {
		case err != nil && ctx.Err() != nil:
			return err
		case err != nil:
			code = InfoCompanyNotJudged
		case len(found.CardSecretsAsks()) > 0:
			code = InfoCompanyCardSecrets
		case !found.BearsCompanyBirth() && !found.BearsCloudRoot() && !found.AdoptsCard(): // a certificate root adopts its own cards first
			code = InfoCompanyNotJudged
		}
	}
	r.Info = append(r.Info, Info{Code: code})
	if c.HalfBorn > 0 {
		r.Info = append(r.Info, Info{Code: InfoCompanyHalfBorn, Count: c.HalfBorn})
	}
	return nil
}
