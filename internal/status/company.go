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
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/wanted"
)

// This file judges a company's bundle whose root ritueel made on two root cards or in the cloud key service (record 0007, rule 18): the end of the
// root list and of the certificate and OpenPGP primary of each root key. It reads the bundle only. What the newest
// trust set holds, the card of the year and the day from which apply renews are what [ceremony.ReadCompanyState] says,
// which reads them as apply does: status has no second rule.

// KindRootList is the kind of a finding of the root list of a company, and KindRootSet that of a finding of the number
// of its active root keys. KindRootOverlap is that of the findings of an active root key that has a day on which it ends.
const (
	KindRootList    = "root-list"
	KindRootSet     = "root-set"
	KindRootOverlap = "root-overlap"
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
	// NameRootOverlap is a root key that is to end on a day that is not over, or that still signs after it: mostly an old
	// key beside the one that replaces it. Its key is the label of the old key, and its date the day that ritueel.yaml
	// gives, which is over at the end of that day in UTC.
	NameRootOverlap = "root-overlap"
	// NameStillNeeded is one thing that depends on such a key alone, so the key does not end (record 0007, rule 8). Its key
	// and its date are those of the overlap, and Object is the thing, as delegations/<name>, or "" when it is not known.
	NameStillNeeded = keyend.StillNeeded
	// NameClockBeforeCeremony is a clock that stands before the root list of the bundle was signed.
	NameClockBeforeCeremony = "clock-before-ceremony"
	// The findings of an intermediate have the kind intermediate and "delegations/<name>" in [Finding.Object]. They warn
	// at 60, 30 and 14 days (record 0007, rule 18). NameIntermediateRootRevoked is one that only a root key signed that is
	// revoked or ended (record 0007, rule 11).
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

// InfoRootKeyNotMade says that root_keys of ritueel.yaml asks for one root key more, and no ceremony has made it. Object is
// "roots/<label>".
const InfoRootKeyNotMade = "root-key-not-made"

// InfoIntermediateNotWanted: a root key is revoked as compromised, and a certificate that a root key which still signs gave
// for a service whose wanted file is gone is valid still. Object is "delegations/<name>", At the end of the certificate and
// By the label of the key that signed it.
const InfoIntermediateNotWanted = "intermediate-not-wanted"

// Company is what the bundle says of a company's root. State.Made is false before the birth.
type Company struct {
	State *ceremony.CompanyState
	// Open is true while an attempt is open, so that apply plans nothing.
	Open bool
	// Ends are the active root keys that ritueel.yaml gives a day on which they end, by label, with what holds each one, as
	// apply judges it.
	Ends []ceremony.CompanyKeyEnd
	// Intermediates are those of State whose delegation has its wanted file still.
	Intermediates []ceremony.CompanyIntermediate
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
		if err = res.judgeKeyEnds(fsys, settings, hs, now); err != nil {
			return nil, err
		}
		res.tellNewKeys(settings)
		err = res.judgeCompanyEnds(state, now)
		res.Company.Intermediates = wantedIntermediates(fsys, state.Intermediates)
		res.judgeIntermediates(res.Company.Intermediates, state.SignedAt, now)
		res.tellNotWanted(state, now)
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

// tellNotWanted says of each service that is no longer wanted and still has a valid certificate of a root key that signs,
// once a root key was revoked as compromised: nothing else says that a host goes on accepting it.
func (r *Result) tellNotWanted(c *ceremony.CompanyState, now time.Time) {
	if !slices.ContainsFunc(c.Revoked, func(k ceremony.CompanyRevokedKey) bool { return k.Reason == "compromised" }) ||
		now.Before(c.SignedAt.Add(-ClockSkewTolerance)) {
		return
	}
	for _, i := range c.Intermediates {
		wantedStill := slices.ContainsFunc(r.Company.Intermediates, func(w ceremony.CompanyIntermediate) bool { return w.Delegation == i.Delegation })
		if !wantedStill && !i.RevokedOnly && i.End.After(now) {
			r.Info = append(r.Info, Info{Code: InfoIntermediateNotWanted, Object: jsonset.EscapeExact("delegations/" + i.Delegation),
				At: i.End.UTC().Format(time.RFC3339), By: jsonset.EscapeExact(i.SignedBy)})
		}
	}
}

// judgeCompanySet adds the finding of a set of root keys that is short after a revocation (record 0007, rule 6). What only
// the revoked key had certified is critical by the same rule: [Result.judgeIntermediates] says it. A set that is small
// because the holder ended a key and named none in its place is as the holder wanted it. A key whose place was taken since is
// not told.
func (r *Result) judgeCompanySet(c *ceremony.CompanyState) {
	for _, label := range c.EmptyPlaces() {
		r.add(Alert, KindRootSet, NameRootSet, nil, time.Time{})
		r.nameRoot(label)
	}
}

// nameRoot makes the last finding one of the root key of the label.
func (r *Result) nameRoot(label string) {
	f := &r.Findings[len(r.Findings)-1]
	f.Key, f.Object = jsonset.EscapeExact(label), "roots/"+jsonset.EscapeExact(label)
}

// judgeKeyEnds adds the findings of each root key that has a day on which it ends (record 0007, rules 6 and 8): a notice
// until that day is over, an alert when the key still signs after it, and with it each thing that depends on the key alone.
// The day is that of ritueel.yaml, which the holder may change (rule 5), and not that of the ceremony that added the key.
func (r *Result) judgeKeyEnds(fsys fsx.FS, settings *wanted.Settings, st *history.State, now time.Time) error {
	if settings == nil || now.Before(r.Company.State.SignedAt.Add(-ClockSkewTolerance)) {
		return nil // no date is judged with a clock that is behind, which has a finding of its own
	}
	ends, err := ceremony.CompanyKeyEnds(fsys, settings, st, now)
	if err != nil {
		return err
	}
	r.Company.Ends = ends
	for _, k := range ends {
		level := Notice
		if k.Over {
			level = Alert
		}
		left := daysUntil(now, k.Day.AddDate(0, 0, 1)) // the key signs until the day is over
		r.add(level, KindRootOverlap, NameRootOverlap, left, k.Day)
		r.nameRoot(k.Label)
		told := map[string]bool{}
		for _, o := range k.Obstacles {
			if o.Code != keyend.StillNeeded || told[o.Object] {
				continue // the words of the overlap say another obstacle
			}
			told[o.Object] = true
			r.add(level, KindRootOverlap, NameStillNeeded, left, k.Day)
			r.nameRoot(k.Label)
			r.Findings[len(r.Findings)-1].Object = jsonset.EscapeExact(o.Object)
		}
	}
	return nil
}

// tellNewKeys adds the information of each root key that ritueel.yaml asks for and that no list of this company ever had.
// It does not say whether apply can make it now: apply --plan-only does.
func (r *Result) tellNewKeys(settings *wanted.Settings) {
	if r.Company.Open {
		return // apply plans nothing, and the attempt may be the one that makes the key
	}
	c := r.Company.State
	if c.Cloud {
		return // a root in the cloud key service gets no second key: another label asks for another root
	}
	for _, k := range settings.RootKeys() {
		if slices.ContainsFunc(c.Keys, func(x ceremony.CompanyStateKey) bool { return x.Label == k.Label }) ||
			slices.ContainsFunc(c.Revoked, func(x ceremony.CompanyRevokedKey) bool { return x.Label == k.Label }) ||
			slices.ContainsFunc(c.Retired, func(x ceremony.CompanyRetiredKey) bool { return x.Label == k.Label }) {
			continue
		}
		r.Info = append(r.Info, Info{Code: InfoRootKeyNotMade, Object: "roots/" + jsonset.EscapeExact(k.Label)})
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
	r.judgeCompanyCRLs(c, now)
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
