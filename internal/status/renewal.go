package status

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file warns of the end of what was signed under the published key: the bindings of its subkeys and its
// certification of the standby (record 0007, rule 18). What a renewal signs again, and when one is due, is what
// ceremony.Find says, which is what apply runs on: status has no second rule. The levels are those that rule 18 gives
// an intermediate: notice within 60 days, alert within 30, critical within 14 or past.

// The names of the findings of what ends under the published key. The kind of a subkey is intermediate, that of the
// certification of the standby root.
const (
	NameSubkeyEnds                = "subkey-ends"
	NameSubkeyEnded               = "subkey-ended"
	NameEncryptionKeyEnds         = "encryption-key-ends"
	NameEncryptionKeyEnded        = "encryption-key-ended"
	NameStandbyCertificationEnds  = "standby-certification-ends"
	NameStandbyCertificationEnded = "standby-certification-ended"
)

// KindIntermediate is the kind of a finding of a subkey: what a key of a root signed for a time.
const KindIntermediate = "intermediate"

// NotRenewedRequest is the code of a subkey that was made elsewhere, as [Finding.NotRenewed] holds it.
const NotRenewedRequest = ceremony.ReasonRenewalRequestNeeded

// The codes of the information of a renewal.
const (
	// InfoRenewalDue: apply would renew now. Object and At say what ends first.
	InfoRenewalDue = "renewal-due"
	// InfoRenewalNotJudged: the wanted files could not be judged, so status cannot say what a renewal would take. The
	// ends of the subkeys are still warned about, all of them.
	InfoRenewalNotJudged = "renewal-not-judged"
	// InfoStandbyVisit: the standby key ends within standbyVisitMonths, and only its own card extends it. Object is the
	// name of that card's file and At the end of the key.
	InfoStandbyVisit = "standby-visit"
)

// standbyVisitMonths is how long before the end of the standby key status says to bring its card home.
const standbyVisitMonths = 12

// The days before an end at which its finding is critical, an alert and a notice.
const (
	criticalDays = 14
	alertDays    = 30
	noticeDays   = 60
)

// judgeRenewal adds what a renewal under the active main key has to say, at the time now: the published key, or the adopted
// key while there is no published one.
func (r *Result) judgeRenewal(ctx context.Context, fsys fsx.FS, st *personalstate.State, now time.Time) error {
	if st == nil || now.Before(st.AdoptedAt.Add(-ClockSkewTolerance)) || len(st.Unfinished) > 0 {
		return nil // an open attempt is critical already, and nothing is planned over it
	}
	p := st.Published()
	keyFile := p == nil // the adopted key is the active one, and its key file signs
	if keyFile {
		p = st.Adopted()
	}
	if p == nil || !p.Active || p.Revoked {
		return nil
	}
	subkeys := p.Subkeys
	if keyFile { // a subkey that the key had when it was brought along ends as it is, and ritueel renews none of them
		subkeys = slices.DeleteFunc(slices.Clone(subkeys), func(s personalstate.Subkey) bool { return !s.BoundAt.After(st.AdoptedAt) })
		// with none that ritueel made, only the key itself can be due: its day is known without another read of the bundle
		if len(subkeys) == 0 {
			if !p.HasEnd {
				return nil
			}
			if from := ceremony.RenewalFrom(p.End); now.Before(from) {
				r.RenewFrom = append(r.RenewFrom, from)
				return nil
			}
		}
		findings, infos := len(r.Findings), len(r.Info)
		defer func() { // what is said here is of the adopted key
			for i := range r.Findings[findings:] {
				r.Findings[findings+i].Published = false
			}
			for i := range r.Info[infos:] {
				r.Info[infos+i].KeyFile = true
			}
		}()
	}
	found, err := ceremony.Find(ctx, ceremony.FindInput{FS: fsys, Now: func() time.Time { return now }})
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		r.judgeUnjudgedEnds(subkeys, now)
		return nil
	}
	if card, end, ok := found.StandbyVisit(); ok && !end.After(now.AddDate(0, standbyVisitMonths, 0)) {
		r.Info = append(r.Info, Info{Code: InfoStandbyVisit, Object: card, At: end.Format(time.RFC3339)})
	}
	if _, end, ok := found.StandbyVisit(); ok {
		r.RenewFrom = append(r.RenewFrom, end.AddDate(0, -standbyVisitMonths, 0))
	}
	ends := found.RenewalEnds()
	slices.SortStableFunc(ends, func(a, b ceremony.RenewalEnd) int {
		return cmp.Or(a.End.Compare(b.End), strings.Compare(a.Object, b.Object), strings.Compare(a.Key, b.Key))
	})
	// one renewal takes what ends soon after the first end with it, so the first that apply renews gives the day
	var first ceremony.RenewalEnd
	if i := slices.IndexFunc(ends, func(e ceremony.RenewalEnd) bool { return e.NotRenewed == "" }); i >= 0 {
		first = ends[i]
	}
	// the key itself is renewed too, and may be all that is
	if object, end, ok := found.KeyEnd(); ok && (first.Object == "" || end.Before(first.End)) {
		first = ceremony.RenewalEnd{Object: object, End: end}
	}
	if first.Object != "" {
		r.RenewFrom = append(r.RenewFrom, ceremony.RenewalFrom(first.End))
		if found.RenewalDue() {
			r.Info = append(r.Info, Info{Code: InfoRenewalDue, Object: first.Object, At: first.End.Format(time.RFC3339)})
		}
	}
	for _, e := range ends {
		kind, name, ended := KindIntermediate, NameSubkeyEnds, NameSubkeyEnded
		switch {
		case e.Certification:
			kind, name, ended = KindRoot, NameStandbyCertificationEnds, NameStandbyCertificationEnded
		case e.Encryption:
			name, ended = NameEncryptionKeyEnds, NameEncryptionKeyEnded
		}
		r.addEnd(kind, name, ended, e.Object, e.NotRenewed, e.End, now)
	}
	return nil
}

// judgeUnjudgedEnds warns of every live subkey of the active main key, when what the wanted files ask for is not known. A
// subkey of a lost card is revoked and is not among them.
func (r *Result) judgeUnjudgedEnds(subkeys []personalstate.Subkey, now time.Time) {
	n := len(r.Findings)
	soon := false
	for _, s := range subkeys {
		if s.Revoked || !s.HasEnd {
			continue
		}
		soon = soon || !s.End.After(now.AddDate(0, 4, 0))
		r.addEnd(KindIntermediate, NameSubkeyEnds, NameSubkeyEnded, s.Fingerprint, "", s.End, now)
	}
	if soon || len(r.Findings) > n {
		r.Info = append(r.Info, Info{Code: InfoRenewalNotJudged})
	}
}

// addEnd adds the finding of one end, when it is near enough for one.
func (r *Result) addEnd(kind, name, ended, object, notRenewed string, end, now time.Time) {
	const day = 24 * time.Hour
	var level Level
	switch {
	case !end.After(now):
		level, name = Critical, ended
	case !end.After(now.Add(criticalDays * day)):
		level = Critical
	case !end.After(now.Add(alertDays * day)):
		level = Alert
	case !end.After(now.Add(noticeDays * day)):
		level = Notice
	default:
		return
	}
	r.add(level, kind, name, daysUntil(now, end), end)
	f := &r.Findings[len(r.Findings)-1]
	// a name of a delegation is a word of the bundle
	f.Object, f.NotRenewed = jsonset.EscapeExact(object), notRenewed
	f.Published = true
}
