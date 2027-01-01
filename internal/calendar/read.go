package calendar

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// Unread is a folder whose dates are not all in the file. Why is a clause in plain words; it can hold an error of the
// system, which the caller escapes.
type Unread struct{ Path, Why string }

// Read gives the dates to act on of the folders of the owners, each day of a kind once. Every date is one that package
// status gives, so the file says what status says. A folder that cannot be read, or cannot be judged, is named and does
// not stop the others. The only error is that of a run that was stopped.
//
// The dates are: the day from which a person's keys or a company's root are renewed, and the ends of the main keys, of
// the day-to-day keys, of the root certificates, of the OpenPGP primaries of a company and of its root list, and the first
// day on which a root key, or a main key of a person, that a newer one replaced can end. Of a company also the ends of its CRLs and of the
// intermediates that are wanted still, with the day from which each is made again.
func Read(ctx context.Context, folders []string, now time.Time) ([]Date, []Unread, error) {
	var dates []Date
	var unread []Unread
	for _, path := range folders {
		of, why := readFolder(ctx, path, now)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		dates = append(dates, of...)
		if why != "" {
			unread = append(unread, Unread{Path: path, Why: why})
		}
	}
	return once(dates), unread, nil
}

func readFolder(ctx context.Context, path string, now time.Time) (dates []Date, why string) {
	fsys, err := fsx.OpenFS(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, "it is not there"
	case err != nil:
		return nil, "it cannot be read: " + err.Error()
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	dates, why = judged(ctx, fsys, now)
	// a folder that a stopped first ceremony left has no dates and nothing to say, as the one of an adoption that cannot
	// be closed, which stays for ever
	if why != "" && len(dates) == 0 && onlyStopped(ctx, fsys) {
		return nil, ""
	}
	return dates, why
}

func judged(ctx context.Context, fsys fsx.FS, now time.Time) (dates []Date, why string) {
	res, err := status.Run(ctx, fsys, now)
	switch {
	case errors.Is(err, history.ErrNotBundle):
		return nil, "" // a folder that holds no keys has no dates
	case errors.Is(err, status.ErrNotPersonal):
		return nil, "ritueel does not judge the dates of this kind of folder"
	case err != nil:
		return nil, "it cannot be read: " + err.Error()
	}
	return datesOf(res, now)
}

// onlyStopped reports whether the folder holds a ceremony that stopped and none that was completed, and nothing else is
// wrong with its history.
func onlyStopped(ctx context.Context, fsys fsx.FS) bool {
	insp, err := history.Inspect(ctx, fsys)
	return err == nil && insp.Report.Clean() && insp.State != nil && len(insp.State.Unfinished) > 0 &&
		!slices.ContainsFunc(insp.State.Chain, func(c history.CeremonyInfo) bool { return c.Outcome == files.OutcomeCompleted })
}

func datesOf(res *status.Result, now time.Time) (dates []Date, why string) {
	today := now.UTC().Truncate(24 * time.Hour)
	// an end that has passed is no day to act on any more: status says that it has ended
	end := func(at time.Time) {
		if !at.IsZero() && !at.Before(today) {
			dates = append(dates, Date{Kind: End, At: at})
		}
	}
	noRenewal := slices.ContainsFunc(res.Findings, func(f status.Finding) bool { return f.Kind == status.KindAttempt }) ||
		slices.ContainsFunc(res.Info, func(i status.Info) bool { return i.Code == status.InfoRenewalNotJudged })
	switch {
	case res.Company != nil:
		c := res.Company.State
		if !c.Made {
			break
		}
		end(c.ListEnd)
		for _, k := range c.Keys {
			end(k.CertificateEnd)
			end(k.PrimaryEnd)
		}
		for _, k := range res.Company.Ends {
			end(k.Day.AddDate(0, 0, 1)) // the named day has to be over before ritueel apply ends the key
		}
		dates = append(dates, Date{Kind: Renewal, At: c.RenewalFrom, Files: c.First})
		dates = append(dates, signedRenewals(res.Company, today, end)...)
		noRenewal = false // the day of a company comes from its records alone
	case res.Key != nil:
		if len(res.MainKeys) == 0 && !res.Key.Revoked {
			if res.Key.HasEnd {
				end(res.Key.End)
			}
			for _, s := range res.Key.Subkeys {
				if !s.Revoked && s.HasEnd {
					end(s.End)
				}
			}
		}
		for _, k := range res.MainKeys {
			if k.Revoked {
				continue
			}
			if k.HasEnd {
				end(k.End)
			}
			for _, s := range k.Subkeys {
				if !s.Revoked && s.HasEnd {
					end(s.End)
				}
			}
		}
		// the day on which the key that a new pair replaced can end: the day of the overlap has to be over (record 0035)
		if r := res.Retirement; r != nil && slices.ContainsFunc(res.MainKeys, func(k personalstate.MainKey) bool {
			return k.Label == r.Label && k.Role == personalstate.RoleReplaced
		}) {
			end(r.OverlapEnds)
		}
		for _, at := range res.RenewFrom {
			dates = append(dates, Date{Kind: Renewal, At: at})
		}
	case len(res.Findings) > 0:
		return nil, "ritueel cannot judge the keys there: run ritueel status in that folder"
	}
	if noRenewal {
		why = "the day of the next renewal is not in the file, because ritueel cannot judge it now: run ritueel status in that folder"
	}
	return dates, why
}

// once gives each day of each kind once. Where two companies share the day, the earlier day for their machines stays.
func once(dates []Date) []Date {
	var out []Date
	at := map[string]int{}
	for _, d := range dates {
		key := d.At.UTC().Format(time.DateOnly) + kinds[d.Kind].word
		i, ok := at[key]
		if !ok {
			at[key] = len(out)
			out = append(out, d)
			continue
		}
		if !d.Files.IsZero() && (out[i].Files.IsZero() || d.Files.Before(out[i].Files)) {
			out[i].Files = d.Files
		}
	}
	return out
}
