package status

import (
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/drills"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
)

// Tests of Judge that try to make it lie: every edge of a date against an oracle that does not use the code under test, every fault of a
// report alone and in company, and the order of what comes out. The names start with qv. No test reads the machine's clock.

var (
	qvNow     = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	qvFP      = strings.Repeat("a", 40)
	qvLast    = strings.Repeat("b", 64)
	qvOtherFP = strings.Repeat("c", 40)
)

func qvState(end time.Time) *personalstate.State {
	return &personalstate.State{
		Records: 2, Last: qvLast, Chain: []string{strings.Repeat("d", 64), qvLast}, Label: "A", Fingerprint: qvFP,
		Created: qvNow.AddDate(-1, 0, 0), End: end, HasEnd: true, UserIDs: []string{"Quokka Tester <quokka@example.org>"},
		AdoptedAt: qvNow.AddDate(0, -1, 0),
	}
}

func qvJudge(t testing.TB, in Input, at time.Time) *Result {
	t.Helper()
	r, err := Judge(in, at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func qvNames(r *Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, string(f.Level)+" "+f.Kind+" "+f.Name)
	}
	return out
}

func qvCodes(r *Result) []string {
	var out []string
	for _, i := range r.Info {
		out = append(out, i.Code)
	}
	return out
}

// qvSig is the whole of a result as a string, with the days left read through their pointers.
func qvSig(r *Result) string {
	var b strings.Builder
	for _, f := range r.Findings {
		d := "-"
		if f.DaysLeft != nil {
			d = fmt.Sprint(*f.DaysLeft)
		}
		fmt.Fprintf(&b, "%s|%s|%s|%s|%s;", f.Level, f.Kind, f.Name, f.ExpiresAt, d)
	}
	fmt.Fprintf(&b, "%v|%+v|%+v|%+v", r.Info, r.Key, r.History, r.Restore)
	return b.String()
}

func qvEq(t testing.TB, what string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// qvReport is a report of the restore check of the key of the tests that finished at the time.
func qvReport(at time.Time, outcome string) *files.RestoreReport {
	return &files.RestoreReport{FinishedAt: at.UTC().Format(time.RFC3339), Fingerprint: qvFP, LastRecordSHA256: qvLast, Outcome: outcome}
}

func qvListing(reports ...*files.RestoreReport) *drills.Listing {
	l := &drills.Listing{}
	for _, r := range reports {
		l.Entries = append(l.Entries, drills.Entry{Report: r})
	}
	return l
}

// qvAddMonths is the calendar-month arithmetic written out again, with no help from the code under test: the same day of the month in the
// month that is n months on, or the last day of that month when it has no such day; the time of day is kept.
func qvAddMonths(t time.Time, n int) time.Time {
	t = t.UTC()
	first := time.Date(t.Year(), t.Month()+time.Month(n), 1, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
	last := time.Date(first.Year(), first.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
	return time.Date(first.Year(), first.Month(), min(t.Day(), last), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

// qvFloorDays is the whole days from a to b, rounded down, with no limit of 292 years and with the fraction of a second counted: a big integer
// count of nanoseconds, floor-divided by the nanoseconds of a day.
func qvFloorDays(a, b time.Time) int {
	ns := new(big.Int).Mul(big.NewInt(b.Unix()-a.Unix()), big.NewInt(1_000_000_000))
	ns.Add(ns, big.NewInt(int64(b.Nanosecond()-a.Nanosecond())))
	day := big.NewInt(86400 * 1_000_000_000)
	q, m := new(big.Int).DivMod(ns, day, new(big.Int)) // Euclidean: the remainder is never negative, so q is the floor
	_ = m
	return int(q.Int64())
}

// qvWant is what the decision says of a key that ends at end when the clock shows now.
func qvWant(now, end time.Time) string {
	switch {
	case !end.After(now):
		return "critical root key-ended"
	case !end.After(now.Add(30 * 24 * time.Hour)):
		return "critical root key-ends"
	case !end.After(qvAddMonths(now, 3)):
		return "alert root key-ends"
	case !end.After(qvAddMonths(now, 6)):
		return "notice root key-ends"
	}
	return ""
}

func qvClocks() []time.Time {
	d := func(y int, m time.Month, day, h, mi, s int) time.Time {
		return time.Date(y, m, day, h, mi, s, 0, time.UTC)
	}
	return []time.Time{
		qvNow, d(2027, 1, 29, 10, 0, 0), d(2027, 1, 30, 10, 0, 0), d(2027, 1, 31, 10, 0, 0), d(2027, 5, 31, 23, 59, 59),
		d(2027, 8, 30, 0, 0, 0), d(2027, 8, 31, 10, 0, 0), d(2028, 8, 31, 10, 0, 0), d(2027, 11, 29, 10, 0, 0), d(2027, 11, 30, 10, 0, 0),
		d(2026, 11, 30, 10, 0, 0), d(2026, 11, 29, 10, 0, 0), d(2026, 11, 28, 10, 0, 0), d(2028, 11, 30, 10, 0, 0), d(2028, 2, 29, 10, 0, 0),
		d(2028, 12, 31, 10, 0, 0), d(2027, 2, 28, 10, 0, 0), d(2028, 2, 28, 10, 0, 0), d(2026, 12, 31, 23, 59, 59), d(2029, 3, 31, 0, 0, 0),
		d(2026, 9, 30, 10, 0, 0), d(2026, 7, 31, 10, 0, 0), d(2030, 8, 31, 10, 0, 0),
	}
}

// Every edge of the end of the key, at each of the clocks that sit on the end of a month: one second before, at, and one second after the
// edge of 30 days, of 3 calendar months and of 6 calendar months, with the level, the name and the days left that the decision gives.
func TestQvTheEdgesOfTheEndAgainstAnOracle(t *testing.T) {
	sec := time.Second
	for _, now := range qvClocks() {
		for _, edge := range []struct {
			name string
			at   time.Time
		}{
			{"30 days", now.Add(30 * 24 * time.Hour)},
			{"3 months", qvAddMonths(now, 3)},
			{"6 months", qvAddMonths(now, 6)},
			{"now", now},
		} {
			for _, delta := range []time.Duration{-sec, 0, sec} {
				end := edge.at.Add(delta)
				t.Run(fmt.Sprintf("%s %s %+d", now.Format("2006-01-02T15:04:05"), edge.name, delta/sec), func(t *testing.T) {
					s := qvState(end)
					s.AdoptedAt = now.AddDate(0, -1, 0)
					r := qvJudge(t, Input{State: s, Reports: qvListing(qvReport(now.AddDate(0, 0, -3), files.ReportPassed))}, now)
					want := qvWant(now, end)
					if want == "" {
						qvEq(t, "findings", qvNames(r))
						return
					}
					qvEq(t, "findings", qvNames(r), want)
					f := r.Findings[0]
					if f.DaysLeft == nil || *f.DaysLeft != qvFloorDays(now, end) || f.ExpiresAt != end.Format(time.RFC3339) {
						t.Errorf("%+v days %v, want %d at %s", f, f.DaysLeft, qvFloorDays(now, end), end.Format(time.RFC3339))
					}
				})
			}
		}
	}
}

// The same edges with the dates written out, so that an error of the oracle cannot hide an error of the code: the months of the end of a
// month are clamped to the last day of the month that they land in, in a leap year and in a plain year.
func TestQvTheEdgesWithTheDatesWrittenOut(t *testing.T) {
	type c struct {
		now, m3, m6 string
	}
	for _, k := range []c{
		{"2026-11-20T10:00:00Z", "2027-02-20T10:00:00Z", "2027-05-20T10:00:00Z"},
		{"2027-08-31T10:00:00Z", "2027-11-30T10:00:00Z", "2028-02-29T10:00:00Z"},
		{"2028-08-31T10:00:00Z", "2028-11-30T10:00:00Z", "2029-02-28T10:00:00Z"},
		{"2027-11-30T10:00:00Z", "2028-02-29T10:00:00Z", "2028-05-30T10:00:00Z"},
		{"2026-11-30T10:00:00Z", "2027-02-28T10:00:00Z", "2027-05-30T10:00:00Z"},
		{"2026-11-29T10:00:00Z", "2027-02-28T10:00:00Z", "2027-05-29T10:00:00Z"},
		{"2027-11-29T10:00:00Z", "2028-02-29T10:00:00Z", "2028-05-29T10:00:00Z"},
		{"2028-12-31T23:59:59Z", "2029-03-31T23:59:59Z", "2029-06-30T23:59:59Z"},
		{"2027-01-31T00:00:00Z", "2027-04-30T00:00:00Z", "2027-07-31T00:00:00Z"},
		{"2027-05-31T10:00:00Z", "2027-08-31T10:00:00Z", "2027-11-30T10:00:00Z"},
	} {
		now := mustTime(t, k.now)
		for _, e := range []struct {
			end  string
			want string
		}{
			{k.m3, "alert root key-ends"},
			{k.m6, "notice root key-ends"},
		} {
			end := mustTime(t, e.end)
			for delta, want := range map[time.Duration]string{-time.Second: e.want, 0: e.want, time.Second: map[string]string{"alert root key-ends": "notice root key-ends", "notice root key-ends": ""}[e.want]} {
				s := qvState(end.Add(delta))
				s.AdoptedAt = now.AddDate(0, -1, 0)
				r := qvJudge(t, Input{State: s, Reports: qvListing(qvReport(now.AddDate(0, 0, -3), files.ReportPassed))}, now)
				if want == "" {
					qvEq(t, k.now+" "+e.end+" +1s", qvNames(r))
				} else {
					qvEq(t, fmt.Sprintf("%s %s %+d", k.now, e.end, delta/time.Second), qvNames(r), want)
				}
			}
		}
	}
}

func mustTime(t testing.TB, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The days left, rounded down, and negative once the end has passed, to the second.
func TestQvDaysLeftIsExact(t *testing.T) {
	day := 24 * time.Hour
	for name, k := range map[string]struct {
		d    time.Duration
		want int
		name string
	}{
		"29 days and a second short of 30":   {30*day - time.Second, 29, "critical root key-ends"},
		"30 days":                            {30 * day, 30, "critical root key-ends"},
		"29 and a half days":                 {29*day + 12*time.Hour, 29, "critical root key-ends"},
		"a second":                           {time.Second, 0, "critical root key-ends"},
		"a day":                              {day, 1, "critical root key-ends"},
		"now":                                {0, 0, "critical root key-ended"},
		"a second ago":                       {-time.Second, -1, "critical root key-ended"},
		"23 hours 59 minutes 59 seconds ago": {-day + time.Second, -1, "critical root key-ended"},
		"a day ago":                          {-day, -1, "critical root key-ended"},
		"a day and a second ago":             {-day - time.Second, -2, "critical root key-ended"},
		"a year ago":                         {-365 * day, -365, "critical root key-ended"},
		"fifty years ago":                    {-50 * 365 * day, -50 * 365, "critical root key-ended"},
	} {
		t.Run(name, func(t *testing.T) {
			r := qvJudge(t, Input{State: qvState(qvNow.Add(k.d)), Reports: qvListing(qvReport(qvNow, files.ReportPassed))}, qvNow)
			qvEq(t, "findings", qvNames(r), k.name)
			if f := r.Findings[0]; f.DaysLeft == nil || *f.DaysLeft != k.want {
				t.Errorf("days left %v, want %d", f.DaysLeft, k.want)
			}
		})
	}
}

// A clock before the creation of the key but not before the adoption, and a clock at the ends of the years that a date can hold: a judgement
// or an error, never a panic and never a finding that is not due.
func TestQvAClockBeforeTheCreationOfTheKeyAndAtTheEndsOfTime(t *testing.T) {
	s := qvState(time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC))
	s.Created, s.AdoptedAt = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	before := time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC)
	r := qvJudge(t, Input{State: s}, before)
	qvEq(t, "before the creation of the key", qvNames(r))
	qvEq(t, "before the creation of the key, information", qvCodes(r), InfoNoRestoreCheck)
	// a report that finished before the adoption still counts when it is of this key and chain
	r = qvJudge(t, Input{State: s, Reports: qvListing(qvReport(time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), files.ReportPassed))}, qvNow)
	if r.Restore == nil {
		t.Error("a report before the adoption does not count")
	}
	s.AdoptedAt = time.Date(1, 6, 1, 0, 0, 0, 0, time.UTC)
	for name, at := range map[string]time.Time{
		"the first day of year 14":  time.Date(14, 1, 1, 0, 0, 0, 0, time.UTC),
		"the last day of year 9998": time.Date(9998, 12, 31, 0, 0, 0, 0, time.UTC),
		"the end of year 1":         time.Date(1, 12, 1, 0, 0, 0, 0, time.UTC),
	} {
		if _, err := Judge(Input{State: s}, at); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, at := range map[string]time.Time{
		"the day six months before year 1": time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		"year 10000":                       time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		res, err := Judge(Input{State: s}, at)
		if err == nil {
			t.Errorf("%s: judged, %v %v", name, qvNames(res), qvCodes(res))
		}
	}
	// far in the future, within the 292 years that a duration holds: the key ended long ago and the days left are negative and exact
	far := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	s.AdoptedAt = qvNow
	r = qvJudge(t, Input{State: s, Reports: qvListing(qvReport(far, files.ReportPassed))}, far)
	qvEq(t, "far", qvNames(r), "critical root key-ended")
	if d := r.Findings[0].DaysLeft; d == nil || *d != qvFloorDays(far, s.End) {
		t.Errorf("days %v, want %d", d, qvFloorDays(far, s.End))
	}
}

// The expires_at of every date is in UTC whatever the zone of the clock or of the end.
func TestQvDatesAreInUTCWhateverTheZone(t *testing.T) {
	zone := time.FixedZone("far", 14*3600)
	now := time.Date(2026, 11, 20, 23, 0, 0, 0, zone)
	end := time.Date(2026, 12, 1, 3, 0, 0, 0, time.FixedZone("west", -9*3600))
	r := qvJudge(t, Input{State: qvState(end)}, now)
	if r.Findings[0].ExpiresAt != "2026-12-01T12:00:00Z" {
		t.Errorf("%+v", r.Findings[0])
	}
	if d := *r.Findings[0].DaysLeft; d != 11 {
		t.Errorf("days %d", d)
	}
}

// Whatever the pairs and triples of findings, the first is the highest level and the levels never rise down the list.
func TestQvTheHighestLevelIsFirstForEveryCombination(t *testing.T) {
	rank := map[Level]int{Notice: 1, Alert: 2, Critical: 3}
	ends := map[string]struct {
		end  time.Time
		want Level
	}{
		"far":      {qvNow.AddDate(5, 0, 0), ""},
		"notice":   {qvAddMonths(qvNow, 5), Notice},
		"alert":    {qvAddMonths(qvNow, 2), Alert},
		"critical": {qvNow.Add(10 * 24 * time.Hour), Critical},
		"ended":    {qvNow.Add(-time.Hour), Critical},
	}
	drillsFor := map[string][]*files.RestoreReport{
		"none":    nil,
		"old":     {qvReport(qvAddMonths(qvNow, -14), files.ReportPassed)},
		"failed":  {qvReport(qvAddMonths(qvNow, -1), files.ReportFailed), qvReport(qvAddMonths(qvNow, -2), files.ReportPassed)},
		"fine":    {qvReport(qvAddMonths(qvNow, -1), files.ReportPassed)},
		"oldfail": {qvReport(qvAddMonths(qvNow, -1), files.ReportIncomplete), qvReport(qvAddMonths(qvNow, -14), files.ReportPassed)},
	}
	for en, e := range ends {
		for dn, d := range drillsFor {
			for attempts := 0; attempts < 3; attempts++ {
				for _, revoked := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s %s %d %v", en, dn, attempts, revoked), func(t *testing.T) {
						s := qvState(e.end)
						s.Revoked = revoked
						for i := 0; i < attempts; i++ {
							s.Unfinished = append(s.Unfinished, fmt.Sprintf("2026112%dT000000Z-apply", i))
						}
						r := qvJudge(t, Input{State: s, Reports: qvListing(d...)}, qvNow)
						want := Level("")
						for _, l := range []Level{e.want} {
							if rank[l] > rank[want] {
								want = l
							}
						}
						if attempts > 0 || revoked {
							want = Critical
						} else if dn != "none" && dn != "fine" && rank[want] < rank[Notice] {
							want = Notice
						}
						if got := r.Highest(); got != want {
							t.Errorf("highest %q, want %q: %v", got, want, qvNames(r))
						}
						for i := 1; i < len(r.Findings); i++ {
							if rank[r.Findings[i].Level] > rank[r.Findings[i-1].Level] {
								t.Errorf("a %s after a %s: %v", r.Findings[i].Level, r.Findings[i-1].Level, qvNames(r))
							}
						}
					})
				}
			}
		}
	}
}

// The order of what comes out does not depend on the order of what goes in: the names of the open attempts, and the reports of the listing.
func TestQvTheOutputDoesNotDependOnTheOrderOfTheInput(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	attempts := []string{"20261121T000000Z-apply", "20261120T000000Z-apply", "b", "a", "20261122T000000Z-apply", "x\x1b[0m"}
	reports := []*files.RestoreReport{
		qvReport(qvAddMonths(qvNow, -14), files.ReportPassed), qvReport(qvAddMonths(qvNow, -15), files.ReportPassed),
		qvReport(qvAddMonths(qvNow, -1), files.ReportFailed), qvReport(qvAddMonths(qvNow, -20), files.ReportPassed),
		qvReport(qvAddMonths(qvNow, -1), files.ReportIncomplete),
	}
	var first string
	for i := 0; i < 50; i++ {
		s := qvState(qvAddMonths(qvNow, 5))
		s.Unfinished = slices.Clone(attempts)
		rng.Shuffle(len(s.Unfinished), func(a, b int) { s.Unfinished[a], s.Unfinished[b] = s.Unfinished[b], s.Unfinished[a] })
		rs := slices.Clone(reports)
		rng.Shuffle(len(rs), func(a, b int) { rs[a], rs[b] = rs[b], rs[a] })
		r := qvJudge(t, Input{State: s, Reports: qvListing(rs...)}, qvNow)
		got := qvSig(r)
		if i == 0 {
			first = got
		} else if got != first {
			t.Fatalf("the output depends on the order of the input:\n%s\n%s", first, got)
		}
	}
}

// What the judgement may not change: the input.
func TestQvJudgeDoesNotChangeItsInput(t *testing.T) {
	s := qvState(qvAddMonths(qvNow, 2))
	s.Unfinished = []string{"b", "a"}
	l := qvListing(qvReport(qvAddMonths(qvNow, -1), files.ReportPassed))
	before := fmt.Sprintf("%+v %+v", *s, l.Entries)
	qvJudge(t, Input{State: s, Reports: l}, qvNow)
	if after := fmt.Sprintf("%+v %+v", *s, l.Entries); after != before {
		t.Errorf("the input changed:\n%s\n%s", before, after)
	}
	r := qvJudge(t, Input{State: s, Reports: l}, qvNow)
	r.Key.UserIDs[0] = "changed"
	if s.UserIDs[0] == "changed" {
		t.Error("the result shares the user IDs of the state")
	}
}

// Which reports count: each of the faults alone, and in pairs and triples; a report with any fault is no report.
func TestQvEveryFaultOfAReportAloneAndInCompany(t *testing.T) {
	at := qvAddMonths(qvNow, -2)
	faults := []struct {
		name string
		do   func(r *files.RestoreReport)
	}{
		{"failed", func(r *files.RestoreReport) { r.Outcome = files.ReportFailed }},
		{"incomplete", func(r *files.RestoreReport) { r.Outcome = files.ReportIncomplete }},
		{"another key", func(r *files.RestoreReport) { r.Fingerprint = qvOtherFP }},
		{"a digest that is not in the chain", func(r *files.RestoreReport) { r.LastRecordSHA256 = strings.Repeat("e", 64) }},
		{"finished after the clock", func(r *files.RestoreReport) { r.FinishedAt = qvNow.Add(time.Second).Format(time.RFC3339) }},
		{"no values of the bundle", func(r *files.RestoreReport) { r.Fingerprint, r.LastRecordSHA256 = "", "" }},
		{"a time that cannot be read", func(r *files.RestoreReport) { r.FinishedAt = "yesterday" }},
		{"an empty outcome", func(r *files.RestoreReport) { r.Outcome = "" }},
		{"an outcome in capitals", func(r *files.RestoreReport) { r.Outcome = "PASSED" }},
		{"the digest of the first record only is in the chain", func(r *files.RestoreReport) { r.LastRecordSHA256 = strings.ToUpper(qvLast) }},
	}
	counts := func(rs ...*files.RestoreReport) bool {
		return qvJudge(t, Input{State: qvState(qvNow.AddDate(3, 0, 0)), Reports: qvListing(rs...)}, qvNow).Restore != nil
	}
	if !counts(qvReport(at, files.ReportPassed)) {
		t.Fatal("a good report does not count")
	}
	for i := range faults {
		r := qvReport(at, files.ReportPassed)
		faults[i].do(r)
		if counts(r) {
			t.Errorf("%s: counts", faults[i].name)
		}
		for j := i + 1; j < len(faults); j++ {
			r := qvReport(at, files.ReportPassed)
			faults[i].do(r)
			faults[j].do(r)
			if counts(r) {
				t.Errorf("%s and %s: counts", faults[i].name, faults[j].name)
			}
			for k := j + 1; k < len(faults); k++ {
				r := qvReport(at, files.ReportPassed)
				faults[i].do(r)
				faults[j].do(r)
				faults[k].do(r)
				if counts(r) {
					t.Errorf("%s, %s and %s: counts", faults[i].name, faults[j].name, faults[k].name)
				}
			}
		}
		// a good report beside it still counts, and is the one that is shown
		if !counts(r, qvReport(at, files.ReportPassed)) || !counts(qvReport(at, files.ReportPassed), r) {
			t.Errorf("%s: a good report beside it does not count", faults[i].name)
		}
	}
}

// A state with no fingerprint or no digest in its chain is never matched by a report that has no values: an empty value is not a match.
func TestQvAnEmptyValueIsNotAMatch(t *testing.T) {
	s := qvState(qvNow.AddDate(3, 0, 0))
	s.Fingerprint, s.Chain = "", []string{"", qvLast}
	noValues := qvReport(qvAddMonths(qvNow, -1), files.ReportPassed)
	noValues.Fingerprint, noValues.LastRecordSHA256 = "", ""
	if r := qvJudge(t, Input{State: s, Reports: qvListing(noValues)}, qvNow); r.Restore != nil {
		t.Error("a report with no values counts for a state with no fingerprint")
	}
}

// The reports in company: the newest that counts decides, whatever the order; a newer one that did not pass is a notice; a newer one that
// passed ends it; a report of another key never speaks for this one.
func TestQvReportsInCompany(t *testing.T) {
	m := func(n int) time.Time { return qvAddMonths(qvNow, n) }
	pass, fail, inc := files.ReportPassed, files.ReportFailed, files.ReportIncomplete
	foreign := func(at time.Time, o string) *files.RestoreReport {
		r := qvReport(at, o)
		r.Fingerprint = qvOtherFP
		return r
	}
	badChain := func(at time.Time, o string) *files.RestoreReport {
		r := qvReport(at, o)
		r.LastRecordSHA256 = strings.Repeat("e", 64)
		return r
	}
	for name, c := range map[string]struct {
		reports []*files.RestoreReport
		want    []string
		shown   time.Time
	}{
		"a new one and an old one that count":                {[]*files.RestoreReport{qvReport(m(-1), pass), qvReport(m(-20), pass)}, nil, m(-1)},
		"the old one first in the list":                      {[]*files.RestoreReport{qvReport(m(-20), pass), qvReport(m(-1), pass)}, nil, m(-1)},
		"only an old one":                                    {[]*files.RestoreReport{qvReport(m(-20), pass)}, []string{"notice drill restore-check-old"}, m(-20)},
		"a failed one after a passed one":                    {[]*files.RestoreReport{qvReport(m(-1), fail), qvReport(m(-2), pass)}, []string{"notice drill last-restore-check-not-passed"}, m(-2)},
		"a passed one after a failed one":                    {[]*files.RestoreReport{qvReport(m(-2), fail), qvReport(m(-1), pass)}, nil, m(-1)},
		"a failed one after an old passed one":               {[]*files.RestoreReport{qvReport(m(-1), inc), qvReport(m(-20), pass)}, []string{"notice drill restore-check-old", "notice drill last-restore-check-not-passed"}, m(-20)},
		"an old failed one after a new passed one":           {[]*files.RestoreReport{qvReport(m(-20), fail), qvReport(m(-1), pass)}, nil, m(-1)},
		"a failed one of another key after a passed one":     {[]*files.RestoreReport{foreign(m(-1), fail), qvReport(m(-2), pass)}, nil, m(-2)},
		"a passed one of another key after a failed one":     {[]*files.RestoreReport{foreign(m(-1), pass), qvReport(m(-2), fail), qvReport(m(-3), pass)}, []string{"notice drill last-restore-check-not-passed"}, m(-3)},
		"a failed one of another chain, for this key":        {[]*files.RestoreReport{badChain(m(-1), fail), qvReport(m(-3), pass)}, []string{"notice drill last-restore-check-not-passed"}, m(-3)},
		"a passed one of another chain is the newest, alone": {[]*files.RestoreReport{badChain(m(-1), pass)}, nil, time.Time{}},
		"three that count, one old":                          {[]*files.RestoreReport{qvReport(m(-3), pass), qvReport(m(-14), pass), qvReport(m(-2), pass)}, nil, m(-2)},
	} {
		t.Run(name, func(t *testing.T) {
			s := qvState(qvNow.AddDate(3, 0, 0))
			s.AdoptedAt = m(-2)
			for _, order := range [][]*files.RestoreReport{c.reports, reversed(c.reports)} {
				r := qvJudge(t, Input{State: s, Reports: qvListing(order...)}, qvNow)
				got := qvNames(r)
				want := c.want
				if c.shown.IsZero() {
					// no report counts: the first check is not due 13 months after an adoption two months ago
					qvEq(t, "findings", got, want...)
					if r.Restore != nil {
						t.Errorf("a report counts: %+v", r.Restore)
					}
					continue
				}
				qvEq(t, "findings", got, want...)
				if r.Restore == nil || !r.Restore.FinishedAt.Equal(c.shown) {
					t.Errorf("the report shown: %+v, want %s", r.Restore, c.shown)
				}
			}
		})
	}
}

func reversed[T any](s []T) []T {
	c := slices.Clone(s)
	slices.Reverse(c)
	return c
}

// A report that finished after the clock is ignored for every purpose: with it or without it, the result is the same.
func TestQvAReportFromTheFutureChangesNothing(t *testing.T) {
	s := qvState(qvAddMonths(qvNow, 2))
	s.Unfinished = []string{"a"}
	for name, base := range map[string][]*files.RestoreReport{
		"nothing":       nil,
		"an old pass":   {qvReport(qvAddMonths(qvNow, -14), files.ReportPassed)},
		"a recent pass": {qvReport(qvAddMonths(qvNow, -1), files.ReportPassed)},
		"a recent fail": {qvReport(qvAddMonths(qvNow, -1), files.ReportFailed), qvReport(qvAddMonths(qvNow, -3), files.ReportPassed)},
	} {
		without := qvJudge(t, Input{State: s, Reports: qvListing(base...)}, qvNow)
		for _, o := range []string{files.ReportPassed, files.ReportFailed, files.ReportIncomplete} {
			with := qvJudge(t, Input{State: s, Reports: qvListing(append(slices.Clone(base), qvReport(qvNow.Add(time.Second), o), qvReport(qvNow.AddDate(50, 0, 0), o))...)}, qvNow)
			if a, b := qvSig(without), qvSig(with); a != b {
				t.Errorf("%s, a %s report from the future changes the result:\n%s\n%s", name, o, a, b)
			}
		}
	}
}

// The first check is due 13 calendar months after the adoption, counted forward from it, and a clock is past it one second after that date: at the
// due date it is still information, a second later a notice, with the due date as expires_at and the days since.
func TestQvTheFirstCheckIsDueThirteenMonthsAfterTheAdoption(t *testing.T) {
	for _, adopted := range []time.Time{
		time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC), time.Date(2027, 1, 31, 10, 0, 0, 0, time.UTC), time.Date(2026, 2, 28, 10, 0, 0, 0, time.UTC),
		time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC), time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC), time.Date(2026, 5, 31, 10, 0, 0, 0, time.UTC), time.Date(2027, 8, 30, 10, 0, 0, 0, time.UTC),
		time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC),
	} {
		due := qvAddMonths(adopted, 13)
		for delta, want := range map[time.Duration]bool{-time.Second: false, 0: false, time.Second: true, 24 * time.Hour: true, -24 * time.Hour: false} {
			s := qvState(due.AddDate(10, 0, 0))
			s.AdoptedAt = adopted
			now := due.Add(delta)
			r := qvJudge(t, Input{State: s}, now)
			if got := len(r.Findings) == 1 && r.Findings[0].Name == NameDrillMissing; got != want {
				t.Errorf("adopted %s, due %s, clock %s: findings %v", adopted.Format(time.RFC3339), due.Format(time.RFC3339), now.Format(time.RFC3339), qvNames(r))
				continue
			}
			if want {
				f := r.Findings[0]
				if f.ExpiresAt != due.Format(time.RFC3339) || f.DaysLeft == nil || *f.DaysLeft != qvFloorDays(now, due) {
					t.Errorf("%+v %v, due %s", f, f.DaysLeft, due)
				}
				if slices.Contains(qvCodes(r), InfoNoRestoreCheck) {
					t.Error("the information that the first is not yet due stands beside the notice")
				}
			} else if !slices.Contains(qvCodes(r), InfoNoRestoreCheck) {
				t.Errorf("no information: %v", qvCodes(r))
			}
		}
	}
}

// The information, in its fixed order, with its counts; a valid report that does not count is not a file that is not a report.
func TestQvTheInformationAndItsOrder(t *testing.T) {
	s := qvState(qvNow.AddDate(3, 0, 0))
	l := qvListing(qvReport(qvAddMonths(qvNow, -1), files.ReportFailed))
	l.Entries = append(l.Entries, drills.Entry{Name: "x", Invalid: drills.InvalidForm}, drills.Entry{Name: "y", Invalid: drills.InvalidNotFile})
	l.Other, l.OtherOmitted, l.Omitted = []drills.Entry{{Name: "z", Invalid: drills.InvalidName}}, 2, 4
	r := qvJudge(t, Input{State: s, Reports: l}, qvNow)
	want := []Info{{Code: InfoNoRestoreCheck}, {Code: InfoDrillsNotReports, Count: 5}, {Code: InfoDrillsNotRead, Count: 4}}
	if fmt.Sprint(r.Info) != fmt.Sprint(want) {
		t.Errorf("%v, want %v", r.Info, want)
	}
}

// A history that does not hold shows nothing of the key, whatever else the input holds, and the reports are not read as facts.
func TestQvAFailingHistoryShowsNothingWhateverTheInputHolds(t *testing.T) {
	for _, stage := range []personalstate.Stage{personalstate.StageHistory} {
		e := &personalstate.Error{Stage: stage, Unverified: personalstate.Unverified{
			Records: 3, Last: qvLast, Label: "A", Fingerprint: qvFP, Unfinished: []string{"20261121T000000Z-apply"},
		}}
		r := qvJudge(t, Input{Err: e, Reports: qvListing(qvReport(qvAddMonths(qvNow, -1), files.ReportPassed))}, qvNow)
		if r.Key != nil || r.History != nil || r.Restore != nil {
			t.Errorf("%+v", r)
		}
		qvEq(t, "findings", qvNames(r), "critical history order-unsettled", "critical attempt 20261121T000000Z-apply")
		if r.Highest() != Critical {
			t.Error(r.Highest())
		}
	}
}

// A bundle that is not personal is the error and nothing else, also when it holds an open attempt, a report and a wrapped cause.
func TestQvANotPersonalBundleIsRefusedWhateverElseItHolds(t *testing.T) {
	e := &personalstate.Error{Stage: personalstate.StageApplicable, Reason: "x", Unverified: personalstate.Unverified{Unfinished: []string{"a"}, Records: 2, CompletedApplies: 1}}
	for name, in := range map[string]Input{
		"bare":              {Err: e},
		"with a report":     {Err: e, Reports: qvListing(qvReport(qvNow, files.ReportPassed))},
		"drills unreadable": {Err: e, ReportsUnreadable: true},
	} {
		ne := *e
		ne.Reason = "not personal"
		in.Err = &ne
		// an error with no cause is a bundle that is judged as it is: here it holds a completed apply that is not judged
		if _, err := Judge(in, qvNow); errors.Is(err, ErrNotPersonal) {
			t.Errorf("%s: an error with no cause is a bundle that is not personal", name)
		}
	}
}

// The three decisions of the clock and the folder of reports and the ceremony that is not judged.

// A clock before the adoption cannot judge a date: critical, no date finding, and what needs no date stays; at the second of the adoption the
// clock is believed.
func TestQvAClockBeforeTheAdoption(t *testing.T) {
	adopted := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	for name, k := range map[string]struct {
		delta time.Duration
		want  bool
	}{
		"a second beyond 24 hours before": {-ClockSkewTolerance - time.Second, true}, "24 hours before": {-ClockSkewTolerance, false},
		"a second inside 24 hours": {-ClockSkewTolerance + time.Second, false}, "an hour before": {-time.Hour, false}, "a second before": {-time.Second, false},
		"at the second": {0, false}, "a second after": {time.Second, false}, "a year before": {-366 * 24 * time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			// a key that is about to end and a report that is old: dates that would be findings with a clock that is believed
			s := qvState(adopted.Add(20 * 24 * time.Hour))
			s.AdoptedAt = adopted
			r := qvJudge(t, Input{State: s, Reports: qvListing(qvReport(adopted.AddDate(-2, 0, 0), files.ReportPassed))}, adopted.Add(k.delta))
			if k.want {
				qvEq(t, "findings", qvNames(r), "critical root clock-before-adoption")
				if f := r.Findings[0]; f.ExpiresAt != "" || f.DaysLeft != nil {
					t.Errorf("a date on the finding: %+v", f)
				}
				if slices.Contains(qvCodes(r), InfoNoRestoreCheck) {
					t.Error("information of a date that is not judged")
				}
				if r.Key == nil || r.History == nil {
					t.Errorf("the facts are gone: %+v %+v", r.Key, r.History)
				}
				if r.Restore != nil {
					t.Errorf("a restore check is shown: %+v", r.Restore)
				}
			} else {
				for _, n := range qvNames(r) {
					if strings.Contains(n, "clock-before") {
						t.Errorf("a clock that is not before the adoption: %v", qvNames(r))
					}
				}
				if len(r.Findings) == 0 || r.Findings[0].Name != NameKeyEnds {
					t.Errorf("no date is judged with a believed clock: %v", qvNames(r))
				}
			}
		})
	}
}

// Within the tolerance before the adoption the dates are judged with the clock as it is: a key that ends and a report that is old are findings.
func TestQvAClockWithinTheToleranceJudgesDates(t *testing.T) {
	adopted := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	now := adopted.Add(-ClockSkewTolerance)
	s := qvState(now.Add(10 * 24 * time.Hour))
	s.AdoptedAt = adopted
	r := qvJudge(t, Input{State: s}, now)
	qvEq(t, "findings", qvNames(r), "critical root key-ends")
	qvEq(t, "information", qvCodes(r), InfoNoRestoreCheck)
	if d := *r.Findings[0].DaysLeft; d != 10 {
		t.Errorf("days %d", d)
	}
}

// With a clock before the adoption: what needs no date stays (attempts, a revocation, a certificate with no end, an unreadable folder of
// reports, the line of what is not built) and every date finding goes, with the one finding of the clock, in the order of the levels.
func TestQvAClockBeforeTheAdoptionKeepsWhatNeedsNoDate(t *testing.T) {
	adopted := qvNow
	now := adopted.Add(-ClockSkewTolerance - time.Hour)
	s := qvState(adopted.Add(24 * time.Hour))
	s.AdoptedAt = adopted
	s.Revoked = true
	s.Unfinished = []string{"b", "a"}
	r := qvJudge(t, Input{State: s, ReportsUnreadable: true}, now)
	qvEq(t, "findings", qvNames(r), "critical attempt a", "critical attempt b", "critical root clock-before-adoption", "critical root key-revoked", "notice drill drills-unreadable")
	qvEq(t, "information", qvCodes(r))
	s.HasEnd, s.End = false, time.Time{}
	r = qvJudge(t, Input{State: s}, now)
	qvEq(t, "no end", qvNames(r), "critical attempt a", "critical attempt b", "critical root clock-before-adoption", "critical root key-revoked", "critical root key-has-no-end")
	// a report that finished before the clock is not read as a date either: nothing is said of the restore check
	s.Revoked, s.Unfinished, s.HasEnd, s.End = false, nil, true, adopted.AddDate(3, 0, 0)
	r = qvJudge(t, Input{State: s, Reports: qvListing(qvReport(now.Add(-time.Hour), files.ReportFailed))}, now)
	qvEq(t, "failed report", qvNames(r), "critical root clock-before-adoption")
	// a file that is not a report is still counted
	l := qvListing()
	l.Entries = append(l.Entries, drills.Entry{Name: "x", Invalid: drills.InvalidForm})
	r = qvJudge(t, Input{State: s, Reports: l}, now)
	qvEq(t, "information", qvCodes(r), InfoDrillsNotReports)
}

// The folder of reports that cannot be read: the notice, and no judgement of the restore check of any kind, with every other finding kept and
// whether or not a state was verified.
func TestQvAFolderOfReportsThatCannotBeRead(t *testing.T) {
	old := qvAddMonths(qvNow, -30)
	for name, in := range map[string]Input{
		"a verified state":         {State: qvState(qvNow.AddDate(3, 0, 0))},
		"a state adopted long ago": {State: func() *personalstate.State { s := qvState(qvNow.AddDate(3, 0, 0)); s.AdoptedAt = old; return s }()},
		"a state that ends":        {State: qvState(qvNow.Add(5 * 24 * time.Hour))},
		"a history that fails":     {Err: &personalstate.Error{Stage: personalstate.StageHistory, Report: nil}},
		"files that disagree":      {Err: &personalstate.Error{Stage: personalstate.StageFiles}},
		"no adoption":              {Err: &personalstate.Error{Stage: personalstate.StageApplicable}},
	} {
		t.Run(name, func(t *testing.T) {
			in.ReportsUnreadable = true
			// the listing is nil in a run; a listing that is given with the flag is not read
			in.Reports = qvListing(qvReport(qvAddMonths(qvNow, -1), files.ReportPassed))
			r := qvJudge(t, in, qvNow)
			got := qvNames(r)
			if !slices.Contains(got, "notice drill drills-unreadable") {
				t.Fatalf("no notice: %v", got)
			}
			for _, n := range got {
				if strings.Contains(n, "restore-check") {
					t.Errorf("a judgement of the restore check: %v", got)
				}
			}
			for _, c := range qvCodes(r) {
				if c == InfoNoRestoreCheck {
					t.Errorf("information of the restore check: %v", qvCodes(r))
				}
			}
			if r.Restore != nil {
				t.Errorf("a restore check is shown: %+v", r.Restore)
			}
			for _, f := range r.Findings {
				if f.Name == NameDrillsUnreadable && (f.ExpiresAt != "" || f.DaysLeft != nil) {
					t.Errorf("a date: %+v", f)
				}
			}
		})
	}
	// the others stay: an attempt, the end of the key
	s := qvState(qvNow.Add(5 * 24 * time.Hour))
	s.Unfinished = []string{"a"}
	r := qvJudge(t, Input{State: s, ReportsUnreadable: true}, qvNow)
	qvEq(t, "kept", qvNames(r), "critical attempt a", "critical root key-ends", "notice drill drills-unreadable")
	if r.Highest() != Critical {
		t.Error(r.Highest())
	}
	// alone it is a notice, and the one level of it
	r = qvJudge(t, Input{State: qvState(qvNow.AddDate(3, 0, 0)), ReportsUnreadable: true}, qvNow)
	qvEq(t, "alone", qvNames(r), "notice drill drills-unreadable")
	if r.Highest() != Notice {
		t.Error(r.Highest())
	}
}

// A chain with a completed apply that is not an adoption this status judges is the notice, and "no adoption" is for a chain with none.
func TestQvACompletedCeremonyThatIsNotJudged(t *testing.T) {
	for n, want := range map[int]bool{0: false, 1: true, 2: true} {
		e := &personalstate.Error{Stage: personalstate.StageApplicable, Unverified: personalstate.Unverified{Records: n, CompletedApplies: n, Last: qvLast}}
		r := qvJudge(t, Input{Err: e}, qvNow)
		if want {
			qvEq(t, "findings", qvNames(r), "alert root key-not-judged")
			qvEq(t, "information", qvCodes(r))
			if f := r.Findings[0]; f.ExpiresAt != "" || f.DaysLeft != nil {
				t.Errorf("a date: %+v", f)
			}
			if r.Key != nil {
				t.Error("a key is shown")
			}
			if r.Highest() != Alert {
				t.Error(r.Highest())
			}
		} else {
			qvEq(t, "findings", qvNames(r))
			qvEq(t, "information", qvCodes(r), InfoNoAdoption)
		}
	}
	// with an open attempt, the attempt is the highest and the notice stays
	e := &personalstate.Error{Stage: personalstate.StageApplicable, Unverified: personalstate.Unverified{CompletedApplies: 1, Unfinished: []string{"a"}}}
	qvEq(t, "with an attempt", qvNames(qvJudge(t, Input{Err: e}, qvNow)), "critical attempt a", "alert root key-not-judged")
	// it is for a stage of no adoption and for no other
	for _, st := range []personalstate.Stage{personalstate.StageHistory, personalstate.StageFiles} {
		e := &personalstate.Error{Stage: st, Unverified: personalstate.Unverified{CompletedApplies: 1}}
		for _, f := range qvJudge(t, Input{Err: e}, qvNow).Findings {
			if f.Name == NameKeyNotJudged {
				t.Errorf("stage %d: %+v", st, f)
			}
		}
	}
}

// A report that counts is old when it is older than 13 calendar months: at the edge to the second it is not, one second beyond it is, and the
// notice says when it was due.
func TestQvAReportAtTheEdgeOfThirteenMonths(t *testing.T) {
	for _, now := range []time.Time{qvNow, time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2028, 3, 1, 23, 59, 59, 0, time.UTC), time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)} {
		edge := qvAddMonths(now, -13)
		s := qvState(now.AddDate(3, 0, 0))
		s.AdoptedAt = edge.AddDate(-1, 0, 0)
		for delta, want := range map[time.Duration]bool{-time.Second: true, 0: false, time.Second: false, -24 * time.Hour: true, 24 * time.Hour: false} {
			r := qvJudge(t, Input{State: s, Reports: qvListing(qvReport(edge.Add(delta), files.ReportPassed))}, now)
			got := len(r.Findings) == 1 && r.Findings[0].Name == NameDrillOld
			if got != want {
				t.Errorf("clock %s, report %+d s from the edge: %v", now.Format(time.RFC3339), delta/time.Second, qvNames(r))
			}
			if got {
				due := qvAddMonths(edge.Add(delta), 13)
				if f := r.Findings[0]; f.ExpiresAt != due.Format(time.RFC3339) || *f.DaysLeft != qvFloorDays(now, due) {
					t.Errorf("%+v %d", f, *f.DaysLeft)
				}
			}
		}
	}
}

// A code of a failing finding that is not one of the library's, whatever the way it got there, is escaped in the name of the finding.
func TestQvTheCodeOfAFailingFindingIsEscaped(t *testing.T) {
	rep := &history.Report{Findings: []history.Finding{{Code: history.Code("x\x1b[31m\u202e\nSECRET\xff"), Path: "p"}}}
	r := qvJudge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageHistory, Report: rep}}, qvNow)
	if len(r.Findings) != 1 || r.Findings[0].Name != `x\u001b[31m\u202e\u000aSECRET\ufffd` {
		t.Errorf("%+v", r.Findings)
	}
}
