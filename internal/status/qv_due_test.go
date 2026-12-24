package status

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The date of a restore check counted forward: 13 calendar months after the report or the adoption, the date that the finding prints, and
// the clock is past it one second after that date. The names start with qv.

func qvDueReports() []time.Time {
	d := func(y int, m time.Month, day, h int) time.Time { return time.Date(y, m, day, h, 0, 0, 0, time.UTC) }
	return []time.Time{
		d(2027, 1, 31, 10), d(2027, 1, 30, 10), d(2027, 1, 29, 10), d(2027, 3, 31, 10), d(2027, 5, 31, 10), d(2026, 8, 31, 10), d(2027, 10, 31, 10),
		d(2028, 2, 29, 10), d(2027, 12, 31, 0), d(2026, 11, 30, 23), d(2026, 11, 20, 10), d(2025, 2, 28, 10), d(2027, 1, 28, 10),
	}
}

// A report is old when the clock is after its due date and not before: one second before and at the date there is no notice, one second after
// there is, and the notice holds the due date and the days since, exactly.
func TestQvTheNoticeOfAnOldReportComesAtItsDueDate(t *testing.T) {
	for _, rep := range qvDueReports() {
		due := qvAddMonths(rep, 13)
		for delta, want := range map[time.Duration]bool{-24 * time.Hour: false, -time.Second: false, 0: false, time.Second: true, 24 * time.Hour: true} {
			now := due.Add(delta)
			s := qvState(now.AddDate(5, 0, 0))
			s.AdoptedAt = rep.AddDate(-1, 0, 0)
			r := qvJudge(t, Input{State: s, Reports: qvListing(qvReport(rep, files.ReportPassed))}, now)
			got := len(r.Findings) == 1 && r.Findings[0].Name == NameDrillOld
			if got != want || (!want && len(r.Findings) != 0) {
				t.Errorf("report %s, due %s, clock %+d s: %v", rep.Format(time.RFC3339), due.Format(time.RFC3339), delta/time.Second, qvNames(r))
				continue
			}
			if want {
				f := r.Findings[0]
				if f.ExpiresAt != due.Format(time.RFC3339) || f.DaysLeft == nil || *f.DaysLeft != qvFloorDays(now, due) {
					t.Errorf("%+v %v, due %s", f, f.DaysLeft, due)
				}
			}
		}
	}
}

// days_left is the whole days left, whatever the distance and whatever the fraction of a second: a report of the year 1500 (a valid report may
// say it) is due in the year 1501. Counted by the calendar, an independent count of days between the two instants with the floor toward minus
// infinity: from 1501-02-01 00:00 to 2026-11-20 10:00 is 192045 days and 10 hours, so -192046; the same date at 10:00 is exactly -192045.
func TestQvTheDaysLeftOfAVeryOldDateAreExact(t *testing.T) {
	for name, k := range map[string]struct {
		rep  time.Time
		now  time.Time
		want int
	}{
		"the year 1500 at midnight":         {time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC), qvNow, -192046},
		"the year 1500 at the hour":         {time.Date(1500, 1, 1, 10, 0, 0, 0, time.UTC), qvNow, -192045},
		"a half second before the hour":     {time.Date(1500, 1, 1, 10, 0, 0, 0, time.UTC), qvNow.Add(500 * time.Millisecond), -192046},
		"a half second after the hour":      {time.Date(1500, 1, 1, 10, 0, 0, 0, time.UTC), qvNow.Add(-500 * time.Millisecond), -192045},
		"the year 1 on a clock of the year": {time.Date(1, 1, 1, 10, 0, 0, 0, time.UTC), time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), -739543},
	} {
		s := qvState(k.now.AddDate(5, 0, 0))
		s.AdoptedAt = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
		r := qvJudge(t, Input{State: s, Reports: qvListing(qvReport(k.rep, files.ReportPassed))}, k.now)
		if len(r.Findings) != 1 || r.Findings[0].DaysLeft == nil {
			t.Errorf("%s: %v", name, qvNames(r))
			continue
		}
		due := qvAddMonths(k.rep, 13)
		if got := *r.Findings[0].DaysLeft; got != k.want || got != qvFloorDays(k.now, due) {
			t.Errorf("%s: days left %d, want %d (the oracle says %d, due %s)", name, got, k.want, qvFloorDays(k.now, due), due.Format(time.RFC3339))
		}
	}
	// the days of the end of a key, with a fraction of a second on the clock
	for name, k := range map[string]struct {
		now  time.Time
		end  time.Time
		want int
	}{
		"a day and a half second short": {qvNow.Add(500 * time.Millisecond), qvNow.Add(10 * 24 * time.Hour), 9},
		"a half second to spare":        {qvNow.Add(-500 * time.Millisecond), qvNow.Add(10 * 24 * time.Hour), 10},
		"ended by a half second":        {qvNow.Add(500 * time.Millisecond), qvNow, -1},
	} {
		r := qvJudge(t, Input{State: qvState(k.end)}, k.now)
		if len(r.Findings) != 1 || *r.Findings[0].DaysLeft != k.want || k.want != qvFloorDays(k.now, k.end) {
			t.Errorf("%s: %v %v", name, qvNames(r), r.Findings[0].DaysLeft)
		}
	}
}

// A report that is passed and does not count (its last digest is no record of this chain) is no report that counts and is no failure: it
// hides nothing. A failure of this key that is strictly newer than the newest that counts, or when none counts, is the notice, wherever the
// passed report that does not count stands.
func TestQvAPassedReportThatDoesNotCountHidesNoFailure(t *testing.T) {
	m := func(n int) time.Time { return qvAddMonths(qvNow, n) }
	wrongChain := func(at time.Time) *files.RestoreReport {
		r := qvReport(at, files.ReportPassed)
		r.LastRecordSHA256 = strings.Repeat("e", 64)
		return r
	}
	const notPassed = "notice drill last-restore-check-not-passed"
	for name, k := range map[string]struct {
		reports []*files.RestoreReport
		want    []string
	}{
		"newer than the failure":                         {[]*files.RestoreReport{wrongChain(m(-1)), qvReport(m(-2), files.ReportFailed), qvReport(m(-3), files.ReportPassed)}, []string{notPassed}},
		"older than the failure":                         {[]*files.RestoreReport{wrongChain(m(-3)), qvReport(m(-2), files.ReportFailed), qvReport(m(-4), files.ReportPassed)}, []string{notPassed}},
		"newer, and an incomplete one":                   {[]*files.RestoreReport{wrongChain(m(-1)), qvReport(m(-2), files.ReportIncomplete), qvReport(m(-3), files.ReportPassed)}, []string{notPassed}},
		"none counts":                                    {[]*files.RestoreReport{wrongChain(m(-1)), qvReport(m(-2), files.ReportFailed)}, []string{notPassed}},
		"two failures, the newer after the pass":         {[]*files.RestoreReport{qvReport(m(-5), files.ReportFailed), qvReport(m(-1), files.ReportIncomplete), qvReport(m(-3), files.ReportPassed)}, []string{notPassed}},
		"two failures, both before the pass":             {[]*files.RestoreReport{qvReport(m(-5), files.ReportFailed), qvReport(m(-4), files.ReportIncomplete), qvReport(m(-3), files.ReportPassed)}, nil},
		"the failure is not newer":                       {[]*files.RestoreReport{wrongChain(m(-1)), qvReport(m(-3), files.ReportFailed), qvReport(m(-2), files.ReportPassed)}, nil},
		"the failure at the time of the one that counts": {[]*files.RestoreReport{wrongChain(m(-1)), qvReport(m(-2), files.ReportFailed), qvReport(m(-2), files.ReportPassed)}, nil},
		"a failure of another key": {[]*files.RestoreReport{wrongChain(m(-1)), func() *files.RestoreReport {
			r := qvReport(m(-2), files.ReportFailed)
			r.Fingerprint = qvOtherFP
			return r
		}(), qvReport(m(-3), files.ReportPassed)}, nil},
	} {
		for _, order := range [][]*files.RestoreReport{k.reports, reversed(k.reports)} {
			s := qvState(qvNow.AddDate(3, 0, 0))
			s.AdoptedAt = m(-5)
			r := qvJudge(t, Input{State: s, Reports: qvListing(order...)}, qvNow)
			qvEq(t, name, qvNames(r), k.want...)
		}
	}
}

// A due date that no time can hold is never reached: a report or an adoption in the last months of the year 9999 is information and no notice,
// at any clock that a judgement accepts.
func TestQvADueDateBeyondTheYear9999IsNeverReached(t *testing.T) {
	now := time.Date(9999, 6, 15, 0, 0, 0, 0, time.UTC)
	s := qvState(now.AddDate(0, 0, 100))
	s.AdoptedAt = time.Date(9999, 5, 1, 0, 0, 0, 0, time.UTC)
	r := qvJudge(t, Input{State: s}, now)
	for _, f := range r.Findings {
		if f.Kind == KindDrill {
			t.Errorf("%v", qvNames(r))
		}
	}
	qvEq(t, "information", qvCodes(r), InfoNoRestoreCheck)
	r = qvJudge(t, Input{State: s, Reports: qvListing(qvReport(time.Date(9999, 6, 1, 0, 0, 0, 0, time.UTC), files.ReportPassed))}, now)
	if r.Restore == nil {
		t.Error("the report does not count")
	}
	for _, f := range r.Findings {
		if f.Kind == KindDrill {
			t.Errorf("%v", qvNames(r))
		}
	}
	// a due date within the years that a clock can be judged in is reached: 9999-06-15 is 13 months after 9998-05-15
	rep := time.Date(9998, 5, 15, 10, 0, 0, 0, time.UTC)
	due := qvAddMonths(rep, 13)
	if due.Year() != 9999 || due.Month() != time.June {
		t.Fatalf("%s", due)
	}
	s = qvState(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
	s.AdoptedAt = time.Date(9990, 1, 1, 0, 0, 0, 0, time.UTC)
	r = qvJudge(t, Input{State: s, Reports: qvListing(qvReport(rep, files.ReportPassed))}, due.Add(time.Second))
	if !strings.Contains(strings.Join(qvNames(r), "|"), "notice drill restore-check-old") {
		t.Errorf("%v", qvNames(r))
	}
}
