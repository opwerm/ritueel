package status

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/drills"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
)

// The judgement of a personal bundle at every edge of a date, with a clock that the test gives. No test reads the machine's clock.

var (
	now   = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	fp    = strings.Repeat("a", 40)
	last  = strings.Repeat("b", 64)
	other = strings.Repeat("c", 40)
)

// stateEnding is a verified state of a key that ends at end, adopted a month ago, with a history of two records.
func stateEnding(end time.Time) *personalstate.State {
	return &personalstate.State{
		Records: 2, Last: last, Chain: []string{strings.Repeat("d", 64), last}, Label: "A", Fingerprint: fp,
		Created: now.AddDate(-1, 0, 0), End: end, HasEnd: true, UserIDs: []string{"Quokka Tester <quokka@example.org>"},
		AdoptedAt: now.AddDate(0, -1, 0),
	}
}

func judge(t *testing.T, in Input, at time.Time) *Result {
	t.Helper()
	r, err := Judge(in, at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func names(r *Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, string(f.Level)+" "+f.Kind+" "+f.Name)
	}
	return out
}

func codes(r *Result) []string {
	var out []string
	for _, i := range r.Info {
		out = append(out, i.Code)
	}
	return out
}

func eq(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// A report of the restore check that finished at the time, for the key of the tests, with the digest that the chain has.
func report(at time.Time, outcome string) *files.RestoreReport {
	return &files.RestoreReport{FinishedAt: at.UTC().Format(time.RFC3339), Fingerprint: fp, LastRecordSHA256: last, Outcome: outcome}
}

func listing(reports ...*files.RestoreReport) *drills.Listing {
	l := &drills.Listing{}
	for _, r := range reports {
		l.Entries = append(l.Entries, drills.Entry{Report: r})
	}
	return l
}

// A key far from its end, a counted report, and no attempt: nothing is due, and the one line of what is not built is information.
func TestACleanBundleHasNoFinding(t *testing.T) {
	r := judge(t, Input{State: stateEnding(now.AddDate(3, 0, 0)), Reports: listing(report(now.AddDate(0, -2, 0), files.ReportPassed))}, now)
	eq(t, "findings", names(r))
	eq(t, "information", codes(r))
	if r.Highest() != "" || r.Key == nil || r.Key.Label != "A" || r.Key.Fingerprint != fp || r.History == nil || r.History.Records != 2 || r.History.EndEight != "bbbbbbbb" || r.Restore == nil {
		t.Errorf("%+v %+v", r, r.Key)
	}
	if got := r.Key.UserIDs; len(got) != 1 {
		t.Errorf("the user IDs: %q", got)
	}
}

// The end of the key: notice within 6 calendar months, alert within 3, critical within 30 days and past (record 0007, rule 18). The edges
// are inclusive, and a month is a calendar month.
func TestTheEndOfTheKeyAtEveryEdge(t *testing.T) {
	sec := time.Second
	for name, c := range map[string]struct {
		now    time.Time
		end    time.Time
		want   string
		expiry string
		days   int
	}{
		"far":                      {now, now.AddDate(0, 6, 0).Add(sec), "", "", 0},
		"six months to the second": {now, now.AddDate(0, 6, 0), "notice root key-ends", "2027-05-20T10:00:00Z", 181},
		"just inside three months": {now, now.AddDate(0, 3, 0).Add(sec), "notice root key-ends", "", 92},
		"three months":             {now, now.AddDate(0, 3, 0), "alert root key-ends", "2027-02-20T10:00:00Z", 92},
		"just inside 30 days":      {now, now.Add(30*24*time.Hour + sec), "alert root key-ends", "", 30},
		"30 days":                  {now, now.Add(30 * 24 * time.Hour), "critical root key-ends", "2026-12-20T10:00:00Z", 30},
		"tomorrow":                 {now, now.Add(24 * time.Hour), "critical root key-ends", "", 1},
		"this second":              {now, now, "critical root key-ended", "2026-11-20T10:00:00Z", 0},
		"a second ago":             {now, now.Add(-sec), "critical root key-ended", "", -1},
		"a week ago":               {now, now.Add(-7 * 24 * time.Hour), "critical root key-ended", "", -7},
		// the month of the end of a month: three months after 31 August is 30 November
		"month end, at the edge":     {time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC), "alert root key-ends", "", 91},
		"month end, a second beyond": {time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 10, 0, 1, 0, time.UTC), "notice root key-ends", "", 91},
		"a leap day":                 {time.Date(2027, 11, 29, 10, 0, 0, 0, time.UTC), time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC), "alert root key-ends", "", 92},
	} {
		t.Run(name, func(t *testing.T) {
			s := stateEnding(c.end)
			s.AdoptedAt = c.now.AddDate(0, -1, 0)
			r := judge(t, Input{State: s, Reports: listing(report(c.now.AddDate(0, -1, 0), files.ReportPassed))}, c.now)
			if c.want == "" {
				eq(t, "findings", names(r))
				return
			}
			eq(t, "findings", names(r), c.want)
			f := r.Findings[0]
			if f.DaysLeft == nil || *f.DaysLeft != c.days || (c.expiry != "" && f.ExpiresAt != c.expiry) || f.ExpiresAt == "" {
				t.Errorf("%+v days %v", f, f.DaysLeft)
			}
		})
	}
}

func TestACertificateWithNoEndOrRevokedIsCritical(t *testing.T) {
	s := stateEnding(time.Time{})
	s.HasEnd = false
	r := judge(t, Input{State: s, Reports: listing(report(now, files.ReportPassed))}, now)
	eq(t, "no end", names(r), "critical root key-has-no-end")
	if f := r.Findings[0]; f.ExpiresAt != "" || f.DaysLeft != nil {
		t.Errorf("a date for a key with no end: %+v", f)
	}
	s = stateEnding(now.AddDate(3, 0, 0))
	s.Revoked = true
	eq(t, "revoked", names(judge(t, Input{State: s, Reports: listing(report(now, files.ReportPassed))}, now)), "critical root key-revoked")
}

func TestEachOpenAttemptIsCriticalAndItsNameIsEscaped(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	s.Unfinished, s.AttemptOpen = []string{"20261122T000000Z-apply", "20261121T000000Z-apply", "x\x1b[31m\u202e"}, true
	r := judge(t, Input{State: s, Reports: listing(report(now, files.ReportPassed))}, now)
	eq(t, "findings", names(r), "critical attempt 20261121T000000Z-apply", "critical attempt 20261122T000000Z-apply", "critical attempt x\\u001b[31m\\u202e")
	for _, f := range r.Findings {
		for _, c := range f.Name {
			if c < 0x20 || c > 0x7e {
				t.Errorf("a character beyond printable ASCII in %q", f.Name)
			}
		}
	}
}

func TestTheHighestFindingIsFirst(t *testing.T) {
	s := stateEnding(now.AddDate(0, 5, 0)) // a notice
	s.Unfinished = []string{"a"}           // critical
	r := judge(t, Input{State: s, Reports: listing(report(now.AddDate(-2, 0, 0), files.ReportPassed))}, now)
	eq(t, "findings", names(r), "critical attempt a", "notice root key-ends", "notice drill restore-check-old")
	if r.Highest() != Critical {
		t.Error(r.Highest())
	}
}

// A history that does not hold is critical by the code of each failing finding, and nothing of the key is a fact then; the open attempts
// still count.
func TestAHistoryThatDoesNotHoldShowsNoFactOfTheKey(t *testing.T) {
	rep := &history.Report{Findings: []history.Finding{{Code: history.FileDigest, Path: "x"}, {Code: history.ChainBroken, Path: "y"}, {Code: history.UnexpectedFile, Path: "z"}}}
	r := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageHistory, Reason: "not clean", Report: rep,
		Unverified: personalstate.Unverified{Unfinished: []string{"20261121T000000Z-apply"}, Fingerprint: fp, Label: "A", Records: 4, Last: last}}, Reports: listing(report(now, files.ReportPassed))}, now)
	eq(t, "findings", names(r), "critical history file-digest", "critical history chain-broken", "critical attempt 20261121T000000Z-apply")
	if r.Key != nil || r.History != nil || r.Restore != nil {
		t.Errorf("a fact of an unverified state: %+v", r)
	}
	// the order of the records cannot be settled: the report is clean
	order := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageHistory, Report: &history.Report{}}}, now)
	eq(t, "order", names(order), "critical history order-unsettled")
}

func TestFilesThatDisagreeWithTheRecordAreCriticalAndShowNoKey(t *testing.T) {
	r := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageFiles, Unverified: personalstate.Unverified{Records: 1, Last: last, Fingerprint: fp, Label: "A"}}}, now)
	eq(t, "findings", names(r), "critical root key-state-not-verified")
	if r.Key != nil || r.History == nil || r.History.Records != 1 {
		t.Errorf("%+v", r)
	}
}

func TestABundleWithNoAdoptionIsInformationAndAnOpenAttemptStillCounts(t *testing.T) {
	r := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageApplicable,
		Unverified: personalstate.Unverified{Unfinished: []string{"20261121T000000Z-apply"}}}}, now)
	eq(t, "findings", names(r), "critical attempt 20261121T000000Z-apply")
	eq(t, "information", codes(r), InfoNoAdoption)
	if r.History == nil || r.History.Records != 0 || r.History.EndEight != "" {
		t.Errorf("%+v", r.History)
	}
}

func TestNothingToJudgeIsAnErrorAndNotAJudgement(t *testing.T) {
	if _, err := Judge(Input{}, now); err == nil {
		t.Error("an input with no state and no error is judged")
	}
}

// Which reports count: valid, passed, this key, a record of this chain, not finished after the clock.
func TestWhichReportsCount(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	counted := func(r *files.RestoreReport) bool {
		res := judge(t, Input{State: s, Reports: listing(r)}, now)
		return res.Restore != nil
	}
	if !counted(report(now.AddDate(0, -2, 0), files.ReportPassed)) {
		t.Fatal("a good report does not count")
	}
	wrongKey := report(now.AddDate(0, -2, 0), files.ReportPassed)
	wrongKey.Fingerprint = other
	noKey := report(now.AddDate(0, -2, 0), files.ReportPassed)
	noKey.Fingerprint, noKey.LastRecordSHA256 = "", ""
	otherChain := report(now.AddDate(0, -2, 0), files.ReportPassed)
	otherChain.LastRecordSHA256 = strings.Repeat("e", 64)
	for name, r := range map[string]*files.RestoreReport{
		"the outcome failed":        report(now.AddDate(0, -2, 0), files.ReportFailed),
		"the outcome incomplete":    report(now.AddDate(0, -2, 0), files.ReportIncomplete),
		"another key":               wrongKey,
		"neither value":             noKey,
		"a digest of another chain": otherChain,
		"finished after the clock":  report(now.Add(time.Second), files.ReportPassed),
		"an unreadable time":        {FinishedAt: "x", Fingerprint: fp, LastRecordSHA256: last, Outcome: files.ReportPassed},
	} {
		if counted(r) {
			t.Errorf("%s: counts", name)
		}
	}
	if !counted(report(now, files.ReportPassed)) {
		t.Error("a report that finished at the clock does not count")
	}
	// a file that is not valid does not count
	res := judge(t, Input{State: s, Reports: &drills.Listing{Entries: []drills.Entry{{Name: "x", Invalid: drills.InvalidForm}}}}, now)
	if res.Restore != nil {
		t.Error("an invalid file counts")
	}
}

// 13 calendar months for the newest report that counts, and for the first one after the adoption.
func TestTheRestoreCheckIsDueAfterThirteenCalendarMonths(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	edge := now.AddDate(0, -13, 0)
	res := judge(t, Input{State: s, Reports: listing(report(edge, files.ReportPassed))}, now)
	eq(t, "to the second", names(res))
	res = judge(t, Input{State: s, Reports: listing(report(edge.Add(-time.Second), files.ReportPassed))}, now)
	eq(t, "a second beyond", names(res), "notice drill restore-check-old")
	if f := res.Findings[0]; f.ExpiresAt != "2026-11-20T09:59:59Z" || f.DaysLeft == nil || *f.DaysLeft != -1 {
		t.Errorf("%+v %v", f, f.DaysLeft)
	}
	// the newest that counts decides, not the oldest
	res = judge(t, Input{State: s, Reports: listing(report(edge.Add(-time.Hour), files.ReportPassed), report(now.AddDate(0, -1, 0), files.ReportPassed))}, now)
	eq(t, "newest counts", names(res))
	// no report: information until the clock is after the date 13 months after the adoption, then a notice
	s.AdoptedAt = now.AddDate(0, -13, 0).Add(time.Second)
	res = judge(t, Input{State: s}, now)
	eq(t, "not yet", names(res))
	eq(t, "not yet, information", codes(res), InfoNoRestoreCheck)
	s.AdoptedAt = now.AddDate(0, -13, 0)
	res = judge(t, Input{State: s}, now)
	eq(t, "at the date", names(res))
	eq(t, "at the date, information", codes(res), InfoNoRestoreCheck)
	s.AdoptedAt = now.AddDate(0, -13, 0).Add(-time.Second)
	res = judge(t, Input{State: s}, now)
	eq(t, "due", names(res), "notice drill restore-check-missing")
	eq(t, "due, information", codes(res))
	// a report that does not count is no report
	res = judge(t, Input{State: s, Reports: listing(report(now.AddDate(0, -1, 0), files.ReportFailed))}, now)
	eq(t, "failed only", names(res), "notice drill restore-check-missing", "notice drill last-restore-check-not-passed")
}

// The date is 13 calendar months AFTER the report, whatever the length of the months: a report of 31 January 2027 is due on 29 February 2028,
// the date that the finding prints, and it is old the second after. (Counting 13 months back from the clock clamps at a month end and
// said it later.) The same date serves a bundle with no report, from the adoption.
func TestTheRestoreDueDateIsCountedForwardAtTheEndOfAMonth(t *testing.T) {
	s := stateEnding(now.AddDate(30, 0, 0))
	at := time.Date(2027, 1, 31, 10, 0, 0, 0, time.UTC)
	due := time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC)
	for name, clock := range map[string]time.Time{"at the date": due, "a day before": due.Add(-24 * time.Hour)} {
		eq(t, name, names(judge(t, Input{State: s, Reports: listing(report(at, files.ReportPassed))}, clock)))
	}
	res := judge(t, Input{State: s, Reports: listing(report(at, files.ReportPassed))}, due.Add(time.Second))
	eq(t, "the second after", names(res), "notice drill restore-check-old")
	if f := res.Findings[0]; f.ExpiresAt != "2028-02-29T10:00:00Z" || f.DaysLeft == nil || *f.DaysLeft != -1 {
		t.Errorf("%+v %v", f, f.DaysLeft)
	}
	// the same date, from the adoption
	s.AdoptedAt = at
	eq(t, "adopted, at the date", names(judge(t, Input{State: s}, due)))
	res = judge(t, Input{State: s}, due.Add(time.Second))
	eq(t, "adopted, the second after", names(res), "notice drill restore-check-missing")
	if f := res.Findings[0]; f.ExpiresAt != "2028-02-29T10:00:00Z" {
		t.Errorf("%+v", f)
	}
	// a date beyond the last year that a time holds is not reached by any clock
	late := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	s = stateEnding(time.Date(9999, 12, 1, 0, 0, 0, 0, time.UTC))
	eq(t, "the last year", names(judge(t, Input{State: s, Reports: listing(report(time.Date(9998, 12, 31, 23, 59, 59, 0, time.UTC), files.ReportPassed))}, late)))
}

// days_left is whole days, rounded down, for every date that a time holds: a duration saturates at about 292 years.
func TestDaysLeftIsRightForVeryDistantDates(t *testing.T) {
	for name, c := range map[string]struct {
		at, now time.Time
		want    int
	}{
		"the year 1500":           {time.Date(1501, 2, 1, 10, 0, 0, 0, time.UTC), now, -192045},
		"the year 9999":           {time.Date(9999, 12, 31, 10, 0, 0, 0, time.UTC), now, 2912119},
		"the same instant":        {now, now, 0},
		"a fraction behind":       {now, now.Add(500 * time.Millisecond), -1},
		"a fraction ahead":        {now.Add(500 * time.Millisecond), now, 0},
		"a day ahead less a tick": {now.Add(24*time.Hour - time.Nanosecond), now, 0},
		"a day behind":            {now, now.Add(24 * time.Hour), -1},
		"a day and a tick behind": {now, now.Add(24*time.Hour + time.Nanosecond), -2},
		"two days":                {now.Add(48 * time.Hour), now, 2},
	} {
		if got := daysUntil(c.now, c.at); got == nil || *got != c.want {
			t.Errorf("%s: %v, want %d", name, got, c.want)
		}
	}
	// through the judgement: a hand-made report of the year 1500
	s := stateEnding(now.AddDate(30, 0, 0))
	res := judge(t, Input{State: s, Reports: listing(report(time.Date(1500, 1, 1, 10, 0, 0, 0, time.UTC), files.ReportPassed))}, now)
	if f := res.Findings[0]; f.Name != NameDrillOld || f.DaysLeft == nil || *f.DaysLeft != -192045 || f.ExpiresAt != "1501-02-01T10:00:00Z" {
		t.Errorf("%+v %v", f, f.DaysLeft)
	}
}

// A report that does not count never hides anything: a passed report of another chain, newer than a failed one, leaves the failed one standing.
func TestAPassedReportThatDoesNotCountHidesNoFailure(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	good := report(now.AddDate(0, -3, 0), files.ReportPassed)
	failed := report(now.AddDate(0, -2, 0), files.ReportFailed)
	elsewhere := report(now.AddDate(0, -1, 0), files.ReportPassed)
	elsewhere.LastRecordSHA256 = strings.Repeat("e", 64)
	eq(t, "other chain", names(judge(t, Input{State: s, Reports: listing(good, failed, elsewhere)}, now)), "notice drill last-restore-check-not-passed")
	otherKey := report(now.AddDate(0, -1, 0), files.ReportPassed)
	otherKey.Fingerprint = other
	eq(t, "other key", names(judge(t, Input{State: s, Reports: listing(good, failed, otherKey)}, now)), "notice drill last-restore-check-not-passed")
	// a passed report that counts and is newer does hide it
	newer := report(now.AddDate(0, -1, 0), files.ReportPassed)
	eq(t, "newer that counts", names(judge(t, Input{State: s, Reports: listing(good, failed, newer)}, now)))
	// no report counts at all: the failure is a notice beside the missing check
	old := stateEnding(now.AddDate(3, 0, 0))
	old.AdoptedAt = now.AddDate(0, -14, 0)
	eq(t, "none counts", names(judge(t, Input{State: old, Reports: listing(failed, elsewhere)}, now)), "notice drill restore-check-missing", "notice drill last-restore-check-not-passed")
}

func TestAReportThatDidNotPassIsANoticeOnlyWhenItIsNewerThanTheOneThatCounts(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	good := report(now.AddDate(0, -2, 0), files.ReportPassed)
	eq(t, "newer", names(judge(t, Input{State: s, Reports: listing(report(now.AddDate(0, -1, 0), files.ReportIncomplete), good)}, now)), "notice drill last-restore-check-not-passed")
	eq(t, "older", names(judge(t, Input{State: s, Reports: listing(report(now.AddDate(0, -3, 0), files.ReportFailed), good)}, now)))
	eq(t, "at the same time", names(judge(t, Input{State: s, Reports: listing(report(now.AddDate(0, -2, 0), files.ReportFailed), good)}, now)))
	// a report of another key, or one dated after the clock, is not about this key now
	foreign := report(now.AddDate(0, -1, 0), files.ReportFailed)
	foreign.Fingerprint = other
	future := report(now.Add(time.Hour), files.ReportFailed)
	eq(t, "foreign and future", names(judge(t, Input{State: s, Reports: listing(foreign, future, good)}, now)))
}

// Files that are not valid reports are counted and never named.
func TestFilesThatAreNotReportsAreCountedAndNeverNamed(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	l := listing(report(now.AddDate(0, -1, 0), files.ReportPassed))
	l.Entries = append(l.Entries, drills.Entry{Name: "secret-name-restore.json", Invalid: drills.InvalidForm}, drills.Entry{Name: "x", Invalid: drills.InvalidTooLong})
	l.Other = []drills.Entry{{Name: "junk-restore.json", Invalid: drills.InvalidName}}
	l.OtherOmitted, l.Omitted = 5, 3
	r := judge(t, Input{State: s, Reports: l}, now)
	if len(r.Info) != 2 || r.Info[0].Code != InfoDrillsNotReports || r.Info[0].Count != 8 || r.Info[1].Code != InfoDrillsNotRead || r.Info[1].Count != 3 {
		t.Errorf("%+v", r.Info)
	}
	for _, i := range r.Info {
		if strings.Contains(i.Code, "secret") || strings.Contains(i.Code, "junk") {
			t.Errorf("a name in %+v", i)
		}
	}
}

func TestAClockOutsideTheYearsOfADateIsAnErrorAndNotAJudgement(t *testing.T) {
	if _, err := Judge(Input{State: stateEnding(now)}, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Error("year 10000")
	}
}

// A folder of reports that cannot be read does not hide the rest: a notice, and no judgement of the restore check, which is not known.
func TestAFolderOfReportsThatCannotBeReadIsANoticeAndHidesNothing(t *testing.T) {
	s := stateEnding(now.Add(-24 * time.Hour)) // the key ended yesterday
	s.Unfinished = []string{"a"}
	s.AdoptedAt = now.AddDate(-3, 0, 0) // so that a restore check has long been due
	r := judge(t, Input{State: s, ReportsUnreadable: true}, now)
	eq(t, "findings", names(r), "critical attempt a", "critical root key-ended", "notice drill drills-unreadable")
	eq(t, "information", codes(r))
	if r.Key == nil || r.Restore != nil {
		t.Errorf("%+v", r)
	}
	// with no verified state it is still said
	eq(t, "no state", names(judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageFiles}, ReportsUnreadable: true}, now)),
		"critical root key-state-not-verified", "notice drill drills-unreadable")
	// and the first restore check is neither "not yet" nor "missing"
	young := stateEnding(now.AddDate(3, 0, 0))
	eq(t, "young", codes(judge(t, Input{State: young, ReportsUnreadable: true}, now)))
}

// A completed ceremony that is not an adoption this status judges is a notice, and "no adoption yet" is for a chain with no completed apply.
func TestACompletedCeremonyThatIsNotJudgedIsNotNothingYet(t *testing.T) {
	none := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageApplicable, Unverified: personalstate.Unverified{Records: 0}}}, now)
	eq(t, "no apply", codes(none), InfoNoAdoption)
	eq(t, "no apply, findings", names(none))
	some := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageApplicable,
		Unverified: personalstate.Unverified{Records: 1, Last: last, CompletedApplies: 1, Unfinished: []string{"b"}}}}, now)
	eq(t, "another kind", names(some), "critical attempt b", "alert root key-not-judged")
	eq(t, "another kind, information", codes(some))
	if some.Key != nil || some.History == nil || some.History.Records != 1 {
		t.Errorf("%+v", some)
	}
}

// A clock before the adoption judges no date: no end, no restore check, but the facts, the attempts and what needs no date stay.
func TestAClockBeforeTheAdoptionJudgesNoDate(t *testing.T) {
	s := stateEnding(now.Add(-time.Hour)) // an end that the clock has passed, if it could be believed
	s.AdoptedAt = now.Add(ClockSkewTolerance + time.Second)
	s.Unfinished, s.Revoked = []string{"a"}, true
	r := judge(t, Input{State: s, ReportsUnreadable: true}, now)
	eq(t, "findings", names(r), "critical attempt a", "critical root clock-before-adoption", "critical root key-revoked", "notice drill drills-unreadable")
	eq(t, "information", codes(r))
	if r.Key == nil || r.History == nil || r.Restore != nil {
		t.Errorf("%+v", r)
	}
	// no end at all still says so, and no date is given for the restore check
	s = stateEnding(time.Time{})
	s.HasEnd, s.AdoptedAt = false, now.Add(ClockSkewTolerance+time.Second)
	r = judge(t, Input{State: s, Reports: listing(report(now.AddDate(0, -1, 0), files.ReportPassed))}, now)
	eq(t, "no end", names(r), "critical root clock-before-adoption", "critical root key-has-no-end")
	eq(t, "no end, information", codes(r))
	if r.Restore != nil {
		t.Error("a restore check is counted by a clock that cannot be believed")
	}
	// within the tolerance, a clock that ran a little fast is believed and the dates are judged as usual
	s = stateEnding(now.Add(-time.Hour))
	s.AdoptedAt = now.Add(ClockSkewTolerance)
	eq(t, "at the tolerance", names(judge(t, Input{State: s}, now)), "critical root key-ended")
	s.AdoptedAt = now.Add(ClockSkewTolerance + time.Nanosecond)
	eq(t, "a nanosecond beyond", names(judge(t, Input{State: s}, now)), "critical root clock-before-adoption")
	// at the second of the adoption the clock is believed
	s = stateEnding(now.AddDate(3, 0, 0))
	s.AdoptedAt = now
	r = judge(t, Input{State: s}, now)
	eq(t, "at the adoption", names(r))
	eq(t, "at the adoption, information", codes(r), InfoNoRestoreCheck)
}

// Closed attempts are facts, in the order of the history, and not findings.
func TestClosedAttemptsAreFactsAndNotFindings(t *testing.T) {
	s := stateEnding(now.AddDate(3, 0, 0))
	s.Closed = []personalstate.ClosedAttempt{{Ceremony: "20261101T000000Z-apply", Reason: "the stick was lost"}, {Ceremony: "20261102T000000Z-apply", Reason: "again"}}
	r := judge(t, Input{State: s, Reports: listing(report(now.AddDate(0, -1, 0), files.ReportPassed))}, now)
	eq(t, "findings", names(r))
	if len(r.Closed) != 2 || r.Closed[0].Reason != "the stick was lost" || r.Closed[1].Ceremony != "20261102T000000Z-apply" {
		t.Errorf("%+v", r.Closed)
	}
	// also when there is no adoption, which is what a first adoption that stopped and was closed leaves
	n := judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageApplicable, Unverified: personalstate.Unverified{Closed: s.Closed}}}, now)
	if len(n.Closed) != 2 {
		t.Errorf("%+v", n.Closed)
	}
}

// A bundle with no completed apply in which a root file or a trust set stands that no record lists is a critical finding of the kind history: it is not
// "nothing is due".
func TestAFileThatStandsAndNoRecordListsIsCritical(t *testing.T) {
	err := &personalstate.Error{Stage: personalstate.StageApplicable, Unverified: personalstate.Unverified{FilesStand: true}}
	r := judge(t, Input{Err: err}, now)
	eq(t, "findings", names(r), "critical history files-stand")
	eq(t, "information", codes(r), InfoNoAdoption)
	if r.Highest() != Critical {
		t.Errorf("highest %v", r.Highest())
	}
	// a bundle with nothing standing, and one that holds a completed ceremony, say what they said before
	eq(t, "nothing stands", names(judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageApplicable}}, now)))
	eq(t, "a completed ceremony", names(judge(t, Input{Err: &personalstate.Error{Stage: personalstate.StageApplicable, Unverified: personalstate.Unverified{CompletedApplies: 1, FilesStand: true}}}, now)), "alert root key-not-judged")
}
