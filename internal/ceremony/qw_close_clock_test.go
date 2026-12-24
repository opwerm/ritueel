package ceremony_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// close refuses a clock before the ceremony that it closes, as apply refuses a clock behind the ceremony time of its plan: no tolerance, before the
// confirmation, nothing written. The time of the ceremony is the later of the ceremony time that its plan states and the time that its attempt states.

const qwClockWords = "the clock of this machine is before the ceremony it closes; set the clock; nothing was written"

func TestQwCloseRefusesAClockBeforeTheCeremonyAndAcceptsTheTimeOfTheCeremonyItself(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	probe := qwNewWorld(t, s.tree)
	attempt, err := files.ReadAttempt(qwRead(t, qwFile(probe, s.name, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := files.ReadPlan(qwRead(t, qwFile(probe, s.name, "plan.json")))
	if err != nil {
		t.Fatal(err)
	}
	started, err := time.Parse(time.RFC3339, attempt.StartedAt)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := time.Parse(time.RFC3339, plan.CeremonyTime)
	if err != nil || !planned.Before(started) {
		t.Fatalf("the plan is at %s and the attempt at %s: the test wants the plan first", plan.CeremonyTime, attempt.StartedAt)
	}
	cases := []struct {
		what string
		now  time.Time
		ok   bool
	}{
		{"a second before the attempt", started.Add(-time.Second), false},
		{"a nanosecond before the attempt", started.Add(-time.Nanosecond), false},
		{"at the time of the attempt", started, true},
		{"a second after the attempt", started.Add(time.Second), true},
		// between the two times: the later one counts, so the time of the plan alone is not enough
		{"after the plan and before the attempt", planned.Add(5 * time.Minute), false},
		{"at the time of the plan", planned, false},
		{"a day before the plan", planned.Add(-24 * time.Hour), false},
		{"the year 1969", time.Date(1969, 7, 20, 20, 17, 0, 0, time.UTC), false},
		{"the year 1", time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC), false},
		{"a zone that shows an earlier hour for the same instant, still before", started.Add(-time.Second).In(time.FixedZone("x", 5*3600)), false},
		{"a zone that shows a later hour for an instant before", started.Add(-time.Hour).In(time.FixedZone("x", 14*3600)), false},
		{"the same instant as the attempt in another zone", started.In(time.FixedZone("x", -9*3600)), true},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			before := w.list()
			// no confirmation is given: a refusal of the clock comes before the question
			res := qwCLI(t, qwCall{now: c.now}, "--dir", w.bundle(), "--output", "json", "close", s.name, "--reason", "the test")
			o := qwDecode(t, res.stdout)
			if c.ok {
				if res.code != cli.ExitNotConfirmed {
					t.Fatalf("the clock is not behind, and the question is asked: (%d) %s", res.code, res.stderr)
				}
				qwSame(t, "not confirmed", before, w.list())
				// and with the confirmation the close goes through, and the record says the time of the close
				res = qwCLI(t, qwCall{now: c.now}, "--dir", w.bundle(), "close", s.name, "--reason", "the test", "--confirm", s.plan)
				if res.code != cli.ExitOK {
					t.Fatalf("(%d) %s", res.code, res.stderr)
				}
				rec, err := files.ReadRecord(qwRead(t, qwFile(w, qwClosings(t, w.bundle())[0], "record.json")))
				if err != nil {
					t.Fatal(err)
				}
				if want := c.now.UTC().Format(time.RFC3339); rec.FinishedAt != want || rec.Confirmation.At != want {
					t.Errorf("the record says %s and %s, the clock said %s", rec.FinishedAt, rec.Confirmation.At, want)
				}
				return
			}
			if res.code != cli.ExitRefused || fmt.Sprint(o["reasons"]) != "[clock-behind]" || !strings.Contains(res.stderr, qwClockWords) {
				t.Errorf("(%d) %v %s", res.code, o["reasons"], res.stderr)
			}
			if strings.Contains(res.stderr, "type the first") || strings.Contains(res.stderr, "not confirmed") {
				t.Errorf("the question was asked: %s", res.stderr)
			}
			if strings.Count(res.stderr, "nothing was written") != 1 {
				t.Errorf("nothing was written is said %d times: %s", strings.Count(res.stderr, "nothing was written"), res.stderr)
			}
			qwSame(t, "a clock that is behind", before, w.list())
			// and a wrong confirmation does not change the answer
			if bad := qwCLI(t, qwCall{now: c.now}, "--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", strings.Repeat("0", 64)); bad.code != cli.ExitRefused {
				t.Errorf("a wrong digest and a clock that is behind: (%d) %s", bad.code, bad.stderr)
			}
			qwSame(t, "a clock that is behind, a wrong digest", before, w.list())
		})
	}
}

// The later of the two times counts, and a time that is not stated is not judged: both files are unsigned, so what they do not say cannot be held to.
func TestQwCloseJudgesTheLaterOfTheTwoTimesAndNoTimeThatIsNotStated(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	probe := qwNewWorld(t, s.tree)
	attempt, err := files.ReadAttempt(qwRead(t, qwFile(probe, s.name, "attempt.json")))
	if err != nil {
		t.Fatal(err)
	}
	started, _ := time.Parse(time.RFC3339, attempt.StartedAt)
	later := started.Add(2 * time.Hour)
	earlier := started.Add(-2 * time.Hour)
	text := func(at time.Time) string { return at.UTC().Format(time.RFC3339) }
	cases := []struct {
		what string
		edit func(p *files.Plan, a *files.Attempt)
		// now and whether the close goes through
		now time.Time
		ok  bool
	}{
		{"the plan is later than the attempt: before the plan", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt = text(later), text(later) }, later.Add(-time.Second), false},
		{"the plan is later than the attempt: at the plan", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt = text(later), text(later) }, later, true},
		{"the plan is earlier than the attempt: between them", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt = text(earlier), text(earlier) }, started.Add(-time.Hour), false},
		{"the plan is earlier than the attempt: at the attempt", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt = text(earlier), text(earlier) }, started, true},
		{"the attempt states no time: the plan is judged", func(p *files.Plan, a *files.Attempt) { a.StartedAt = "" }, time.Date(2026, 11, 26, 11, 59, 59, 0, time.UTC), false},
		{"the attempt states no time: at the plan", func(p *files.Plan, a *files.Attempt) { a.StartedAt = "" }, time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true},
		{"the plan states no time: the attempt is judged", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt = "", "" }, started.Add(-time.Second), false},
		{"the plan states no time: at the attempt", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt = "", "" }, started, true},
		{"neither states a time: no clock is judged (year 1969)", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt, a.StartedAt = "", "", "" }, time.Date(1969, 7, 20, 20, 17, 0, 0, time.UTC), true},
		{"neither states a time: no clock is judged (year 1)", func(p *files.Plan, a *files.Attempt) { p.CeremonyTime, p.MadeAt, a.StartedAt = "", "", "" }, time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC), true},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			plan := qwRewrite(t, w, s.name, c.edit)
			before := w.list()
			res := qwCLI(t, qwCall{now: c.now}, "--dir", w.bundle(), "--output", "json", "close", s.name, "--reason", "the test", "--confirm", plan)
			o := qwDecode(t, res.stdout)
			if c.ok {
				if res.code != cli.ExitOK {
					t.Fatalf("(%d) %v %s", res.code, o["reasons"], res.stderr)
				}
				return
			}
			if res.code != cli.ExitRefused || fmt.Sprint(o["reasons"]) != "[clock-behind]" || !strings.Contains(res.stderr, qwClockWords) {
				t.Errorf("(%d) %v %s", res.code, o["reasons"], res.stderr)
			}
			qwSame(t, "a clock that is behind", before, w.list())
		})
	}
}
