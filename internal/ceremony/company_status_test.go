//go:build linux

package ceremony_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/status"
)

// The status of a company's bundle around the ceremonies that apply runs on simulated cards: before the birth, after a
// stopped birth, and over an open and a closed renewal.

func csRun(t *testing.T, dir string, now time.Time) (*status.Result, []string, []string) {
	t.Helper()
	r, err := status.Run(context.Background(), pfOpen(t, dir), now)
	if err != nil {
		t.Fatal(err)
	}
	var codes, found []string
	for _, i := range r.Info {
		codes = append(codes, i.Code)
	}
	for _, f := range r.Findings {
		found = append(found, string(f.Level)+" "+f.Kind+" "+f.Name)
	}
	return r, codes, found
}

func TestCsBeforeTheBirthOfACompany(t *testing.T) {
	w := crunNew(t, ckOptions{both: true})
	r, codes, found := csRun(t, w.dir, aoClock)
	if r.Company == nil || r.Company.State.Made || len(found) != 0 || !slices.Equal(codes, []string{status.InfoCompanyRootNotMade}) {
		t.Errorf("%+v %q %q", r.Company, codes, found)
	}
}

func TestCsAfterAStoppedBirthOfACompany(t *testing.T) {
	w := crunClosed(t)
	r, codes, found := csRun(t, w.dir, aoClock.Add(time.Hour))
	if r.Company == nil || r.Company.State.Made || len(found) != 0 || len(r.Closed) != 1 || r.Company.State.HalfBorn == 0 ||
		!slices.Equal(codes, []string{status.InfoCompanyRootNotMade, status.InfoCompanyHalfBorn}) {
		t.Errorf("%+v %q %q %v", r.Company, codes, found, r.Closed)
	}
}

func TestCsAnOpenAndAClosedRenewalOfACompany(t *testing.T) {
	w := cwBorn(t)
	now := w.born.AddDate(0, 10, 0)
	// the second touch is missed, after the attempt is written
	w.noTouch = 2
	_, err := w.renew(now, "", "")
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || !stop.Attempt {
		t.Fatalf("%v", err)
	}
	r, _, found := csRun(t, w.dir, now.Add(time.Minute))
	if r.Company == nil || !r.Company.State.Made || !r.Company.Open || !slices.Equal(found, []string{"critical attempt " + stop.Ceremony}) {
		t.Fatalf("open: %+v %q", r.Company, found)
	}
	if c := r.Company.State; c.Sequence != 1 || c.Year != "A" {
		t.Errorf("open: %+v", c)
	}

	digest := w.attemptPlan(stop.Ceremony)
	writer, err := fsx.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: writer, Env: ceremony.Env{Now: cwEnv(now.Add(2 * time.Minute)).Now, Out: ceremony.NewConsole(&w.console, io.Discard)},
		Ceremony: stop.Ceremony, Reason: "nobody touched", Confirm: ceremony.Confirm{Flag: true, Digest: digest},
	})
	_ = writer.Close()
	if err != nil {
		t.Fatal(err)
	}
	r, codes, found := csRun(t, w.dir, now.Add(3*time.Minute))
	if r.Company == nil || r.Company.Open || len(found) != 0 || len(r.Closed) != 1 || r.Closed[0].Reason != "nobody touched" ||
		!slices.Equal(codes, []string{status.InfoRenewalDue}) {
		t.Errorf("closed: %+v %q %q %v", r.Company, codes, found, r.Closed)
	}

	w.noTouch = 0
	w.cards["101"].Touch()
	if _, err := w.renew(now.Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	r, codes, found = csRun(t, w.dir, now.Add(2*time.Hour))
	if r.Company == nil || len(codes) != 0 || len(found) != 0 || r.Company.State.Sequence != 3 && r.Company.State.Sequence != 2 || r.Company.State.Year != "B" {
		t.Errorf("renewed: %+v %q %q", r.Company.State, codes, found)
	}
}
