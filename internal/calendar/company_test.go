package calendar_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/calendar"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

func TestTheCRLsAndTheIntermediatesHaveTheirDates(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	r := requesttest.New(t, "mesh", "mesh.example.org")
	path, data := r.Delegation("x509", "mesh.example.org")
	b.Files[path] = data
	b.Renew("A", companytest.Renewal{Request: r, Names: []string{"mesh.example.org"}})
	// the other key renews later, so that the root list ends on another day than the intermediate
	b.Renew("B", companytest.Renewal{After: 300 * 24 * time.Hour})
	b.Write()
	now := companytest.Born.Add(640 * 24 * time.Hour)
	res := state(t, b.Dir, now)
	crl := res.Company.State.Keys[0].CRLEnd
	if crl.IsZero() || len(res.Company.Intermediates) != 1 {
		t.Fatalf("CRL ends %s, %d intermediates", crl, len(res.Company.Intermediates))
	}
	mesh := res.Company.Intermediates[0].End
	read := func() []string {
		t.Helper()
		dates, unread, err := calendar.Read(context.Background(), []string{b.Dir}, now)
		if err != nil || len(unread) != 0 {
			t.Fatalf("Read: %v, not read %+v", err, unread)
		}
		return days(t, dates)
	}
	got := read()
	day := func(at time.Time) string { return at.UTC().Format(time.DateOnly) }
	wanted := []string{"end " + day(crl), "renewal " + day(ceremony.RenewalFrom(crl)),
		"end " + day(mesh), "renewal " + day(ceremony.RenewalFrom(mesh))}
	for _, w := range wanted {
		// the day of the renewal of the root can be one of them, and says then by when the machines need the files
		if !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, w) }) {
			t.Errorf("no %q in %q", w, got)
		}
	}
	// the file says each as a whole day under the one title, with the identifiers of every date of its kind
	dates, _, err := calendar.Read(context.Background(), []string{b.Dir}, now)
	if err != nil {
		t.Fatal(err)
	}
	file, err := calendar.File(now, dates)
	if err != nil {
		t.Fatal(err)
	}
	text := string(file)
	for _, w := range []string{"DTSTART;VALUE=DATE:" + crl.UTC().Format("20060102"), "DTSTART;VALUE=DATE:" + mesh.UTC().Format("20060102"),
		"UID:end-1@calendar.ritueel.id", "UID:renewal-1@calendar.ritueel.id"} {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in the file:\n%s", w, text)
		}
	}
	if strings.Contains(text, "mesh") {
		t.Error("the file names the service")
	}

	// a service that is not wanted any more has no date
	delete(b.Files, "want/delegations/mesh.yaml")
	b.Write()
	if got := read(); slices.Contains(got, "end "+day(mesh)) {
		t.Errorf("the date of an intermediate that is not wanted: %q", got)
	}
}
