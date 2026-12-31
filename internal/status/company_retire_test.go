//go:build linux

package status_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/status"
)

// coOver is the time at which the day of A is over in the bundles of this file.
var coOver = time.Date(2027, 12, 2, 0, 0, 0, 0, time.UTC)

const coReplaces = `, replaces: A, overlap_until: "2027-12-01"`

// What depends on the old key alone is told by its name, as a notice until the day and as an alert after it. Once another
// key signed for the same service it is gone, and the end can come.
func TestWhatStillNeedsAnOldRootKeyIsTold(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	req := requesttest.New(t, "mesh", "mesh.example.org")
	path, data := req.Delegation("x509", "mesh.example.org")
	b.Files[path] = data
	b.Files["want/roots/x509.yaml"] = []byte("version: 1\nkind: x509\ntest: true\n")
	b.Renew("A", companytest.Renewal{After: 30 * 24 * time.Hour, Request: req, Names: []string{"mesh.example.org"}})
	b.Add("C", "B", companytest.Addition{Replaces: "A", Until: "2027-12-01"})
	coWants(t, b, coReplaces)
	names := []string{status.NameRootOverlap, status.NameStillNeeded}

	r := coRun(t, b.Dir, coOver.Add(-time.Second))
	if got := coFound(r, names...); !slices.Equal(got, []string{"notice root-overlap root-overlap A roots/A", "notice root-overlap still-needed A delegations/mesh"}) {
		t.Errorf("before: %q, %+v", got, r.Company.Ends)
	}
	r = coRun(t, b.Dir, coOver)
	if got := coFound(r, names...); !slices.Equal(got, []string{"alert root-overlap root-overlap A roots/A", "alert root-overlap still-needed A delegations/mesh"}) {
		t.Errorf("after: %q", got)
	}
	// a delegation that cannot be read holds the key too, and the day is told all the same
	b.Files["want/delegations/other.yaml"] = []byte("{")
	b.Write()
	r = coRun(t, b.Dir, coOver)
	if got := coFound(r, names...); !slices.Equal(got, []string{"alert root-overlap root-overlap A roots/A", "alert root-overlap still-needed A"}) {
		t.Errorf("unread: %q", got)
	}
	delete(b.Files, "want/delegations/other.yaml")
	// the person takes the service out: its certificate holds the key until it ends, and then nothing does
	delete(b.Files, path)
	b.Write()
	for at, want := range map[time.Time]bool{coOver: true, coOver.AddDate(1, 0, 0): false} {
		if got := coFound(coRun(t, b.Dir, at), status.NameStillNeeded); (got != nil) != want {
			t.Errorf("no service, on %s: %q", at, got)
		}
	}
}

// When the entry of the new key does not say any more what its ceremony recorded, the day that was recorded is told, with what
// is wrong, before the day and after it.
func TestAReplacesThatWasTakenAwayHoldsTheEnd(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{Replaces: "A", Until: "2027-12-01"})
	for at, want := range map[time.Time]string{coOver.Add(-time.Second): "notice", coOver: "alert"} {
		coWants(t, b, "")
		r := coRun(t, b.Dir, at)
		if got := coFound(r, status.NameRootOverlap); !slices.Equal(got, []string{want + " root-overlap root-overlap A roots/A"}) {
			t.Errorf("on %s: %q", at, got)
		}
		if e := r.Company.Ends; len(e) != 1 || e[0].Day.Format(time.DateOnly) != "2027-12-01" || len(e[0].Obstacles) != 1 || e[0].Obstacles[0].Code != keyend.TargetRequired ||
			!strings.Contains(e[0].Obstacles[0].Why, "Root key C was made to replace A until 2027-12-01, and its entry in ritueel.yaml does not say so any more.") {
			t.Errorf("on %s: %+v", at, e)
		}
	}
}

// After the end nothing is told of the old key, whether its entry stands in ritueel.yaml still or not: it is no key to make
// and none that is missing.
func TestAnEndedRootKeyIsNeitherMissingNorToMake(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	added, err := time.Parse("20060102T150405Z-apply", b.Add("C", "A", companytest.Addition{Replaces: "A", Until: "2027-12-01"}).Folder)
	if err != nil {
		t.Fatal(err)
	}
	b.Retire("A", companytest.Retirement{ReplacedBy: "C", Until: coOver.AddDate(0, 0, -1), After: coOver.Add(time.Hour).Sub(added)})
	coWants(t, b, coReplaces)
	r := coRun(t, b.Dir, coOver.AddDate(0, 2, 0))
	if r.Company == nil {
		t.Fatalf("the company is not read: %+v", r.Findings)
	}
	if got := coFound(r, status.NameRootOverlap, status.NameStillNeeded, status.NameRootSet); got != nil {
		t.Errorf("%q", got)
	}
	for _, i := range r.Info {
		if i.Code == status.InfoRootKeyNotMade {
			t.Errorf("%+v is told as a key to make", i)
		}
	}
	if s := r.Company.State; len(s.Keys) != 2 || len(s.Revoked) != 0 || len(s.Retired) != 1 || s.Retired[0].Label != "A" || s.Retired[0].ReplacedBy != "C" {
		t.Errorf("%+v", s)
	}

	// a revocation after it makes the set short, and is told
	b.Revoke("B", files.ReasonCompromised)
	if got := coFound(coRun(t, b.Dir, coOver.AddDate(1, 0, 0)), status.NameRootSet); !slices.Equal(got, []string{"alert root-set root-set B roots/B"}) {
		t.Errorf("a revocation: %q", got)
	}
}

// A set that the holder made smaller is not short, also when a key was revoked before that.
func TestASmallerSetIsNotAShortOne(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{})
	b.Revoke("A", files.ReasonCompromised)
	b.Retire("B", companytest.Retirement{})
	r := coRun(t, b.Dir, companytest.Born.AddDate(1, 6, 0))
	if r.Company == nil || len(r.Company.State.Keys) != 1 || len(r.Company.State.Retired) != 1 {
		t.Fatalf("%+v, %q", r.Company, coFound(r))
	}
	if got := coFound(r, status.NameRootSet); got != nil {
		t.Errorf("%q", got)
	}
}
