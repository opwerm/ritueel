//go:build linux

package status_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/status"
	"ritueel.id/ritueel/internal/wanted"
)

// coWants writes a ritueel.yaml that the reader takes, with the keys A, B and C in root_keys and these members after the
// card of C.
func coWants(t *testing.T, b *companytest.Bundle, more string) {
	t.Helper()
	b.Files["ritueel.yaml"] = []byte(`version: 1
name: Example Co
release_address: release@example.com
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
root_keys:
  - {label: A, card: root-1}
  - {label: B, card: root-2}
  - {label: C, card: added-c` + more + `}
`)
	b.Write()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	if _, err := wanted.LoadSettings(fsys); err != nil {
		t.Fatal(err)
	}
}

// While two keys sign of which one replaces the other, status notes it until the day that the holder wrote is over, and
// warns after it. Once the old key signs no more there is nothing to say.
func TestACompanyWithARunningOverlap(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{Replaces: "A", Until: "2027-12-01"})
	keys := func(add string) { coWants(t, b, add) }
	day := time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC)
	overlap := func(now time.Time) []string { return coFound(coRun(t, b.Dir, now), status.NameRootOverlap) }

	keys(`, replaces: A, overlap_until: "2027-12-01"`)
	over := day.AddDate(0, 0, 1)
	r := coRun(t, b.Dir, over.Add(-time.Second))
	if got := coFound(r, status.NameRootOverlap); !slices.Equal(got, []string{"notice root-overlap root-overlap A roots/A"}) {
		t.Errorf("%v", got)
	}
	for _, f := range r.Findings {
		if f.Name == status.NameRootOverlap && (f.ExpiresAt != "2027-12-01T00:00:00Z" || *f.DaysLeft != 0) {
			t.Errorf("%+v", f)
		}
	}
	if o := r.Company.Ends; len(o) != 1 || o[0].Label != "A" || o[0].ReplacedBy != "C" || !o[0].Day.Equal(day) || o[0].Over || len(o[0].Obstacles) != 0 {
		t.Errorf("%+v", o)
	}
	if got := overlap(over); !slices.Equal(got, []string{"alert root-overlap root-overlap A roots/A"}) {
		t.Errorf("%v", got)
	}
	// the holder gives another day, and the wanted file is what counts
	keys(`, replaces: A, overlap_until: "2028-02-01"`)
	if got := overlap(over); !slices.Equal(got, []string{"notice root-overlap root-overlap A roots/A"}) {
		t.Errorf("%v", got)
	}
	// when the wanted file does not name the new key with its replaces any more, the day of its ceremony counts
	keys("")
	if got := overlap(over); !slices.Equal(got, []string{"alert root-overlap root-overlap A roots/A"}) {
		t.Errorf("%v", got)
	}
}

// A key that is wanted and not made yet overlaps with nothing.
func TestAWantedRootKeyIsNoOverlapYet(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	coWants(t, b, `, replaces: A, overlap_until: "2027-12-01"`)
	if r := coRun(t, b.Dir, companytest.Born.AddDate(0, 1, 0)); len(r.Findings) != 0 || r.Company.Ends != nil {
		t.Errorf("%v", coFound(r))
	}
}

// status says that a root key of ritueel.yaml is not made yet, so that nobody waits for a key that no ceremony has made. It
// says nothing of a key that is made, nor while an attempt is open: that is told, and apply plans nothing then.
func TestAWantedRootKeyIsNotMadeYet(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	coWants(t, b, "")
	now := companytest.Born.AddDate(0, 5, 0)
	waits := func() (out []string) {
		for _, i := range coRun(t, b.Dir, now).Info {
			if i.Code == status.InfoRootKeyNotMade {
				out = append(out, i.Object)
			}
		}
		return out
	}
	if got := waits(); !slices.Equal(got, []string{"roots/C"}) {
		t.Errorf("%q", got)
	}
	c := b.Add("C", "A", companytest.Addition{})
	if got := waits(); got != nil {
		t.Errorf("after the adding: %q", got)
	}
	b.Stop(c, func(string) bool { return false })
	if got := waits(); got != nil {
		t.Errorf("while the attempt is open: %q", got)
	}
}

// A root key that is added after a revocation makes the set whole again.
func TestAnAddedRootKeyEndsTheAlertOfARevocation(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Revoke("A", files.ReasonCompromised)
	now := companytest.Born.AddDate(0, 5, 0)
	if got := coFound(coRun(t, b.Dir, now), status.NameRootSet); len(got) != 1 {
		t.Fatalf("%v", got)
	}
	b.Add("C", "B", companytest.Addition{})
	if got := coFound(coRun(t, b.Dir, now), status.NameRootSet); got != nil {
		t.Errorf("%v", got)
	}
}

// The state says which key signs a CRL in the next ceremony too: the touches of a revocation are counted with it.
func TestTheStateSaysWhichRootKeySignsACRL(t *testing.T) {
	signs := func(b *companytest.Bundle) (out []string) {
		for _, k := range coRun(t, b.Dir, companytest.Born.AddDate(0, 5, 0)).Company.State.Keys {
			if k.SignsCRL {
				out = append(out, k.Label)
			}
		}
		return out
	}
	b := companytest.New(t)
	b.Birth("A", "B")
	if got := signs(b); got != nil {
		t.Errorf("after the birth: %q", got)
	}
	c := b.Add("C", "A", companytest.Addition{})
	if got := signs(b); !slices.Equal(got, []string{"A"}) {
		t.Errorf("after the adding: %q", got)
	}
	// closed, the set of the birth stands again, which has no CRL, and the certificate of A for C is out in the world
	b.Close(c, func(string) bool { return true })
	if got := signs(b); !slices.Equal(got, []string{"A"}) {
		t.Errorf("after a stopped adding: %q", got)
	}
}

// A stopped adding of a root key is told until it is closed, and the root of before is shown again at once after that.
func TestTheRootOfACompanyIsShownAgainAfterAClosedAdding(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	c := b.Add("C", "A", companytest.Addition{})
	now := companytest.Born.AddDate(0, 5, 0)
	record := c.Record
	c.Record = nil
	b.Write()
	r := coRun(t, b.Dir, now)
	if r.Highest() != status.Critical || !strings.Contains(strings.Join(coFound(r), "\n"), c.Folder) {
		t.Errorf("open: %v", coFound(r))
	}

	c.Record = record
	b.Close(c, func(string) bool { return true })
	r = coRun(t, b.Dir, now)
	if r.Company == nil || !r.Company.State.Made || r.Company.Open || len(r.Findings) != 0 {
		t.Fatalf("closed: %+v %v", r.Company, coFound(r))
	}
	if s := r.Company.State; s.Sequence != 1 || !strings.HasPrefix(s.SetDir, "trust/1-") || len(s.Keys) != 2 || s.Keys[0].Label != "A" || s.Keys[1].Label != "B" || s.Year != "A" {
		t.Errorf("closed: %+v", s)
	}
}
