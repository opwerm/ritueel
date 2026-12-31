//go:build linux

package status_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/status"
)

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
