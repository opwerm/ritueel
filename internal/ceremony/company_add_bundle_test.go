//go:build linux || darwin

package ceremony_test

import (
	"context"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// No command adds a root key yet. These tests hold what reads a bundle to one that has such a key. The close of a stopped
// one is in close_company_add_test.go.

// caHistory is the state of the history, which must be clean apart from an open attempt.
func caHistory(t *testing.T, b *companytest.Bundle) (fsx.FS, *history.State) {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	insp, err := history.Inspect(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	if !insp.Report.Clean() || insp.State == nil {
		t.Fatalf("the history does not hold: %+v", insp.Report)
	}
	return fsys, insp.State
}

func TestTheStateOfABundleWithAnAddedRootKey(t *testing.T) {
	at := companytest.Born.AddDate(1, 0, 0) // a renewal would be due
	b := companytest.New(t)
	b.Birth("A", "B")
	c := b.Add("C", "A", companytest.Addition{})
	fsys, st := caHistory(t, b)
	s, err := ceremony.ReadCompanyState(fsys, st, at)
	if err != nil {
		t.Fatalf("an added key: %v", err)
	}
	if s.Sequence != 2 || len(s.Keys) != 3 || s.Keys[2].Label != "C" || s.Keys[2].Card != "added-c" || s.Keys[2].SignedIn != c.Folder || s.Year != "A" {
		t.Errorf("an added key: %+v", s)
	}

	// While its attempt is open the state is that of the set before, and once it is closed too: with the keys that the
	// stopped run may have left counted.
	b.Stop(c, func(string) bool { return true })
	fsys, st = caHistory(t, b)
	if s, err := ceremony.ReadCompanyState(fsys, st, at); err != nil || s.Sequence != 1 || len(s.Closed) != 0 || s.HalfBorn != 0 {
		t.Errorf("an open one: %+v %v", s, err)
	}
	if _, _, err := saClose(t, b, c, nil); err != nil {
		t.Fatal(err)
	}
	fsys, st = caHistory(t, b)
	if s, err := ceremony.ReadCompanyState(fsys, st, at); err != nil || s.Sequence != 1 || len(s.Closed) != 1 || !strings.HasPrefix(s.Closed[0].Set, "2-") || s.HalfBorn != 3 {
		t.Errorf("a closed one: %+v %v", s, err)
	}
}
