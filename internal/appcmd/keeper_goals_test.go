package appcmd

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
)

// Every goal that keeps a plan is written and read through the keeper on the disk, in each shape that the goal writes: after an
// end of the program the goal goes on with what was kept, and nothing else. The IDs are those of the app itself, so a goal that
// is added later needs its line here.
func TestTheKeeperReadsBackThePlanOfEveryGoal(t *testing.T) {
	t.Parallel()
	roots := []string{"root-a", "root-b"}
	const print = "0123456789abcdef0123456789abcdef01234567"
	plans := map[string][]app.Plan{
		"first-gpg": {
			{Roots: roots, Days: []string{"day-a"}},
			{Roots: roots, Days: []string{"day-a", "day-b"}, NoOldKey: true},
		},
		"first-root":       {{Roots: roots}},
		"first-root-cloud": {{}},
		"sign-intermediate": {
			{Roots: roots, Request: guide.RequestSluis, Service: "mesh"},
			{Roots: roots, Request: guide.RequestOpenBao, Service: "vault"},
			{Request: guide.RequestSluis, Service: "mesh"}, // with a root in AWS KMS
		},
		"add-card": {{Roots: roots, Days: []string{"day-b"}}},
		"lost-card": {
			{Roots: roots, Days: []string{"day-a"}},
			{Roots: roots, Days: []string{"day-a", "day-b"}},
		},
		"renew": {{Roots: roots}, {Roots: roots, Root: true}, {Root: true}}, // the last one is a root in AWS KMS
		"lost-root": {
			{Roots: []string{"root-b", "root-a"}},
			{Roots: []string{"root-b", "root-a", "root-c"}},
			{Roots: []string{"root-a", "root-b", "root-c"}, Days: []string{"day-c"}},
			{Roots: []string{"root-a", "root-b"}, Root: true},
			{Roots: []string{"root-b", "root-a", "root-c"}, Root: true},
		},
		"replace-root": {{Roots: []string{"root-a", "root-c"}, Root: true}},
		// the old published key, the new one and its standby; then the day card and the last day of the overlap
		"new-pair": {{Roots: []string{"root-a", "root-c", "root-d"}, Days: []string{"day-b"}}, {Roots: []string{"root-a", "root-c", "root-d"}, Days: []string{"day-b", "2028-06-30"}}},
		"end-root": {
			{Roots: []string{"root-a", "root-b"}, Root: true},
			// an end that stopped half way, and the reason that the person chose for it
			{Roots: []string{"root-a", "root-b"}, Root: true, Days: []string{"stolen"}},
			{Roots: []string{"root-a", "root-b"}, Root: true, Days: []string{"replaced"}},
		},
		"found-keys": {{FoundKeys: []owners.FoundKeys{{Label: "B", End: []owners.FoundEnd{{Fingerprint: print, Reason: "superseded"}}, RootCard: "root-a"}}}},
		"first-software": {
			{Roots: roots, Days: []string{"sign-a"}, Below: guide.PlaceCards},
			{Roots: roots, Below: guide.PlaceCloud},
			{Roots: roots, Below: guide.PlaceFile},
		},
		"end-brought": {{}, {Days: []string{"stolen"}}},
		// a plan file has the ID of the goal that is practised
		"practise": nil,
		// "Add a signing key" writes no plan file: the bundle holds what it needs to be started again
		"signing-key": nil,
	}
	ids := app.GoalIDs()
	for _, id := range ids {
		if _, there := plans[id]; !there {
			t.Errorf("the goal %q has no line in this table", id)
		}
	}
	for id, shapes := range plans {
		if !slices.Contains(ids, id) {
			t.Errorf("the app has no goal %q", id)
		}
		for i, want := range shapes {
			t.Run(fmt.Sprintf("%s %d", id, i), func(t *testing.T) {
				home := t.TempDir()
				k := newKeeper(t, home)
				dir, err := k.NewBundle("Quokka Tool")
				if err != nil {
					t.Fatal(err)
				}
				want.Goal, want.Owner, want.Dir = id, "Quokka Tool", dir
				want.AgreedAt = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
				if err := k.KeepPlan(want); err != nil {
					t.Fatal(err)
				}
				got := read(t, newKeeper(t, home)).Plan
				if got == nil {
					t.Fatal("no plan is read back")
				}
				if fmt.Sprintf("%+v", *got) != fmt.Sprintf("%+v", want) {
					t.Errorf("read back\n%+v\nwritten\n%+v", *got, want)
				}
			})
		}
	}
}
