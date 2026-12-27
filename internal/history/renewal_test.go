//go:build linux || darwin

package history

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// No version writes a renewal. A closed one, whose plan the format takes, is not judged as a plan of another kind.
func TestTheSetOfAClosedRenewalIsNotJudged(t *testing.T) {
	b := chainBundle(t, false, cset{setN(1), keyList(1, kA)})
	stopped := b.unfinished(withSet(setN(2), keyList(2, kA)), func(r *rec) {
		seq := int64(2)
		r.plan.TrustSequence = &seq
		r.plan.Root = &files.PlanRoot{Label: "A"}
		r.plan.LastRecordSHA256 = digestOf(1)
		r.plan.Applies = []any{map[string]any{"change": files.ChangeRenew, "object": files.RenewRootList}}
		r.plan.Renewal = &files.RenewalPlan{PreviousSet: "trust/1-3fa9c1d2", Writes: []string{"trust/2-*/root-list.json"},
			Items: []files.RenewalItem{{Object: files.RenewRootList, Key: digestOf(2), EndsBefore: "2027-12-01T10:00:00Z", Ends: "2028-09-01T10:00:00Z"}}}
		r.refresh()
	})
	b.closing(stopped, listsLeftover(stopped, nil))
	got := b.run()
	for _, f := range got.Findings {
		if strings.Contains(f.Detail, "it is the plan of a renewal, which this version does not judge") {
			return
		}
	}
	t.Errorf("no finding says that the closed ceremony is a renewal: %+v", got.Findings)
}

// A completed renewal is a finding, also when the rest of the history is clean: nothing judges what it signed.
func TestACompletedRenewalIsAFinding(t *testing.T) {
	b := chainBundle(t, false, cset{setN(1), keyList(1, kA)})
	if got := b.run(); len(got.Failing()) != 0 {
		t.Fatalf("the history before the renewal is not clean: %+v", got.Findings)
	}
	b.apply(withSet(setN(2), keyList(2, kA)), func(r *rec) {
		r.record.Applied = []any{map[string]any{"change": files.ChangeRenew, "object": files.RenewRootList}}
		r.refresh()
	})
	var details []string
	for _, f := range b.run().Failing() {
		if f.Code == RecordInvalid {
			details = append(details, f.Detail)
		}
	}
	if len(details) != 1 || details[0] != "it is the record of a renewal, which this version does not judge" {
		t.Errorf("the findings of the record are %q, want the one of a renewal", details)
	}
}
