//go:build linux || darwin

package history

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// A record that renews a root list and has no plan of a renewal of a company's root is a finding, also when the rest
// of the history is clean.
func TestARecordThatRenewsARootListWithoutItsPlanIsAFinding(t *testing.T) {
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
	if len(details) != 1 || !strings.Contains(details[0], "renewal") {
		t.Errorf("the findings of the record are %q, want one of a renewal", details)
	}
}
