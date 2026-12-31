//go:build linux

package cli

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/status"
)

// What is left to do says the end of a revocation list by its card, and once when it ends with the root list.
func TestWhatIsLeftSaysTheEndOfARevocationList(t *testing.T) {
	look := &bundleLook{res: &status.Result{Company: &status.Company{State: &ceremony.CompanyState{Made: true,
		Keys: []ceremony.CompanyStateKey{{Label: "A", Card: "root-a"}}}}}}
	for _, x := range []struct {
		finding status.Finding
		want    string
	}{
		{status.Finding{Kind: status.KindCRL, Name: status.NameCRLEnds, Key: "A", ExpiresAt: "2029-11-27T10:00:00Z"},
			"The revocation list of root-a ends soon, on 27 Nov 2029."},
		{status.Finding{Kind: status.KindRootList, Name: status.NameRootListEnds, Key: "A", ExpiresAt: "2029-11-27T10:00:00Z"},
			"The list of your root keys and the revocation list of root-a end soon, on 27 Nov 2029."},
		{status.Finding{Kind: status.KindRootList, Name: status.NameRootListEnded, Key: "A", ExpiresAt: "2029-11-27T10:00:00Z"},
			"The list of your root keys and the revocation list of root-a ended on 27 Nov 2029."},
	} {
		if got := look.finding(x.finding, true); got.words != x.want || got.next != nextPlan {
			t.Errorf("%q then %q, want %q", got.words, got.next, x.want)
		}
	}
}
