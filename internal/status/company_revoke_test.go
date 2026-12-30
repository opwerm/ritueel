//go:build linux

package status_test

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/status"
)

// After a revocation the company has one root key, which is an alert, and the revoked key has no end that is judged.
func TestACompanyWithARevokedRootKey(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Revoke("A", files.ReasonCompromised)
	r := coRun(t, b.Dir, companytest.Born.AddDate(0, 2, 0))
	if got := coFound(r); !slices.Equal(got, []string{"alert root-set root-set A roots/A"}) {
		t.Errorf("%v", got)
	}
	c := r.Company.State
	if len(c.Keys) != 1 || c.Keys[0].Label != "B" || c.Year != "B" || c.YearCard != "root-2" || c.Sequence != 2 || !strings.HasSuffix(c.Keys[0].SignedIn, "-revoke") {
		t.Errorf("%+v", c)
	}
	if len(c.Revoked) != 1 || c.Revoked[0].Label != "A" || c.Revoked[0].Card != "root-1" || c.Revoked[0].Reason != "compromised" || c.Revoked[0].Signer != "B" ||
		c.Revoked[0].Pin != b.Root("A").X509SPKISHA256 || c.Revoked[0].SetDir != c.SetDir {
		t.Errorf("%+v", c.Revoked)
	}
	// near the end of both certificates only that of the key that is left is told
	r = coRun(t, b.Dir, companytest.Born.AddDate(0, 35, 20))
	for _, f := range r.Findings {
		if f.Name == status.NameRootCertificateEnds && f.Key != "B" {
			t.Errorf("a finding for the end of the revoked key: %+v", f)
		}
	}
	if len(coFound(r, status.NameRootCertificateEnds, status.NameRootPrimaryEnds)) != 2 {
		t.Errorf("%v", coFound(r))
	}
}
