package app

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

func TestTheRenewalOfARootSaysTheNewEndOfItsCRL(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 9, 1, 10, 0, 0, 0, time.UTC)
	plan := func(writes ...string) *ceremony.PlanOut {
		return &ceremony.PlanOut{Plan: &files.Plan{CeremonyTime: at.Format(time.RFC3339), Root: &files.PlanRoot{Label: "A"},
			Renewal: &files.RenewalPlan{Writes: writes}}}
	}
	// the CRL of the other key is carried on, and is no new end
	if got := newEnds(plan("trust/2-*/crl-B.pem")).crl; !got.IsZero() {
		t.Errorf("a key that signs no CRL: %s", got)
	}
	e := newEnds(plan("trust/2-*/crl-A.pem"))
	if want := time.Date(2029, 10, 1, 10, 0, 0, 0, time.UTC); !e.crl.Equal(want) {
		t.Fatalf("the CRL ends %s, want %s", e.crl, want)
	}
	e.main, e.list = at.AddDate(3, 0, 0), at.AddDate(0, 13, 0)
	got := (&renewJob{root: true}).lead(e)
	for _, w := range []string{"your root is valid until ", ", its list of roots until ", ", and its list of revoked certificates until " + dayText(e.crl) + "."} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in %q", w, got)
		}
	}
	e.crl = time.Time{}
	if got := (&renewJob{root: true}).lead(e); strings.Contains(got, "revoked") || !strings.Contains(got, ", and its list of roots until ") {
		t.Errorf("without a CRL: %q", got)
	}
}

func TestACertificateOfAServiceThatIsDueIsSaidWithTheCommand(t *testing.T) {
	t.Parallel()
	b := companytest.New(t)
	b.Birth("A", "B")
	r := requesttest.New(t, "mesh", "mesh.example.org")
	path, data := r.Delegation("x509", "mesh.example.org")
	b.Files[path] = data
	b.Renew("A", companytest.Renewal{Request: r, Names: []string{"mesh.example.org"}})
	b.Write()
	// the certificate lasts 13 months from 335 days after the birth, and is due 4 months before its end
	signed := companytest.Born.Add(335 * 24 * time.Hour)
	said := func(root bool, now time.Time) string {
		return (&renewJob{root: root}).dueServices(&Facts{Dir: b.Dir, now: func() time.Time { return now }})
	}
	if got := said(true, signed.AddDate(0, 8, 0)); got != "" {
		t.Errorf("before it is due: %q", got)
	}
	if got := said(true, signed.AddDate(0, 10, 0)); !strings.Contains(got, "The certificate of mesh ends on ") || !strings.Contains(got, "ritueel apply does") {
		t.Errorf("due: %q", got)
	}
	if got := said(true, signed.AddDate(0, 14, 0)); !strings.Contains(got, "The certificate of mesh ended on ") {
		t.Errorf("ended: %q", got)
	}
	if got := said(false, signed.AddDate(0, 10, 0)); got != "" {
		t.Errorf("a GPG key has no certificates of services: %q", got)
	}
}
