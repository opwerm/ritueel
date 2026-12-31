package status_test

import (
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/status"
)

var coCRL = []string{status.NameCRLEnds, status.NameCRLEnded, status.NameRootListEnds, status.NameRootListEnded}

func TestARootThatSignedNothingHasNoCRL(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	b.Write()
	r := coRun(t, b.Dir, companytest.Born.AddDate(3, 0, 0))
	for _, k := range r.Company.State.Keys {
		if !k.CRLEnd.IsZero() {
			t.Errorf("%s has a CRL that ends %s", k.Label, k.CRLEnd)
		}
	}
	if got := coFound(r, status.NameCRLEnds, status.NameCRLEnded); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestACRLIsWarnedOfAt60And30And14Days(t *testing.T) {
	b, _, _ := coSigned(t) // A signs, with its CRL
	signed := coRun(t, b.Dir, companytest.Born.AddDate(1, 0, 0)).Company.State.SignedAt
	end := coMonths(t, signed, 25)
	const day = 24 * time.Hour
	for _, x := range []struct {
		at   time.Time
		want string
	}{
		{end.Add(-61 * day), ""},
		{end.Add(-60 * day), "notice crl crl-ends A roots/A"},
		{end.Add(-30 * day), "alert crl crl-ends A roots/A"},
		{end.Add(-14 * day), "critical crl crl-ends A roots/A"},
		{end, "critical crl crl-ended A roots/A"},
	} {
		got := coFound(coRun(t, b.Dir, x.at), status.NameCRLEnds, status.NameCRLEnded)
		if x.want == "" && len(got) != 0 || x.want != "" && !slices.Equal(got, []string{x.want}) {
			t.Errorf("%s: %v, want %q", x.at.Format(time.RFC3339), got, x.want)
		}
	}
}

// B signs a year after A: the root list of B and the CRL of A end on one day, and A is the key of the year then only when
// it signed longest ago.
func TestACRLThatEndsWithTheRootListIsOneFinding(t *testing.T) {
	b, _, _ := coSigned(t)
	first := coRun(t, b.Dir, companytest.Born.AddDate(1, 0, 0)).Company.State
	crlEnd := first.Keys[0].CRLEnd
	b.Renew("B", companytest.Renewal{After: coMonths(t, first.SignedAt, 12).Sub(first.SignedAt)})
	b.Write()
	now := crlEnd.Add(-20 * 24 * time.Hour)
	r := coRun(t, b.Dir, now)
	st := r.Company.State
	if st.Year != "A" || st.ListEnd.Format(time.DateOnly) != crlEnd.Format(time.DateOnly) {
		t.Fatalf("year %s, list ends %s, CRL of A ends %s", st.Year, st.ListEnd, crlEnd)
	}
	if got, want := coFound(r, coCRL...), []string{"alert root-list root-list-ends A root-list"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestARevokedRootKeyHasNoCRL(t *testing.T) {
	b, _, _ := coSigned(t)
	b.Revoke("A", files.ReasonCompromised)
	r := coRun(t, b.Dir, companytest.Born.AddDate(5, 0, 0))
	for _, f := range r.Findings {
		if f.Kind == status.KindCRL && f.Key == "A" {
			t.Errorf("%+v", f)
		}
	}
}
