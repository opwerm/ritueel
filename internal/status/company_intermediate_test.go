package status_test

import (
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/status"
)

// The warnings of an intermediate (record 0007, rules 11 and 18).

var coIntermediate = []string{status.NameIntermediateEnds, status.NameIntermediateEnded, status.NameIntermediateRootRevoked}

// coSigned is a company whose key A signed the intermediate of the service mesh, with the end of its certificate.
func coSigned(t *testing.T) (*companytest.Bundle, *requesttest.Request, time.Time) {
	t.Helper()
	b := companytest.New(t)
	b.Birth("A", "B")
	r := requesttest.New(t, "mesh", "mesh.example.org")
	path, data := r.Delegation("x509", "mesh.example.org")
	b.Files[path] = data
	b.Renew("A", companytest.Renewal{Request: r, Names: []string{"mesh.example.org"}})
	// eleven months after the birth, and the certificate lasts thirteen
	return b, r, coMonths(t, companytest.Born.Add(335*24*time.Hour), 13)
}

func TestAnIntermediateIsWarnedOfAt60And30And14Days(t *testing.T) {
	b, _, end := coSigned(t)
	const day = 24 * time.Hour
	for _, x := range []struct {
		before time.Duration
		want   string
	}{
		{61 * day, ""},
		{60 * day, "notice intermediate intermediate-ends  delegations/mesh"},
		{30 * day, "alert intermediate intermediate-ends  delegations/mesh"},
		{14 * day, "critical intermediate intermediate-ends  delegations/mesh"},
		{0, "critical intermediate intermediate-ended  delegations/mesh"},
	} {
		got := coFound(coRun(t, b.Dir, end.Add(-x.before)), coIntermediate...)
		if x.want == "" && len(got) != 0 || x.want != "" && !slices.Equal(got, []string{x.want}) {
			t.Errorf("%v before the end: %v", x.before, got)
		}
	}
}

func TestARenewedIntermediateIsWarnedOfByItsNewEnd(t *testing.T) {
	b, r, end := coSigned(t)
	b.Renew("B", companytest.Renewal{Request: requesttest.Of(t, "mesh-2027", r.Key, "mesh.example.org"), Delegation: "mesh", Names: []string{"mesh.example.org"}})
	if got := coFound(coRun(t, b.Dir, end.Add(-10*24*time.Hour)), coIntermediate...); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestAnIntermediateOfARevokedRootKeyIsCritical(t *testing.T) {
	b, r, end := coSigned(t)
	b.Revoke("A", files.ReasonCompromised)
	now := companytest.Born.Add(400 * 24 * time.Hour)
	want := []string{"critical intermediate intermediate-root-revoked  delegations/mesh"}
	if got := coFound(coRun(t, b.Dir, now), coIntermediate...); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	// the key that stays certifies it again, over the same key, and nothing is left to say
	b.Renew("B", companytest.Renewal{Request: requesttest.Of(t, "mesh-2027", r.Key, "mesh.example.org"), Delegation: "mesh", Names: []string{"mesh.example.org"}})
	if got := coFound(coRun(t, b.Dir, end.Add(-90*24*time.Hour)), coIntermediate...); len(got) != 0 {
		t.Errorf("after it was certified again: %v", got)
	}
}

func TestAnIntermediateThatIsNotWantedIsNotWarnedOf(t *testing.T) {
	b, _, end := coSigned(t)
	delete(b.Files, "want/delegations/mesh.yaml")
	b.Write()
	if got := coFound(coRun(t, b.Dir, end.Add(-24*time.Hour)), coIntermediate...); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
