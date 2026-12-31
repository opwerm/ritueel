package status_test

import (
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/status"
)

// status names the intermediate that is due and has no request, from four months before its end (record 0007, rules 18
// and 19).

func coMissing(r *status.Result) []string {
	var out []string
	for _, i := range r.Info {
		if i.Code == status.InfoRequestMissing {
			out = append(out, i.Object)
		}
	}
	return out
}

func TestAMissingRequestIsNamedFromFourMonthsBefore(t *testing.T) {
	b, r, end := coSigned(t)
	const day = 24 * time.Hour
	for _, x := range []struct {
		before time.Duration
		want   []string
	}{
		{130 * day, nil},
		{110 * day, []string{"delegations/mesh"}},
		{day, []string{"delegations/mesh"}},
		{-day, nil}, // one that has ended stops nothing
	} {
		if got := coMissing(coRun(t, b.Dir, end.Add(-x.before))); !slices.Equal(got, x.want) {
			t.Errorf("%v before the end: %v", x.before, got)
		}
	}

	// a new request in a folder of another name is there
	b.Files["requests/mesh-2027/mesh-2027.csr.pem"] = r.CSR
	b.Write()
	if got := coMissing(coRun(t, b.Dir, end.Add(-90*day))); got != nil {
		t.Errorf("with a new request: %v", got)
	}
	delete(b.Files, "requests/mesh-2027/mesh-2027.csr.pem")

	b.Revoke("A", files.ReasonCompromised)
	if got := coMissing(coRun(t, b.Dir, end.Add(-20*day))); got != nil {
		t.Errorf("one of a revoked key stops nothing: %v", got)
	}
}
