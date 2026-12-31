//go:build linux

package cli_test

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/owners"
)

// status and the words without a command name the service of an intermediate that ends, and what renews it.
func TestAnIntermediateThatEndsIsSaidWithItsService(t *testing.T) {
	r := ovNew(t)
	b := companytest.New(t)
	b.Birth("A", "B")
	req := requesttest.New(t, "mesh", "mesh.example.org")
	path, data := req.Delegation("x509", "mesh.example.org")
	b.Files[path] = data
	b.Renew("A", companytest.Renewal{Request: req, Names: []string{"mesh.example.org"}})
	r.save(func(l *owners.List) { r.add(l, "Example Co", b.Dir) })
	says := func(args []string, parts ...string) {
		t.Helper()
		_, stdout, stderr := r.run(args...)
		for _, p := range parts {
			if !strings.Contains(stdout+stderr, p) {
				t.Errorf("%v: no %q in:\n%s%s", args, p, stdout, stderr)
			}
		}
	}
	status := []string{"--dir", b.Dir, "status"}

	// ten days before the certificate of the service ends
	r.now = time.Date(2028, 11, 5, 9, 0, 0, 0, time.UTC)
	says(status, "the intermediate of the service mesh ends on ", "bring a new request of the service for the same key into a new folder under requests/", "ritueel apply --plan-only")
	says(nil, "The intermediate of mesh ends soon, on ", "Bring a new request of that service into a new folder under requests/.", "apply --plan-only")

	r.now = companytest.Born.AddDate(1, 1, 0)
	b.Revoke("A", files.ReasonCompromised)
	says(status, "critical: ", "only a root key that is revoked or ended signed the intermediate of the service mesh, which ends on ")
	says(nil, "Only a root key that is revoked or ended signed the intermediate of mesh, which ends on ")
}
