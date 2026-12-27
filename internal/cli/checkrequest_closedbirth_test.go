//go:build linux || darwin

package cli

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/wanted"
)

// The trust set of a company's birth that was closed is not trust: check request refuses to read roots from it.
func TestCheckRequestRefusesTheRootsOfAClosedCompanyBirth(t *testing.T) {
	const settings = "version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [software]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	const refusal = "is of a birth of a company's root that was closed"
	all := func(string) bool { return true }
	check := func(b *companytest.Bundle) result {
		return arRun(t, func() time.Time { return companytest.Born.AddDate(0, 1, 0) }, strings.NewReader(""), false, "--dir", b.Dir, "check", "request", "web")
	}

	t.Cleanup(wanted.SetCardBornKeys(true))
	b := companytest.New(t)
	b.Files["ritueel.yaml"] = []byte(settings)
	b.Close(b.Birth("A", "B"), all)
	if r := check(b); r.code != ExitFailure || !strings.Contains(r.stderr, refusal) {
		t.Errorf("a closed first birth: (%d, %q)", int(r.code), r.stderr)
	}

	// A birth after it is trust: the command goes on, to the request that the bundle does not have.
	b.Birth("A", "B")
	if r := check(b); r.code != ExitFailure || strings.Contains(r.stderr, refusal) || !strings.Contains(r.stderr, "web.proof.json") {
		t.Errorf("a birth after a closed one: (%d, %q)", int(r.code), r.stderr)
	}

	// And a closed birth after that one is the newest set again: no older set is read in its place.
	b.Close(b.Birth("C", "D"), all)
	if r := check(b); r.code != ExitFailure || !strings.Contains(r.stderr, refusal) {
		t.Errorf("a closed birth after a completed one: (%d, %q)", int(r.code), r.stderr)
	}
}
