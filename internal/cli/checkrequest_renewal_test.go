//go:build linux || darwin

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
)

// check request reads the roots from the trust set of a renewal of the company's root, which is the newest.
func TestCheckRequestReadsTheSetOfACompanyRenewal(t *testing.T) {
	const settings = "version: 1\nname: Example Co\nrelease_address: release@example.com\npolicy:\n  stores: [software]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	b := companytest.New(t)
	b.Files["ritueel.yaml"] = []byte(settings)
	b.Birth("A", "B")
	renewal := b.Renew("A", companytest.Renewal{})
	check := func() result {
		return arRun(t, func() time.Time { return companytest.Born.AddDate(1, 0, 0) }, strings.NewReader(""), false, "--dir", b.Dir, "check", "request", "web")
	}

	// The roots are read, and the command goes on to the request that the bundle does not have.
	if r := check(); r.code != ExitFailure || !strings.Contains(r.stderr, "web.proof.json") {
		t.Fatalf("after a renewal: (%d, %q)", int(r.code), r.stderr)
	}
	// Without the list of the renewal's set the command stops at that set: no older set is read in its place.
	set := b.SetDir(renewal)
	if err := os.Remove(filepath.Join(b.Dir, filepath.FromSlash(set), "root-list.json")); err != nil {
		t.Fatal(err)
	}
	if r := check(); r.code != ExitFailure || !strings.Contains(r.stderr, strings.TrimPrefix(set, "trust/")) {
		t.Errorf("a renewal's set with no list: (%d, %q)", int(r.code), r.stderr)
	}
}
