//go:build linux || darwin

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
)

// The trust set of a company's birth that was closed is not trust: check request refuses to read roots from it.
func TestCheckRequestRefusesTheRootsOfAClosedCompanyBirth(t *testing.T) {
	const settings = "version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [software]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	const refusal = "is of a birth of a company's root that was closed"
	all := func(string) bool { return true }
	check := func(b *companytest.Bundle) result {
		return arRun(t, func() time.Time { return companytest.Born.AddDate(0, 1, 0) }, strings.NewReader(""), false, "--dir", b.Dir, "check", "request", "web")
	}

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

	// A close that was confirmed in the window (a record of version 2) says the same, and one of a version that is not known
	// may be a close as well, so no root is read beside it.
	path := closingRecordOf(t, b.Dir)
	v1, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	window := bytes.Replace(v1, []byte(`"version":1`), []byte(`"confirmation":{"by":"button"},"version":2`), 1)
	for _, c := range []struct {
		record  []byte
		refusal string
	}{
		{window, refusal},
		{bytes.Replace(v1, []byte(`"version":1`), []byte(`"version":3`), 1), "ceremony record: version 3 is not known; this release reads versions 1 and 2"},
	} {
		if bytes.Equal(c.record, v1) {
			t.Fatal("the version was not changed")
		}
		if err := os.WriteFile(path, c.record, 0o600); err != nil {
			t.Fatal(err)
		}
		if r := check(b); r.code != ExitFailure || !strings.Contains(r.stderr, c.refusal) {
			t.Errorf("(%d, %q), want %q", int(r.code), r.stderr, c.refusal)
		}
	}
}

// closingRecordOf is the path of the newest closing record of the bundle.
func closingRecordOf(t *testing.T, dir string) string {
	t.Helper()
	all, err := filepath.Glob(filepath.Join(dir, "history", "*-close", "record.json"))
	if err != nil || len(all) == 0 {
		t.Fatalf("no closing record (%v)", err)
	}
	return all[len(all)-1]
}
