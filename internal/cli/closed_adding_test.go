//go:build linux || darwin

package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
)

// While the adding of a root key is open no root is read, and after its close the root of before is read again at once.
func TestCheckRequestReadsTheRootOfBeforeAfterAClosedAdding(t *testing.T) {
	const settings = "version: 1\nname: Example Co\nrelease_address: release@example.com\npolicy:\n  stores: [software]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	b := companytest.New(t)
	b.Files["ritueel.yaml"] = []byte(settings)
	b.Birth("A", "B")
	c := b.Add("C", "A", companytest.Addition{})
	check := func() result {
		return arRun(t, func() time.Time { return companytest.Born.AddDate(0, 6, 0) }, strings.NewReader(""), false, "--dir", b.Dir, "check", "request", "web")
	}

	record := c.Record
	c.Record = nil
	b.Write()
	if r := check(); r.code != ExitFailure || !strings.Contains(r.stderr, "finish or close it") {
		t.Errorf("open: (%d, %q)", int(r.code), r.stderr)
	}
	c.Record = record
	b.Close(c, func(string) bool { return true })
	// The roots are read, and the command goes on to the request that the bundle does not have.
	if r := check(); r.code != ExitFailure || !strings.Contains(r.stderr, "web.proof.json") {
		t.Errorf("closed: (%d, %q)", int(r.code), r.stderr)
	}
}

// A host that holds the list of the birth takes the next one through verify root-list, with the dead number between them.
func TestVerifyRootListAfterAClosedAdding(t *testing.T) {
	for name, next := range map[string]func(b *companytest.Bundle) *companytest.Ceremony{
		"a renewal": func(b *companytest.Bundle) *companytest.Ceremony { return b.Renew("A", companytest.Renewal{}) },
		"another adding": func(b *companytest.Bundle) *companytest.Ceremony {
			return b.Add("D", "A", companytest.Addition{After: 200 * 24 * time.Hour})
		},
	} {
		b := companytest.New(t)
		list := func(c *companytest.Ceremony) string {
			return filepath.Join(b.Dir, filepath.FromSlash(b.SetDir(c)), "root-list.json")
		}
		before := list(b.Birth("A", "B"))
		stopped := b.Add("C", "A", companytest.Addition{})
		dead := list(stopped)
		b.Close(stopped, func(string) bool { return true })
		after := list(next(b))
		at := companytest.Born.AddDate(1, 0, 0)
		if r := vrunAt(t, at, "verify", "root-list", after, "--held", before); r.code != ExitOK {
			t.Errorf("%s: a host that holds the list before: (%d, %q)", name, int(r.code), r.stderr)
		}
		// Such a host waits for a signature of the key that was given up. No host gets that list: close says so.
		if r := vrunAt(t, at, "verify", "root-list", after, "--held", dead); r.code != ExitRefused {
			t.Errorf("%s: a host that holds the list of the stopped run: (%d, %q)", name, int(r.code), r.stderr)
		}
	}
}
