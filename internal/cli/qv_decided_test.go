//go:build linux

package cli

import (
	"os"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// Two decisions that stay as they are, pinned exactly.

// Reports with later names fill the places of the listing, which are the newest 64 names, even though a report that finished after the clock is
// ignored; the real report is then not read, and status says so with the information drills-not-read: a false alarm, never a false comfort.
func qvDecidedWindow(t *testing.T, fx *rcFixture) {
	c := qvNew(t, fx)
	c.writeReport(c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)))
	for i := 0; i < 65; i++ {
		at := qvT(2099, 1, 1).Add(time.Duration(i) * time.Second)
		c.writeReport(qvReport(at, at, files.ReportPassed, fx.fingerprint, c.recordDigest()))
	}
	s := c.status(qvLate)
	if s.Code != 10 || strings.Join(s.names(), "|") != "notice drill restore-check-missing" || s.warn() != "drills-not-read" {
		t.Errorf("(%d) %v %q", s.Code, s.names(), s.warn())
	}
	if !strings.Contains(s.text.stdout, "  2 more names of restore reports in drills/ were not read\n") {
		t.Errorf("%s", s.text.stdout)
	}
	// the same bundle with the clock after those names reads them as the reports that they are
	d := c.status(time.Date(2099, 6, 1, 0, 0, 0, 0, time.UTC))
	if d.Code == 1 {
		t.Errorf("(%d)", d.Code)
	}
}

// A file that the walk of the history cannot read (the mode 0000 of root.json, the record, the certificate or its armoured copy) ends status with
// exit 1, as check history does: nothing is known then, no object but the error, no finding, no fact. Only a read that fails after a clean history
// is the finding key-state-not-verified, held by the sweep of reads in qvReadFaults.
func qvDecidedWalk(t *testing.T, fx *rcFixture) {
	for _, file := range []string{"roots/A/root.json", qvCeremony + "/record.json", "pgp", "asc"} {
		for _, extra := range []string{"", "attempt", "both"} {
			c := qvNew(t, fx)
			rel := file
			if file == "pgp" || file == "asc" {
				rel = c.glob("trust/1-*/*." + file)
			}
			if err := os.Chmod(c.path(rel), 0); err != nil {
				t.Fatal(err)
			}
			if extra != "" {
				c.addAttempt("20261121T000000Z-apply")
			}
			if extra == "both" {
				c.write("drills", []byte("x"))
			}
			h := c.run(qvLate, "--dir", c.bundle, "--output", "json", "check", "history")
			s := c.status(qvLate)
			if h.code != ExitFailure || s.Code != 1 || s.Outcome != "failed" || len(s.Findings) != 0 || s.text.stdout != "" || s.obj["error"] == nil || s.obj["findings"] != nil || s.obj["roots"] != nil {
				t.Errorf("%s %s: check history %d, status %d %v %q", file, extra, int(h.code), s.Code, s.names(), s.text.stdout)
			}
		}
	}
}
