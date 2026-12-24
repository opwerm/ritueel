//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

var qvLate = time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)

func qvT(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 10, 0, 0, 0, time.UTC) }

// The reports of the restore check, with the key ending in 2029 and the clock in June 2028: the adoption is 18 months old, so the first
// check is overdue and no report means a notice.
func qvReports(t *testing.T, fx, other *rcFixture) {
	const missing = "notice drill restore-check-missing"
	const notPassed = "notice drill last-restore-check-not-passed"
	rep := func(c *qvCase, mod func(r *files.RestoreReport)) *files.RestoreReport {
		r := c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1).Add(5*time.Minute))
		if mod != nil {
			mod(r)
		}
		return r
	}
	type fault struct {
		name string
		mod  func(r *files.RestoreReport)
		want []string
	}
	faults := []fault{
		{"another key", func(r *files.RestoreReport) { r.Fingerprint = other.fingerprint }, []string{missing}},
		{"a digest that is of no record of the chain", func(r *files.RestoreReport) { r.LastRecordSHA256 = strings.Repeat("e", 64) }, []string{missing}},
		{"a finish after the clock", func(r *files.RestoreReport) { r.FinishedAt = qvLate.Add(time.Second).Format(time.RFC3339) }, []string{missing}},
		{"failed", func(r *files.RestoreReport) {
			*r = *qvReport(qvT(2028, 5, 1), qvT(2028, 5, 1).Add(time.Minute), files.ReportFailed, r.Fingerprint, r.LastRecordSHA256)
		}, []string{missing, notPassed}},
		{"incomplete", func(r *files.RestoreReport) {
			*r = *qvReport(qvT(2028, 5, 1), qvT(2028, 5, 1).Add(time.Minute), files.ReportIncomplete, r.Fingerprint, r.LastRecordSHA256)
		}, []string{missing, notPassed}},
		{"no values of the bundle", func(r *files.RestoreReport) { r.Fingerprint, r.LastRecordSHA256 = "", "" }, []string{missing}},
	}
	t.Run("no report, and one that counts", func(t *testing.T) {
		c := qvNew(t, fx)
		s := c.status(qvLate)
		if s.Code != 10 || strings.Join(s.names(), "|") != missing || s.warn() != "" {
			t.Errorf("(%d) %v %q", s.Code, s.names(), s.warn())
		}
		c.writeReport(rep(c, nil))
		s = c.status(qvLate)
		if s.Code != 0 || len(s.Findings) != 0 || s.warn() != "" || !strings.Contains(s.text.stdout, "restore check: the newest report file that counts finished 2028-05-01T10:05:00Z;") {
			t.Errorf("(%d) %v %q\n%s", s.Code, s.names(), s.warn(), s.text.stdout)
		}
	})
	for _, f := range faults {
		t.Run("fault alone: "+f.name, func(t *testing.T) {
			c := qvNew(t, fx)
			c.writeReport(rep(c, f.mod))
			s := c.status(qvLate)
			if s.Code != 10 || strings.Join(s.names(), "|") != strings.Join(f.want, "|") {
				t.Errorf("(%d) %v, want %v", s.Code, s.names(), f.want)
			}
			if strings.Contains(s.text.stdout, "restore check:") {
				t.Errorf("a report that does not count is shown:\n%s", s.text.stdout)
			}
		})
	}
	t.Run("faults in pairs", func(t *testing.T) {
		for i := range faults {
			for j := i + 1; j < len(faults); j++ {
				c := qvNew(t, fx)
				c.writeReport(rep(c, func(r *files.RestoreReport) { faults[i].mod(r); faults[j].mod(r) }))
				s := c.status(qvLate)
				if s.Code != 10 || !s.has(missing) || strings.Contains(s.text.stdout, "restore check:") {
					t.Errorf("%s and %s: (%d) %v", faults[i].name, faults[j].name, s.Code, s.names())
				}
			}
		}
	})
	t.Run("a file with the name of a report and no valid report in it", func(t *testing.T) {
		c := qvNew(t, fx)
		good := rep(c, nil)
		b, _ := good.Canonical()
		name, _ := files.RestoreReportFile(good.StartedAt)
		for k, junk := range [][]byte{b[:len(b)-1], append(append([]byte{}, b...), '\n'), []byte(strings.Replace(string(b), `"passed"`, `"passed "`, 1)), nil, []byte("{}")} {
			c.write("drills/"+name, junk)
			s := c.status(qvLate)
			if s.Code != 10 || strings.Join(s.names(), "|") != missing || s.warn() != "drills-not-reports" {
				t.Errorf("junk %d: (%d) %v %q", k, s.Code, s.names(), s.warn())
			}
		}
		// a report that was changed after it was written: the name no longer says the time that the report says
		other := qvReport(qvT(2028, 5, 2), qvT(2028, 5, 2).Add(time.Minute), files.ReportPassed, fx.fingerprint, c.recordDigest())
		ob, _ := other.Canonical()
		c.write("drills/"+name, ob)
		if s := c.status(qvLate); s.Code != 10 || s.warn() != "drills-not-reports" {
			t.Errorf("a name that is not the start: (%d) %v %q", s.Code, s.names(), s.warn())
		}
	})
	t.Run("a link or a folder with the name of a report", func(t *testing.T) {
		c := qvNew(t, fx)
		good := rep(c, nil)
		b, _ := good.Canonical()
		name, _ := files.RestoreReportFile(good.StartedAt)
		c.write("elsewhere/real.json", b)
		if err := os.MkdirAll(c.path("drills"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../elsewhere/real.json", c.path("drills/"+name)); err != nil {
			t.Fatal(err)
		}
		if s := c.status(qvLate); s.Code != 10 || s.names()[0] != missing {
			t.Errorf("a link counts: (%d) %v", s.Code, s.names())
		}
		c.remove("drills/" + name)
		c.write("drills/"+name+"/x", []byte("x"))
		if s := c.status(qvLate); s.Code != 10 || s.names()[0] != missing {
			t.Errorf("a folder counts: (%d) %v", s.Code, s.names())
		}
	})
	t.Run("the newest that counts decides, and a newer failure is a notice", func(t *testing.T) {
		for name, k := range map[string]struct {
			reports []func(c *qvCase) *files.RestoreReport
			want    []string
		}{
			"old and new that pass": {[]func(c *qvCase) *files.RestoreReport{
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2027, 3, 1), qvT(2027, 3, 1)) },
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)) },
			}, nil},
			"only the old one": {[]func(c *qvCase) *files.RestoreReport{
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2027, 3, 1), qvT(2027, 3, 1)) },
			}, []string{"notice drill restore-check-old"}},
			"a failure after a pass": {[]func(c *qvCase) *files.RestoreReport{
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2028, 3, 1), qvT(2028, 3, 1)) },
				func(c *qvCase) *files.RestoreReport {
					return qvReport(qvT(2028, 5, 1), qvT(2028, 5, 1), files.ReportFailed, fx.fingerprint, c.recordDigest())
				},
			}, []string{notPassed}},
			"a pass after a failure": {[]func(c *qvCase) *files.RestoreReport{
				func(c *qvCase) *files.RestoreReport {
					return qvReport(qvT(2028, 3, 1), qvT(2028, 3, 1), files.ReportFailed, fx.fingerprint, c.recordDigest())
				},
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)) },
			}, nil},
			"a failure after an old pass": {[]func(c *qvCase) *files.RestoreReport{
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2027, 3, 1), qvT(2027, 3, 1)) },
				func(c *qvCase) *files.RestoreReport {
					return qvReport(qvT(2028, 5, 1), qvT(2028, 5, 1), files.ReportIncomplete, fx.fingerprint, c.recordDigest())
				},
			}, []string{"notice drill restore-check-old", notPassed}},
			"a failure of another key after a pass": {[]func(c *qvCase) *files.RestoreReport{
				func(c *qvCase) *files.RestoreReport { return c.goodReport(qvT(2028, 3, 1), qvT(2028, 3, 1)) },
				func(c *qvCase) *files.RestoreReport {
					return qvReport(qvT(2028, 5, 1), qvT(2028, 5, 1), files.ReportFailed, other.fingerprint, c.recordDigest())
				},
			}, nil},
		} {
			c := qvNew(t, fx)
			for _, mk := range k.reports {
				c.writeReport(mk(c))
			}
			s := c.status(qvLate)
			wantCode := 0
			if len(k.want) > 0 {
				wantCode = 10
			}
			if s.Code != wantCode || strings.Join(s.names(), "|") != strings.Join(k.want, "|") {
				t.Errorf("%s: (%d) %v, want %v", name, s.Code, s.names(), k.want)
			}
		}
	})
	t.Run("a report that cannot speak of this key or of this moment changes nothing", func(t *testing.T) {
		now := time.Date(2029, 6, 15, 0, 0, 0, 0, time.UTC)
		c := qvNew(t, fx)
		c.addAttempt("20261121T000000Z-apply")
		base := c.status(now)
		if base.Code != 12 || strings.Join(base.names(), "|") != "critical attempt 20261121T000000Z-apply|notice root key-ends|notice drill restore-check-missing" {
			t.Fatalf("(%d) %v", base.Code, base.names())
		}
		st, fin := qvT(2029, 6, 1), qvT(2029, 6, 1).Add(time.Minute)
		for name, mk := range map[string]func(c *qvCase) *files.RestoreReport{
			"finished after the clock": func(c *qvCase) *files.RestoreReport { return c.goodReport(st, now.Add(time.Second)) },
			"failed, after the clock": func(c *qvCase) *files.RestoreReport {
				return qvReport(st, now.Add(time.Hour), files.ReportFailed, fx.fingerprint, c.recordDigest())
			},
			"another key": func(c *qvCase) *files.RestoreReport {
				return qvReport(st, fin, files.ReportPassed, other.fingerprint, c.recordDigest())
			},
			"another chain": func(c *qvCase) *files.RestoreReport {
				return qvReport(st, fin, files.ReportPassed, fx.fingerprint, strings.Repeat("e", 64))
			},
			"no values": func(c *qvCase) *files.RestoreReport { return qvReport(st, fin, files.ReportPassed, "", "") },
			"another key, failed": func(c *qvCase) *files.RestoreReport {
				return qvReport(st, fin, files.ReportFailed, other.fingerprint, c.recordDigest())
			},
		} {
			c2 := qvNew(t, fx)
			c2.addAttempt("20261121T000000Z-apply")
			c2.writeReport(mk(c2))
			s := c2.status(now)
			if s.text.stdout != base.text.stdout || s.json.stdout != base.json.stdout || s.text.stderr != base.text.stderr {
				t.Errorf("%s: the output changed:\n%s\nagainst\n%s", name, s.text.stdout, base.text.stdout)
			}
		}
	})
	// ACCEPTED, and not a finding: a copied or forged report with the right fingerprint and the digest of a record of the chain hides the
	// notice of the restore check, and changes nothing else.
	t.Run("a forged report with the right values hides the drill notice and nothing else", func(t *testing.T) {
		now := time.Date(2029, 6, 15, 0, 0, 0, 0, time.UTC)
		c := qvNew(t, fx)
		c.addAttempt("20261121T000000Z-apply")
		base := c.status(now)
		f := qvNew(t, fx)
		f.addAttempt("20261121T000000Z-apply")
		f.writeReport(f.goodReport(qvT(2029, 6, 1), qvT(2029, 6, 1).Add(time.Minute)))
		s := f.status(now)
		if strings.Join(s.names(), "|") != "critical attempt 20261121T000000Z-apply|notice root key-ends" || s.Code != 12 {
			t.Fatalf("(%d) %v", s.Code, s.names())
		}
		strip := func(text string) string {
			var out []string
			for _, l := range strings.Split(text, "\n") {
				if strings.Contains(l, "drill") || strings.HasPrefix(l, "restore check:") {
					continue
				}
				out = append(out, l)
			}
			return strings.Join(out, "\n")
		}
		if strip(s.text.stdout) != strip(base.text.stdout) || s.text.stderr != base.text.stderr {
			t.Errorf("more than the drill changed:\n%s\nagainst\n%s", s.text.stdout, base.text.stdout)
		}
		if fmt.Sprint(s.Roots) != fmt.Sprint(base.Roots) || fmt.Sprint(s.Warnings) != fmt.Sprint(base.Warnings) {
			t.Errorf("roots or warnings changed: %v %v", s.Roots, s.Warnings)
		}
	})
}

// names that a person may not see: planted in drills/ and searched for in all that status prints.
func qvPlanted(t *testing.T, fx *rcFixture) {
	c := qvNew(t, fx)
	names := []string{
		"SECRETONE\x1b[31m-restore.json", "SECRET\nTWO-restore.json", "SECRET\"THREE-restore.json", "SECRETFOUR\xff\xfe-restore.json",
		"SECRETFIVE.json", "20261125T100000Z-SECRETSIX-restore.json", "20261125T100000Z-restore.json", "SECRET\u202eSEVEN-restore.json",
		"SECRETEIGHT'-restore.json", "SECRET NINE-restore.json", "SECRET\\TEN-restore.json", "SECRET%s%d-restore.json",
	}
	for _, n := range names {
		c.write("drills/"+n, []byte("not a report SECRETCONTENT"))
	}
	c.write("drills/SECRETDIR-restore.json/inner", []byte("x"))
	if err := os.Symlink("SECRETTARGET", c.path("drills/SECRETLINK-restore.json")); err != nil {
		t.Fatal(err)
	}
	s := c.status(qvLate)
	for _, out := range []string{s.text.stdout, s.text.stderr, s.json.stdout, s.json.stderr} {
		for _, bad := range []string{"SECRET", "-restore.json", "\u001b", "\xff", "inner"} {
			if strings.Contains(out, bad) {
				t.Errorf("%q is printed:\n%s", bad, out)
			}
		}
	}
	if s.Code != 10 || strings.Join(s.names(), "|") != "notice drill restore-check-missing" {
		t.Errorf("(%d) %v", s.Code, s.names())
	}
	// the names are counted: the folder and the link are not plain files and the others are not reports
	if !strings.Contains(s.text.stdout, " files in drills/ are not valid restore reports\n") || s.warn() != "drills-not-reports" {
		t.Errorf("%q\n%s", s.warn(), s.text.stdout)
	}
}

// The limit of the listing: valid names beyond 64 are not read and say so; names of another form never take the place of a name of the
// form; a very large file is judged on its size and never read.
func qvManyReports(t *testing.T, fx *rcFixture) {
	t.Run("70 junk files that are older than the real report: the real one is read", func(t *testing.T) {
		c := qvNew(t, fx)
		c.writeReport(c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)))
		for i := 0; i < 70; i++ {
			c.write(fmt.Sprintf("drills/2020%02d%02dT100000Z-restore.json", i/28+1, i%28+1), []byte("junk"))
		}
		s := c.status(qvLate)
		if s.Code != 0 || len(s.Findings) != 0 || s.warn() != "drills-not-reports,drills-not-read" {
			t.Errorf("(%d) %v %q", s.Code, s.names(), s.warn())
		}
		if !strings.Contains(s.text.stdout, "  63 files in drills/ are not valid restore reports\n") || !strings.Contains(s.text.stdout, "  7 more names of restore reports in drills/ were not read\n") {
			t.Error(s.text.stdout)
		}
	})
	t.Run("70 files of another form never take the place of a report", func(t *testing.T) {
		c := qvNew(t, fx)
		c.writeReport(c.goodReport(qvT(2027, 1, 1), qvT(2027, 1, 1)))
		for i := 0; i < 70; i++ {
			c.write(fmt.Sprintf("drills/zzz%03d-restore.json", i), []byte("junk"))
		}
		s := c.status(qvLate)
		if s.Code != 10 || strings.Join(s.names(), "|") != "notice drill restore-check-old" || s.warn() != "drills-not-reports" {
			t.Errorf("(%d) %v %q", s.Code, s.names(), s.warn())
		}
		if !strings.Contains(s.text.stdout, "  70 files in drills/ are not valid restore reports\n") {
			t.Error(s.text.stdout)
		}
	})
	t.Run("more valid names than are read: the information says so, and the run does not fail", func(t *testing.T) {
		c := qvNew(t, fx)
		c.writeReport(c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)))
		for i := 0; i < 65; i++ {
			c.writeReport(qvReport(qvT(2099, 1, 1).Add(time.Duration(i)*time.Second), qvT(2099, 1, 1).Add(time.Duration(i)*time.Second), files.ReportPassed, fx.fingerprint, c.recordDigest()))
		}
		s := c.status(qvLate)
		if s.Code == 1 || !strings.Contains(s.warn(), "drills-not-read") {
			t.Errorf("(%d) %v %q", s.Code, s.names(), s.warn())
		}
	})
	t.Run("exactly one valid name beyond the limit is said once", func(t *testing.T) {
		c := qvNew(t, fx)
		c.writeReport(c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)))
		for i := 0; i < 64; i++ {
			c.write(fmt.Sprintf("drills/2020%02d%02dT100000Z-restore.json", i/28+1, i%28+1), []byte("junk"))
		}
		s := c.status(qvLate)
		if s.warn() != "drills-not-reports,drills-not-read" || !strings.Contains(s.text.stdout, "  1 more names of restore reports in drills/ were not read\n") || !strings.Contains(s.text.stdout, "  63 files in drills/ are not valid restore reports\n") {
			t.Errorf("%q\n%s", s.warn(), s.text.stdout)
		}
		d := qvNew(t, fx)
		d.writeReport(d.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)))
		for i := 0; i < 63; i++ {
			d.write(fmt.Sprintf("drills/2020%02d%02dT100000Z-restore.json", i/28+1, i%28+1), []byte("junk"))
		}
		if s := d.status(qvLate); strings.Contains(s.warn(), "drills-not-read") {
			t.Errorf("exactly 64 names are all read: %q", s.warn())
		}
	})
	t.Run("a very large file with the name of a report is judged by its size", func(t *testing.T) {
		c := qvNew(t, fx)
		c.writeReport(c.goodReport(qvT(2028, 5, 1), qvT(2028, 5, 1)))
		f, err := os.Create(c.path("drills/20280502T100000Z-restore.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(512 << 20); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		// no listing of the folders here: the file is half a gigabyte of zeros
		res := c.runPlain(qvLate, "--dir", c.bundle, "--output", "json", "status")
		if res.code != ExitOK || !strings.Contains(res.stderr, "warning: drills-not-reports") {
			t.Errorf("(%d) %q %s", int(res.code), res.stderr, res.stdout)
		}
	})
	t.Run("more names than the folder reader takes: the notice, not a failure", func(t *testing.T) {
		c := qvNew(t, fx)
		if err := os.MkdirAll(c.path("drills"), 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i <= fsx.MaxDirEntries; i++ {
			f, err := os.Create(filepath.Join(c.path("drills"), fmt.Sprintf("n%06d", i)))
			if err != nil {
				t.Fatal(err)
			}
			_ = f.Close()
		}
		c.addAttempt("20261121T000000Z-apply")
		res := c.runPlain(qvLate, "--dir", c.bundle, "--output", "json", "status")
		if res.code != ExitCritical || !strings.Contains(res.stdout, `"name":"drills-unreadable"`) || !strings.Contains(res.stdout, `"name":"20261121T000000Z-apply"`) {
			t.Errorf("(%d) %s", int(res.code), res.stdout)
		}
	})
}
