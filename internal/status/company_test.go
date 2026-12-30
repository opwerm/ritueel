//go:build linux

package status_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/status"
)

// The status of a company's bundle whose root is made on two root cards: every edge of a date, the card of the year,
// and that the bundle is only read. The bundles are made with software keys in the place of the cards.

// coSnapshot is every file of the folder with its bytes and mode.
func coSnapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %v %d", path, info.Mode(), info.ModTime().UnixNano())
		if !e.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, " %x", data)
		}
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func coRun(t *testing.T, dir string, now time.Time) *status.Result {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	before := coSnapshot(t, dir)
	r, err := status.Run(context.Background(), fsys, now)
	if err != nil {
		t.Fatal(err)
	}
	if coSnapshot(t, dir) != before {
		t.Fatal("status changed the bundle")
	}
	return r
}

// coFound are the findings of the names, each as "level name key object".
func coFound(r *status.Result, names ...string) []string {
	var out []string
	for _, f := range r.Findings {
		if len(names) == 0 || slices.Contains(names, f.Name) {
			out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s %s %s", f.Level, f.Kind, f.Name, f.Key, f.Object)))
		}
	}
	return out
}

func coMonths(t *testing.T, at time.Time, months int) time.Time {
	t.Helper()
	out, err := pki.AddMonths(at, months)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func coDue(r *status.Result) *status.Info {
	for i := range r.Info {
		if r.Info[i].Code == status.InfoRenewalDue {
			return &r.Info[i]
		}
	}
	return nil
}

func TestACompanyRootIsShown(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	r := coRun(t, b.Dir, companytest.Born.AddDate(0, 1, 0))
	if r.Company == nil || !r.Company.State.Made || r.Company.Open || r.Key != nil || len(r.Findings) != 0 || len(r.Info) != 0 {
		t.Fatalf("%+v %v %v", r.Company, r.Findings, r.Info)
	}
	c := r.Company.State
	ends := coMonths(t, companytest.Born, 36)
	listEnd := coMonths(t, companytest.Born, 13)
	if c.Name != "Example Co" || !c.Test || c.Sequence != 1 || !strings.HasPrefix(c.SetDir, "trust/1-") ||
		!c.SignedAt.Equal(companytest.Born) || !c.ListEnd.Equal(listEnd) {
		t.Errorf("%+v", c)
	}
	if len(c.Keys) != 2 || c.Keys[0].Label != "A" || c.Keys[1].Label != "B" || c.Keys[0].Card != "root-1" || c.Keys[1].Card != "root-2" {
		t.Fatalf("%+v", c.Keys)
	}
	for _, k := range c.Keys {
		if !k.CertificateEnd.Equal(ends) || !k.PrimaryEnd.Equal(ends) || !strings.HasSuffix(k.SignedIn, "-apply") || len(k.Pin) != 64 || len(k.Fingerprint) < 40 {
			t.Errorf("%+v", k)
		}
	}
	// a birth counts for both keys, and a tie goes to the lower label
	if c.Year != "A" || c.YearCard != "root-1" || c.FirstWhat != "the root list" || !c.First.Equal(listEnd) || c.Due ||
		!c.RenewalFrom.Equal(coMonths(t, listEnd, -4)) {
		t.Errorf("%+v", c)
	}
}

// A certificate root has no OpenPGP primary, so nothing is said of the end of one: not after the birth, and not when its certificate has ended.
func TestACertificateRootHasNoEndOfAPrimary(t *testing.T) {
	b := companytest.New(t)
	b.CertificateOnly = true
	b.Birth("A", "B")
	r := coRun(t, b.Dir, companytest.Born.AddDate(0, 1, 0))
	if r.Company == nil || !r.Company.State.Made || !r.Company.State.CertificateOnly || len(r.Findings) != 0 || len(r.Info) != 0 {
		t.Fatalf("%+v %v %v", r.Company, r.Findings, r.Info)
	}
	for _, k := range r.Company.State.Keys {
		if k.Fingerprint != "" || !k.PrimaryEnd.IsZero() || !k.CertificateEnd.Equal(coMonths(t, companytest.Born, 36)) {
			t.Errorf("%+v", k)
		}
	}
	r = coRun(t, b.Dir, companytest.Born.AddDate(4, 0, 0))
	if got := coFound(r, status.NameRootPrimaryEnds, status.NameRootPrimaryEnded); len(got) != 0 {
		t.Errorf("%v", got)
	}
	if got := coFound(r, status.NameRootCertificateEnded); len(got) != 2 {
		t.Errorf("%v", coFound(r))
	}
}

func TestTheRootListOfACompanyIsWarnedOfAt60And30And14Days(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	end := coMonths(t, companytest.Born, 13)
	before := func(days int) time.Time { return end.Add(-time.Duration(days) * 24 * time.Hour) }
	for _, x := range []struct {
		at   time.Time
		want string
	}{
		{before(60).Add(-time.Second), ""},
		{before(60), "notice root-list root-list-ends"},
		{before(30).Add(-time.Second), "notice root-list root-list-ends"},
		{before(30), "alert root-list root-list-ends"},
		{before(14).Add(-time.Second), "alert root-list root-list-ends"},
		{before(14), "critical root-list root-list-ends"},
		{end.Add(-time.Second), "critical root-list root-list-ends"},
		{end, "critical root-list root-list-ended"},
		{end.AddDate(1, 0, 0), "critical root-list root-list-ended"},
	} {
		r := coRun(t, b.Dir, x.at)
		got := strings.Join(coFound(r, status.NameRootListEnds, status.NameRootListEnded), "; ")
		if x.want != "" {
			x.want += "  root-list"
		}
		if got != x.want {
			t.Errorf("%s: %q, want %q", x.at.Format(time.RFC3339), got, x.want)
		}
		if got != "" && (r.Findings[0].ExpiresAt != end.Format(time.RFC3339) || r.Findings[0].DaysLeft == nil) {
			t.Errorf("%s: %+v", x.at.Format(time.RFC3339), r.Findings[0])
		}
	}
}

func TestARenewalOfACompanyIsSaidToBeDue(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	end := coMonths(t, companytest.Born, 13)
	from := coMonths(t, end, -4)
	if r := coRun(t, b.Dir, from.Add(-time.Second)); coDue(r) != nil || len(r.Findings) != 0 || r.Company.State.Due {
		t.Errorf("a second before: %v %v", r.Info, r.Findings)
	}
	r := coRun(t, b.Dir, from)
	due := coDue(r)
	if due == nil || len(r.Findings) != 0 || !r.Company.State.Due {
		t.Fatalf("on the day: %v %v", r.Info, r.Findings)
	}
	if due.From != from.Format(time.RFC3339) || due.At != end.Format(time.RFC3339) || due.Object != "the root list" {
		t.Errorf("%+v", due)
	}
}

func TestTheRootKeysOfACompanyAreWarnedOfAt6And3MonthsAnd30Days(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	end := coMonths(t, companytest.Born, 36)
	names := []string{status.NameRootCertificateEnds, status.NameRootCertificateEnded, status.NameRootPrimaryEnds, status.NameRootPrimaryEnded}
	all := func(level, verb string) string {
		if level == "" {
			return ""
		}
		var out []string
		for _, key := range []string{"A", "B"} {
			for _, what := range []string{"certificate", "primary"} {
				out = append(out, fmt.Sprintf("%s root root-%s-%s %s roots/%s", level, what, verb, key, key))
			}
		}
		return strings.Join(out, "; ")
	}
	within30 := end.Add(-status.Within30Days)
	for _, x := range []struct {
		at   time.Time
		want string
	}{
		{coMonths(t, end, -6).Add(-time.Second), ""},
		{coMonths(t, end, -6), all("notice", "ends")},
		{coMonths(t, end, -3).Add(-time.Second), all("notice", "ends")},
		{coMonths(t, end, -3), all("alert", "ends")},
		{within30.Add(-time.Second), all("alert", "ends")},
		{within30, all("critical", "ends")},
		{end.Add(-time.Second), all("critical", "ends")},
		{end, all("critical", "ended")},
	} {
		got := strings.Join(coFound(coRun(t, b.Dir, x.at), names...), "; ")
		if got != x.want {
			t.Errorf("%s: %q, want %q", x.at.Format(time.RFC3339), got, x.want)
		}
	}
}

func TestAfterARenewalOfACompanyTheOtherCardIsTheCardOfTheYear(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	renewal := b.Renew("A", companytest.Renewal{})
	at := companytest.Born.Add(336 * 24 * time.Hour)
	r := coRun(t, b.Dir, at)
	c := r.Company.State
	if c.Year != "B" || c.YearCard != "root-2" || c.Sequence != 2 || c.Due || len(r.Findings) != 0 {
		t.Fatalf("%+v %v", c, r.Findings)
	}
	a, other := c.Keys[0], c.Keys[1]
	if a.SignedIn != renewal.Folder || other.SignedIn == renewal.Folder || !a.CertificateEnd.After(other.CertificateEnd) || !a.PrimaryEnd.After(other.PrimaryEnd) {
		t.Errorf("%+v %+v", a, other)
	}
	// only the certificate and primary of the key that was not renewed are near their end then
	later := coMonths(t, other.CertificateEnd, -6)
	got := coFound(coRun(t, b.Dir, later), status.NameRootCertificateEnds, status.NameRootPrimaryEnds)
	want := []string{"notice root root-certificate-ends B roots/B", "notice root root-primary-ends B roots/B"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestAClockBeforeTheRootListOfACompanyJudgesNoDate(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	r := coRun(t, b.Dir, companytest.Born.Add(-status.ClockSkewTolerance-time.Second))
	if got := coFound(r); !slices.Equal(got, []string{"critical root clock-before-ceremony"}) || coDue(r) != nil {
		t.Errorf("%q %v", got, r.Info)
	}
	if r = coRun(t, b.Dir, companytest.Born.Add(-status.ClockSkewTolerance)); len(r.Findings) != 0 {
		t.Errorf("%v", r.Findings)
	}
}

func TestAHistoryOfACompanyThatDoesNotHoldShowsNothingOfTheRoot(t *testing.T) {
	b := companytest.New(t)
	birth := b.Birth("A", "B")
	p := filepath.Join(b.Dir, filepath.FromSlash(b.SetDir(birth)), "ca-bundle.pem")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := coRun(t, b.Dir, companytest.Born.AddDate(0, 1, 0))
	if r.Company != nil || r.Highest() != status.Critical || r.Findings[0].Kind != status.KindHistory {
		t.Errorf("%+v %v", r.Company, r.Findings)
	}
}

func TestStatusStopsWithItsContextInACompanysBundle(t *testing.T) {
	b := companytest.New(t)
	b.Birth("A", "B")
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := status.Run(ctx, fsys, companytest.Born); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}
