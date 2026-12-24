//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var qvEnd = time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC)

// qvClasses are the outcome classes of status, each as a way to make a case and the clock to run it at.
func qvClasses(t *testing.T, fx *rcFixture) map[string]struct {
	make func() *qvCase
	now  time.Time
	code int
} {
	attempt := func() *qvCase {
		c := qvNew(t, fx)
		c.addAttempt("20261121T000000Z-apply")
		return c
	}
	return map[string]struct {
		make func() *qvCase
		now  time.Time
		code int
	}{
		"done":     {func() *qvCase { return qvNew(t, fx) }, qvAdopted.Add(24 * time.Hour), 0},
		"notice":   {func() *qvCase { return qvNew(t, fx) }, qvLate, 10},
		"alert":    {func() *qvCase { return qvNew(t, fx) }, qvEnd.AddDate(0, -2, -25), 11},
		"critical": {attempt, qvAdopted.Add(24 * time.Hour), 12},
		"history":  {func() *qvCase { c := qvNew(t, fx); qvFlip(c, qvCeremony+"/plan.json"); return c }, qvLate, 12},
		"refused":  {func() *qvCase { return qvNotPersonal(t, fx) }, qvLate, 3},
		"failed":   {func() *qvCase { c := qvNew(t, fx); c.remove("history"); c.write("history", []byte("x")); return c }, qvLate, 1},
	}
}

// Status writes nothing anywhere, reads nothing but the bundle, and asks nothing of a terminal, for every class of outcome: the bundle, its
// parent, the temporary folder, the home and the working folder are identical after a run (c.run checks it for every run), and the output is
// the same when the bundle cannot be written and when the home, the temporary folder and the working folder are not there.
func qvNothingWritten(t *testing.T, fx *rcFixture) {
	for name, k := range qvClasses(t, fx) {
		t.Run(name, func(t *testing.T) {
			c := k.make()
			s := c.status(k.now)
			if s.Code != k.code {
				t.Fatalf("(%d) %v, want %d", s.Code, s.names(), k.code)
			}
			// the bundle cannot be written: files 0400, folders 0500
			c2 := k.make()
			qvReadOnly(t, c2)
			r := c2.status(k.now)
			if r.text.stdout != s.text.stdout && name != "failed" && name != "refused" {
				t.Errorf("a read-only bundle gives other words:\n%s\n%s", r.text.stdout, s.text.stdout)
			}
			if r.Code != s.Code {
				t.Errorf("read-only: (%d), want %d", r.Code, s.Code)
			}
			if name != "refused" && name != "failed" {
				// the same findings, byte for byte in the object, with no key directory and nothing in the home
				if r.json.stdout != s.json.stdout {
					t.Errorf("read-only object:\n%s\n%s", r.json.stdout, s.json.stdout)
				}
			}
			// the home, the temporary folder and the working folder are not there or cannot be read
			c3 := k.make()
			if err := os.Chmod(c3.cwd, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(c3.cwd, 0o755) })
			t.Setenv("HOME", filepath.Join(c3.root, "no-home"))
			t.Setenv("TMPDIR", filepath.Join(c3.root, "no-tmp"))
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(c3.root, "no-config"))
			t.Setenv("XDG_CACHE_HOME", filepath.Join(c3.root, "no-cache"))
			t.Setenv("XDG_RUNTIME_DIR", filepath.Join(c3.root, "no-runtime"))
			before := qvListing(t, c3.root)
			res := c3.runPlain(k.now, "--dir", c3.bundle, "--output", "json", "status")
			if res.stdout != s.json.stdout {
				t.Errorf("another environment, another output:\n%s\n%s", res.stdout, s.json.stdout)
			}
			crqSame(t, "status in another environment", before, qvListing(t, c3.root))
			for _, d := range []string{"no-home", "no-tmp", "no-config", "no-cache", "no-runtime"} {
				if _, err := os.Lstat(filepath.Join(c3.root, d)); err == nil {
					t.Errorf("%s was made", d)
				}
			}
		})
	}
}

// qvReadOnly makes every file of the case 0400 and every folder 0500, and gives the modes back when the case ends.
func qvReadOnly(t *testing.T, c *qvCase) {
	t.Helper()
	var all []string
	_ = filepath.WalkDir(c.bundle, func(p string, d os.DirEntry, err error) error {
		if err == nil {
			all = append(all, p)
		}
		return nil
	})
	for i := len(all) - 1; i >= 0; i-- {
		mode := os.FileMode(0o400)
		if st, err := os.Lstat(all[i]); err == nil && st.IsDir() {
			mode = 0o500
		} else if err == nil && st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.Chmod(all[i], mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, p := range all {
			if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink == 0 {
				_ = os.Chmod(p, 0o755)
			}
		}
	})
}

// Status does not need to write the bundle's own parent either: a parent that cannot be written is the same run.
func qvParentReadOnly(t *testing.T, fx *rcFixture) {
	c := qvNew(t, fx)
	want := c.status(qvLate)
	if err := os.Chmod(c.root, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(c.root, 0o755) })
	got := c.status(qvLate)
	if got.json.stdout != want.json.stdout || got.text.stdout != want.text.stdout {
		t.Error("a parent that cannot be written gives another output")
	}
}
