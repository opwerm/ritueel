//go:build linux

package cli

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Files that stand under roots/ or trust/ with no record that lists them.

type qvPlace struct {
	name string
	make func(c *qvCase, fp string)
}

func qvPlaces() []qvPlace {
	mk := func(rel string, data string) func(c *qvCase, fp string) {
		return func(c *qvCase, fp string) { c.write(rel, []byte(data)) }
	}
	dir := func(rel string) func(c *qvCase, fp string) {
		return func(c *qvCase, fp string) {
			if err := os.MkdirAll(c.path(rel), 0o755); err != nil {
				c.t.Fatal(err)
			}
		}
	}
	link := func(rel string) func(c *qvCase, fp string) {
		return func(c *qvCase, fp string) {
			if err := os.MkdirAll(c.path(rel[:strings.LastIndex(rel, "/")]), 0o755); err != nil {
				c.t.Fatal(err)
			}
			if err := os.Symlink("nowhere", c.path(rel)); err != nil {
				c.t.Fatal(err)
			}
		}
	}
	return []qvPlace{
		{"roots/A/root.json", mk("roots/A/root.json", "{}\n")},
		{"roots/B/root.json", mk("roots/B/root.json", "{}\n")},
		{"roots/A/other.txt", mk("roots/A/other.txt", "x")},
		{"roots/x.txt", mk("roots/x.txt", "x")},
		{"roots/lnk", link("roots/lnk")},
		{"roots/A/lnk", link("roots/A/lnk")},
		{"roots/A/sub (empty folder inside a folder)", dir("roots/A/sub")},
		{"roots/B (empty folder)", dir("roots/B")},
		{"roots (empty)", dir("roots")},
		{"roots/.rt-file (a temporary name)", mk("roots/.rt-file", "x")},
		{"roots/.rt-dir/x (a temporary folder)", mk("roots/.rt-dir/x", "x")},
		{"roots/A/.rt-x (a temporary name inside)", mk("roots/A/.rt-x", "x")},
		{"roots/.RT-file (a temporary name in capitals)", mk("roots/.RT-file", "x")},
		{"trust (empty)", dir("trust")},
		{"trust/1-abcd1234 (empty folder)", dir("trust/1-abcd1234")},
		{"trust/2-ffff0000/x.pgp", mk("trust/2-ffff0000/x.pgp", "x")},
		{"trust/x.txt (a file)", mk("trust/x.txt", "x")},
		{"trust/1-abcd1234/<fp>.asc alone", func(c *qvCase, fp string) { c.write("trust/1-abcd1234/"+fp+".asc", []byte("x")) }},
		{"trust/1-abcd1234/<fp>.pgp alone", func(c *qvCase, fp string) { c.write("trust/1-abcd1234/"+fp+".pgp", []byte("x")) }},
		{"trust/lnk", link("trust/lnk")},
		{"trust/.rt-file (a temporary name)", mk("trust/.rt-file", "x")},
		{"trust/.Rt-file (a temporary name in mixed case)", mk("trust/.Rt-file", "x")},
		{"trust/.rt-set/x.pgp (a temporary folder)", mk("trust/.rt-set/x.pgp", "x")},
	}
}

// What apply and status say of each place, for a bundle with no record and for one in which an attempt was closed: "ok" is a plan that is made, "stands"
// is the refusal files-stand with the path, and "history:<code>" is a history that fails its own check, which is said first.
var qvStandWant = map[string]string{
	"roots/A/root.json": "stands", "roots/B/root.json": "stands", "roots/A/other.txt": "stands", "roots/x.txt": "stands", "roots/lnk": "stands",
	"roots/A/lnk": "stands", "roots/A/sub (empty folder inside a folder)": "stands", "roots/B (empty folder)": "ok", "roots (empty)": "ok",
	"roots/.rt-file (a temporary name)": "ok", "roots/.rt-dir/x (a temporary folder)": "ok", "roots/A/.rt-x (a temporary name inside)": "ok",
	"roots/.RT-file (a temporary name in capitals)": "ok", "trust (empty)": "ok", "trust/1-abcd1234 (empty folder)": "history:trust-set-unlisted",
	"trust/2-ffff0000/x.pgp": "history:trust-set-unlisted", "trust/x.txt (a file)": "stands", "trust/1-abcd1234/<fp>.asc alone": "history:trust-set-unlisted",
	"trust/1-abcd1234/<fp>.pgp alone": "history:trust-set-unlisted", "trust/lnk": "history:unexpected-name", "trust/.rt-file (a temporary name)": "ok", "trust/.Rt-file (a temporary name in mixed case)": "ok",
	"trust/.rt-set/x.pgp (a temporary folder)": "ok",
}

// qvStandCase makes the bundle of a phase: "first" has no record, "closed-only" has the closing record of a stopped adoption.
func qvStandCase(t *testing.T, fx *rcFixture, kind string) *qvCase {
	t.Helper()
	if kind == "first" {
		c := qvNew(t, fx)
		for _, d := range []string{"history", "roots", "trust"} {
			c.remove(d)
		}
		return c
	}
	rc := clStopped(t, fx, false)
	c := qvWrap(t, rc.bundle)
	if r := qtDo(t, qvCallAt(apClock.Add(48*time.Hour)), "--dir", c.bundle, "close", clName(t, rc), "--reason", "stopped", "--confirm", fx.planDigest); r.code != ExitOK {
		t.Fatalf("close: (%d, %q)", int(r.code), r.stderr)
	}
	return c
}

func qvFilesStand(t *testing.T, fx *rcFixture) {
	now := apClock.Add(10 * 24 * time.Hour)
	for _, kind := range []string{"first", "closed-only"} {
		for _, p := range qvPlaces() {
			t.Run(kind+" "+p.name, func(t *testing.T) {
				want, ok := qvStandWant[p.name]
				if !ok {
					t.Fatal("no expectation")
				}
				c := qvStandCase(t, fx, kind)
				p.make(c, fx.fingerprint)
				r, reasons := c.planOnly(fx.export, now)
				s := c.status(now)
				switch want {
				case "ok":
					if r.code != ExitOK || len(s.Findings) != 0 || s.Code != 0 {
						t.Errorf("plan (%d, %v, %q), status %d %v", int(r.code), reasons, r.stderr, s.Code, s.names())
					}
				case "stands":
					path := strings.SplitN(p.name, " ", 2)[0]
					if r.code != ExitRefused || !slices.Equal(reasons, []string{"files-stand"}) ||
						r.stderr != "ritueel: "+path+" stands and no record lists it, so the bundle is not one that adopts a key; ritueel check history says what stands; nothing was written\n" {
						t.Errorf("plan (%d, %v, %q)", int(r.code), reasons, r.stderr)
					}
					if s.Code != 12 || strings.Join(s.names(), "|") != "critical history files-stand" || strings.Contains(s.text.stdout, "nothing is due") ||
						!strings.Contains(s.text.stdout, "critical: history files-stand: ") {
						t.Errorf("status %d %v\n%s", s.Code, s.names(), s.text.stdout)
					}
					if h := c.run(now, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
						t.Errorf("check history (%d)", int(h.code))
					}
				default:
					code := strings.TrimPrefix(want, "history:")
					if r.code != ExitRefused || !slices.Equal(reasons, []string{code}) || s.Code != 12 || !s.has("critical history "+code) || s.has("critical history files-stand") {
						t.Errorf("plan (%d, %v), status %d %v", int(r.code), reasons, s.Code, s.names())
					}
				}
			})
		}
	}
}

// roots/ or trust/ that is a file or a link is no folder that can be listed: apply is refused as a failure and status is not quiet.
func qvFoldersThatAreNot(t *testing.T, fx *rcFixture) {
	now := apClock.Add(10 * 24 * time.Hour)
	for _, kind := range []string{"first", "closed-only"} {
		for _, k := range []struct {
			name   string
			make   func(c *qvCase)
			folder string
		}{
			{"roots is a file", func(c *qvCase) { c.write("roots", []byte("x")) }, "roots"},
			{"roots is a link to a folder", func(c *qvCase) {
				if err := os.MkdirAll(c.path("elsewhere"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("elsewhere", c.path("roots")); err != nil {
					t.Fatal(err)
				}
			}, "roots"},
			{"roots is a dangling link", func(c *qvCase) {
				if err := os.Symlink("nowhere", c.path("roots")); err != nil {
					t.Fatal(err)
				}
			}, "roots"},
			{"trust is a file", func(c *qvCase) { c.write("trust", []byte("x")) }, "trust"},
			{"trust is a link to a folder", func(c *qvCase) {
				if err := os.MkdirAll(c.path("elsewhere"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("elsewhere", c.path("trust")); err != nil {
					t.Fatal(err)
				}
			}, "trust"},
		} {
			t.Run(kind+" "+k.name, func(t *testing.T) {
				c := qvStandCase(t, fx, kind)
				k.make(c)
				r, reasons := c.planOnly(fx.export, now)
				s := c.status(now)
				if r.code != ExitFailure || len(reasons) != 0 {
					t.Errorf("plan (%d, %v, %q)", int(r.code), reasons, r.stderr)
				}
				if k.folder == "roots" {
					if !strings.Contains(r.stderr, "the folder roots/ cannot be listed") || s.Code != 12 || strings.Join(s.names(), "|") != "critical root key-state-not-verified" {
						t.Errorf("roots: %q; status (%d) %v", r.stderr, s.Code, s.names())
					}
				} else if s.Code != 1 {
					t.Errorf("trust: status %d %v", s.Code, s.names())
				}
			})
		}
	}
}
