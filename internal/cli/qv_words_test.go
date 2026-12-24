//go:build linux

package cli

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// What is printed of a bundle in each phase: the exact words of each refusal, the plan of a second adoption, hostile names, and no path of the machine.

func qvScanPaths(t *testing.T, c *qvCase, what string, outs ...string) {
	t.Helper()
	for _, out := range outs {
		for _, bad := range []string{c.root, c.home, c.tmp, c.cwd, os.TempDir() + "/Test"} {
			if bad != "" && strings.Contains(out, bad) {
				t.Errorf("%s: a path of the machine, %q, in %q", what, bad, out)
			}
		}
	}
}

func TestQvTheWordsOfEachPhase(t *testing.T) {
	fx := rcAdopt(t, 0)
	now := apClock.Add(72 * time.Hour)
	name := "20261120T100000Z-apply"

	t.Run("an open attempt", func(t *testing.T) {
		const openStart = "ritueel: an attempt is open in history/20261120T100000Z-apply: the folder holds an attempt and no ceremony record, "
		for what, k := range map[string]struct {
			build func(c *qvCase)
			want  string
		}{
			"nothing stands from the stopped run": {func(c *qvCase) { c.remove(qvCeremony + "/record.json"); c.remove("roots"); c.remove("trust") },
				openStart + "so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder; after the close, apply can be run again in this bundle; nothing was written\n"},
			"a root file and a trust set stand": {func(c *qvCase) { c.remove(qvCeremony + "/record.json") },
				openStart + "and a root file or a trust set stands from the stopped run of history/20261120T100000Z-apply, so ritueel close cannot settle it yet and nothing can be applied to this bundle; nothing was written\n"},
			"another attempt that cannot be read": {func(c *qvCase) {
				c.remove(qvCeremony + "/record.json")
				c.remove("roots")
				c.remove("trust")
				c.write("history/20261121T000000Z-apply/attempt.json", []byte("{"))
			}, "ritueel: an attempt is open in history/20261120T100000Z-apply, history/20261121T000000Z-apply: the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder, unless a root file or a trust set stands from the stopped run of an adoption: closing that case is not built yet, and ritueel close refuses it (a change of the adopted key that left a trust set is closed all the same: the closing record lists its files); nothing was written\n"},
		} {
			c := qvNew(t, fx)
			k.build(c)
			r, reasons := c.planOnly(fx.export, now)
			if r.code != ExitRefused || !slices.Equal(reasons, []string{"unfinished-ceremony"}) || r.stderr != k.want {
				t.Errorf("%s: (%d, %v)\n%q\nwant\n%q", what, int(r.code), reasons, r.stderr, k.want)
			}
			qvScanPaths(t, c, what, r.stderr, r.stdout)
			_ = name
		}
	})

	t.Run("the files of the key are not what the record says", func(t *testing.T) {
		c := qvNew(t, fx)
		rcRewriteRecord(t, c.bundle, func(rec *files.Record, root *files.RootJSON) { root.Adopted = false })
		r, reasons := c.planOnly(fx.export, now)
		const want = "ritueel: the bundle holds a completed adoption, and the files of its key are not what the record says: the root file is not the one of the adopted key that the record names; nothing was written\n"
		if r.code != ExitRefused || !slices.Equal(reasons, []string{"key-state"}) || r.stderr != want {
			t.Errorf("(%d, %v, %q)", int(r.code), reasons, r.stderr)
		}
		qvScanPaths(t, c, "key-state", r.stderr, r.stdout)
	})

	t.Run("a name that stands is printed escaped, in the refusal and never in status", func(t *testing.T) {
		for _, k := range []struct{ file, shown string }{
			{"x\x1b[31m\u202e", `x\u001b[31m\u` + `202e`}, {"a\nb", `a\u000ab`}, {"q\"uote", `q"uote`}, {"\xff\xfe", `\xff\xfe`}, {"%s%d", `%s%d`},
		} {
			c := qvStandCase(t, fx, "first")
			c.write("roots/"+k.file, []byte("x"))
			r, reasons := c.planOnly(fx.export, now)
			want := "ritueel: roots/" + k.shown + " stands and no record lists it, so the bundle is not one that adopts a key; ritueel check history says what stands; nothing was written\n"
			if r.code != ExitRefused || !slices.Equal(reasons, []string{"files-stand"}) || r.stderr != want {
				t.Errorf("%q: (%d, %v)\n%q\nwant\n%q", k.file, int(r.code), reasons, r.stderr, want)
			}
			for i := 0; i < len(r.stderr); i++ {
				if b := r.stderr[i]; (b < 0x20 || b > 0x7e) && b != '\n' {
					t.Errorf("%q: a byte %#x beyond printable ASCII in %q", k.file, b, r.stderr)
					break
				}
			}
			s := c.status(now)
			if s.Code != 12 || strings.Join(s.names(), "|") != "critical history files-stand" || strings.Contains(s.text.stdout+s.json.stdout, "x\\u001b") || !strings.Contains(s.text.stdout, "critical: history files-stand: a root file or a trust set stands that no ceremony record lists\n") {
				t.Errorf("%q: status (%d) %v\n%s", k.file, s.Code, s.names(), s.text.stdout)
			}
			qvScanPaths(t, c, "files-stand", r.stderr, s.text.stdout, s.json.stdout)
		}
	})

}
