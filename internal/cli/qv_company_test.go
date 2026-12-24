//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"
)

// A bundle that is not personal behaves exactly as before: any record refuses a second apply, with the old words, and status refuses it.

const (
	qvCompanyOpen   = "an attempt is open in history/20261120T100000Z-apply: the folder holds an attempt and no ceremony record, so apply makes no plan and runs none until it is closed with ritueel close and the name of that folder, unless a root file or a trust set stands from the stopped run: closing that case is not built yet, and ritueel close refuses it; nothing was written"
	qvCompanyRecord = "this version makes the first apply only: the bundle has a ceremony record; the later applies are not built yet, and nothing was written"
)

func TestQvABundleThatIsNotPersonalKeepsItsWords(t *testing.T) {

	t.Run("a completed first apply, and a second", func(t *testing.T) {
		dir, keys := arBundle(t)
		c := qvWrap(t, dir)
		path, digest := arPlan(t, apClock, dir, "--key-dir", keys)
		if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", dir, "apply", path, "--key-dir", keys, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the first apply: (%d, %q)", int(r.code), r.stderr)
		}
		before := c.snapshot()
		r := apPlanOnly(t, apClock.Add(24*time.Hour), dir, "--output", "json", "--key-dir", keys)
		if r.code != ExitFailure || r.stderr != "ritueel: "+qvCompanyRecord+"\n" {
			t.Errorf("a second plan: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
		}
		crqSame(t, "a refused plan writes nothing", before, c.snapshot())
		s := c.status(apClock.Add(24 * time.Hour))
		if s.Code != 3 || strings.Join(s.Reasons, ",") != "not-personal" || len(s.Findings) != 0 {
			t.Errorf("status: (%d) %v %v", s.Code, s.Reasons, s.names())
		}
	})
}
