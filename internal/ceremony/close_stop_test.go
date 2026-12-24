package ceremony_test

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// What a stop says about closing, and what close then does, agree: for a cut at every write of the run of an adoption, the words name ritueel close
// exactly when close does not refuse the attempt, say that closing is not built yet exactly when close refuses it as set-stands, and say neither
// when no attempt stands or a record settles it. The fake store keeps the run quick.
func TestWhatAStopSaysAboutClosingAndWhatCloseDoesAgree(t *testing.T) {
	base := qsBaselineOf(t, true)
	named, refusedSet, notOpen, closedOK := 0, 0, 0, 0
	for at := 1; at <= len(base.writes); at++ {
		w := qsWNew(t, true, true, false)
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
		_, err := w.run()
		what := fmt.Sprintf("a cut at write %d of %d (%s)", at, len(base.writes), base.writes[at-1])
		if err == nil || w.fsst.fired == "" {
			t.Errorf("%s: the cut did not stop the run", what)
			continue
		}
		msg, name, d := err.Error(), w.f.plan.Name, w.disk()
		promise := strings.Contains(msg, "ritueel close "+name+` --reason "<why>"`)
		notBuilt := strings.Contains(msg, "closing an open attempt after which one stands is not built yet, so ritueel close refuses it if one stands") ||
			strings.Contains(msg, "closing an attempt after which one stands is not built yet, so ritueel close refuses it if one stands")
		if promise && notBuilt {
			t.Errorf("%s: the words promise close and say that it is not built: %s", what, msg)
		}
		if strings.Contains(msg, "delete it") || strings.Contains(msg, "delete by hand") || strings.Contains(msg, "closes an attempt is not built") {
			t.Errorf("%s: %s", what, msg)
		}
		wr, werr := fsx.Open(w.bundleDir())
		if werr != nil {
			t.Fatal(werr)
		}
		closed, cerr := ceremony.Close(w.ctx, ceremony.CloseIn{
			Writer: wr, Env: ceremony.Env{Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }, Out: ceremony.NewConsole(io.Discard, io.Discard)},
			Ceremony: name, Reason: "the test", Confirm: ceremony.Confirm{Flag: true, Digest: w.f.plan.SHA256},
		})
		_ = wr.Close()
		var ref *ceremony.RefusedError
		reason := ""
		if errors.As(cerr, &ref) {
			reason = ref.Reasons[0]
		}
		switch {
		case !d.attempt:
			notOpen++
			if promise || notBuilt || reason != ceremony.ReasonNoAttempt {
				t.Errorf("%s: no attempt stands: promise %v, not built %v, close: %v", what, promise, notBuilt, cerr)
			}
		case d.record:
			notOpen++
			if promise || notBuilt || reason != ceremony.ReasonAlreadyResolved {
				t.Errorf("%s: a record settles it: promise %v, not built %v, close: %v", what, promise, notBuilt, cerr)
			}
		case promise:
			named++
			closedOK++
			if cerr != nil || closed == nil {
				t.Errorf("%s: the words name close and close refuses: %v\n%s", what, cerr, msg)
			}
		default:
			// the words say that close refuses the attempt if a root file or a trust set stands, and name no way to close it
			if !notBuilt {
				t.Errorf("%s: the words neither promise close nor say that it refuses\n%s", what, msg)
			}
			stands := d.rootJSON || d.setDir
			switch {
			case stands && reason != ceremony.ReasonSetStands:
				t.Errorf("%s: a root file or a trust set stands, and close does %v (%v)", what, reason, cerr)
			case !stands && reason == ceremony.ReasonSetStands:
				t.Errorf("%s: nothing stands, and close refuses it as set-stands", what)
			case stands:
				refusedSet++
			default:
				closedOK++
			}
		}
		if cerr == nil {
			fsys, ferr := fsx.OpenFS(w.bundleDir())
			if ferr != nil {
				t.Fatal(ferr)
			}
			rep, herr := history.Check(w.ctx, fsys)
			_ = fsys.Close()
			if herr != nil || !rep.Clean() {
				t.Errorf("%s: the history after the close: %v", what, herr)
			}
		}
	}
	if named == 0 || refusedSet == 0 || notOpen == 0 || closedOK == 0 {
		t.Errorf("the cuts did not reach every kind of stop: named %d, set stands %d, not open %d", named, refusedSet, notOpen)
	}
	t.Logf("%d cuts: close named and run %d, refused as set-stands %d, nothing to close %d", len(base.writes), closedOK, refusedSet, notOpen)
}
