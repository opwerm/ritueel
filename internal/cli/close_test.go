//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// close through the command and through the writer, on a bundle whose adoption stopped. The adoption is real; the stop is made by taking away what
// the stopped run had not written yet. The names start with cl.

// clStopped makes a copy of the adopted bundle that looks as the bundle of a run that stopped after its signatures: the attempt, the plan and the two
// journals stand, and the transcript, the artifacts and the record are not there. With early the journal of signatures is empty, as of a run that stopped
// before the first signature.
func clStopped(t *testing.T, fx *rcFixture, early bool) *rcCase {
	t.Helper()
	c := fx.copy(t)
	ceremonyDir := filepath.Dir(rcRecordFile(t, c.bundle))
	for _, p := range []string{filepath.Join(ceremonyDir, "record.json"), filepath.Join(c.bundle, "roots"), filepath.Join(c.bundle, "trust")} {
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	if early {
		if err := os.WriteFile(filepath.Join(ceremonyDir, "signatures.jsonl"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func clName(t *testing.T, c *rcCase) string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(c.bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "-apply") {
			return e.Name()
		}
	}
	t.Fatal("no ceremony folder")
	return ""
}

// clClosings lists the folders of history that are closing ceremonies or leftovers of a cut, by name.
func clHistory(t *testing.T, c *rcCase) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(c.bundle, "history"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func clHistoryClean(t *testing.T, c *rcCase) string {
	t.Helper()
	r := qtDo(t, nil, "--dir", c.bundle, "check", "history")
	if r.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	return r.stdout
}

func clClose(t *testing.T, c *rcCase, name, digest string, extra ...string) result {
	t.Helper()
	args := []string{"--dir", c.bundle}
	args = append(args, extra...)
	args = append(args, "close", name, "--reason", "the run was stopped")
	if digest != "" {
		args = append(args, "--confirm", digest)
	}
	call := qtNewCall()
	call.Now = apClock.Add(48 * time.Hour)
	return qtDo(t, call, args...)
}

func TestCloseSettlesAStoppedAttemptAndNothingElse(t *testing.T) {
	fx := rcAdopt(t, 0)

	t.Run("after the signatures: the journals are printed, one closing record is written, and the history is clean", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		if h := qtDo(t, nil, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
			t.Fatalf("the stopped bundle is not clean: (%d, %q)", int(h.code), h.stderr)
		}
		before := rcListing(t, c.bundle)
		res := clClose(t, c, name, fx.planDigest, "--output", "json")
		if res.code != ExitOK {
			t.Fatalf("(%d, %q, %q)", int(res.code), res.stdout, res.stderr)
		}
		obj := apObject(t, res.stdout)
		closes, _ := obj["closes"].(map[string]any)
		rec, _ := obj["record"].(map[string]any)
		if obj["command"] != "close" || closes["ceremony"] != name || len(closes["attempt_sha256"].(string)) != 64 || rec == nil || obj["ceremony"] == nil {
			t.Fatalf("the object: %v", obj)
		}
		folder := obj["ceremony"].(string)
		if want := "20261120T100000Z-close-" + closes["attempt_sha256"].(string)[:8]; folder != want {
			t.Errorf("the folder %q, want %q", folder, want)
		}
		if rec["path"] != "history/"+folder+"/record.json" {
			t.Errorf("record %v", rec)
		}
		// the bundle gained one folder, with the transcript and the record, and nothing else changed
		after := rcListing(t, c.bundle)
		var added []string
		old := map[string]bool{}
		for _, l := range before {
			old[l] = true
		}
		for _, l := range after {
			if !old[l] && !strings.HasPrefix(l, ". ") && !strings.HasPrefix(l, "history ") {
				added = append(added, strings.Fields(l)[0])
			}
		}
		if strings.Join(added, ",") != "history/"+folder+",history/"+folder+"/record.json,history/"+folder+"/transcript.txt" {
			t.Errorf("added %v", added)
		}
		data, err := os.ReadFile(filepath.Join(c.bundle, "history", folder, "record.json"))
		if err != nil {
			t.Fatal(err)
		}
		r, err := files.ReadRecord(data)
		if err != nil {
			t.Fatal(err)
		}
		if r.Command != "close" || r.Outcome != "closed" || r.Closes.Reason != "the run was stopped" || r.Closes.Ceremony != name || r.Root != nil || r.PlanSHA256 != "" ||
			r.Confirmation.By != "flag" || r.Ceremony != folder || r.PrevRecordSHA256 != "" || r.AttemptSHA256 != "" || len(r.Artifacts) != 0 {
			t.Errorf("the record: %+v", r)
		}
		t.Logf("the closing record as written:\n%s", data)
		clHistoryClean(t, c)
		// the text of the same close on a second stopped copy
		d := clStopped(t, fx, false)
		text := clClose(t, d, clName(t, d), fx.planDigest)
		if text.code != ExitOK {
			t.Fatalf("(%d, %q)", int(text.code), text.stderr)
		}
		t.Logf("close, after the signatures:\nSTDERR:\n%s\nSTDOUT:\n%s", text.stderr, text.stdout)
		t.Logf("JSON:\n%s", res.stdout)
		for _, line := range []string{
			"closing the attempt of the ceremony history/" + name + ": the attempt is ",
			"the reason given: the run was stopped\n",
			"the journal of births lists 0 keys\n",
			"the journal of signatures lists ",
			"of the kind primary-revocation",
			"the signatures of the user IDs of an adoption lived only in the certificate that was never written, so no file of the bundle holds them\n",
			"each revocation signature in the journal may have an encrypted revocation file in the key directory of the stopped run",
			"this command did not look at any key directory\n",
			"the journals show what was recorded; a signature that was made just before the stop may have no line\n",
			"the reason is stored in the ceremony record of the bundle, and whoever reads the bundle reads it: put no secret and no private detail in it\n",
			"the plan of this ceremony is never run again, and ritueel apply refuses it\n",
			"to try again, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan; nothing is to be deleted or changed in the history by hand\n",
			"the key directory of the stopped run may hold an encrypted copy of the key under the passphrase chosen then and revocation files that no record lists; it is not to be used as the copy for the restore check\n",
		} {
			if !strings.Contains(text.stderr, line) {
				t.Errorf("the lines lack %q:\n%s", line, text.stderr)
			}
		}
		if !strings.HasPrefix(text.stdout, "history: 1 ceremony records, end ") {
			t.Errorf("standard output: %q", text.stdout)
		}
		for _, bad := range []string{d.keys, d.root, adNewPass} {
			if strings.Contains(text.stderr+text.stdout, bad) {
				t.Errorf("an output holds %q", bad)
			}
		}
	})

	t.Run("before the first signature", func(t *testing.T) {
		c := clStopped(t, fx, true)
		res := clClose(t, c, clName(t, c), fx.planDigest)
		if res.code != ExitOK || !strings.Contains(res.stderr, "the journal of signatures lists 0 signatures\n") {
			t.Fatalf("(%d, %q)", int(res.code), res.stderr)
		}
		t.Logf("close, before the signatures:\n%s", res.stderr)
		clHistoryClean(t, c)
	})

	t.Run("the confirmation: typed at a terminal, a wrong digest, and no way to type", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		before := rcListing(t, c.bundle)
		run := func(stdin string, terminal bool, extra ...string) result {
			call := qtNewCall()
			call.Now, call.Stdin, call.StdinIsTerminal = apClock, strings.NewReader(stdin), terminal
			return qtDo(t, call, append([]string{"--dir", c.bundle, "close", name, "--reason", "why"}, extra...)...)
		}
		for name, r := range map[string]result{
			"a wrong digest":             run("", false, "--confirm", strings.Repeat("0", 64)),
			"no terminal, no --confirm":  run("", false),
			"the wrong characters typed": run("00000000\n", true),
			"seven characters typed":     run(fx.planDigest[:7]+"\n", true),
			"nothing typed":              run("", true),
		} {
			if r.code != ExitNotConfirmed {
				t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
			}
		}
		crqSame(t, "unconfirmed closes", before, rcListing(t, c.bundle))
		// the whole digest typed is a line that is judged, with the normal words, and not a failure to read a line
		for name, line := range map[string]string{"the whole digest typed": fx.planDigest + "\n", "the whole digest typed, CRLF": fx.planDigest + "\r\n"} {
			r := run(line, true)
			if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "not confirmed: what was typed is not the first 8 characters of the plan digest") || strings.Contains(r.stderr, "no line of at most") {
				t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
			}
		}
		if r := run(strings.Repeat("a", 65)+"\n", true); r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "no line of at most 64 bytes was read") {
			t.Errorf("a line of 65 bytes: (%d, %q)", int(r.code), r.stderr)
		}
		crqSame(t, "unconfirmed closes, whole digest", before, rcListing(t, c.bundle))
		if r := run(strings.ToUpper(fx.planDigest[:8])+"\n", true); r.code != ExitOK || !strings.Contains(r.stderr, "confirmed by typing the first 8 characters of the plan digest") {
			t.Errorf("typed: (%d, %q)", int(r.code), r.stderr)
		}
		clHistoryClean(t, c)
	})

	// apply refuses a clock behind the ceremony time of its plan, with no tolerance, and so does close: the closing record would be dated before the
	// attempt that it settles.
	t.Run("a clock before the ceremony that is closed is refused as clock-behind before the confirmation, and nothing is written", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		before := rcListing(t, c.bundle)
		for what, now := range map[string]time.Time{
			"a second before":   apClock.Add(-time.Second),
			"a day before":      apClock.Add(-24 * time.Hour),
			"the year 1969":     time.Date(1969, 7, 20, 20, 17, 0, 0, time.UTC),
			"the year 1 (zero)": time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC),
		} {
			call := qtNewCall()
			call.Now = now
			r := qtDo(t, call, "--dir", c.bundle, "--output", "json", "close", name, "--reason", "why", "--confirm", fx.planDigest)
			o := apObject(t, r.stdout)
			if r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[clock-behind]" || !strings.Contains(r.stderr, "the clock of this machine is before the ceremony it closes; set the clock; nothing was written") {
				t.Errorf("%s: (%d, %q) %v", what, int(r.code), r.stderr, o["reasons"])
			}
			if strings.Contains(r.stderr, "confirmed") {
				t.Errorf("%s: the confirmation was asked before the clock was judged: %q", what, r.stderr)
			}
		}
		crqSame(t, "a clock that is behind writes nothing", before, rcListing(t, c.bundle))
		// the time of the ceremony itself is not before it
		call := qtNewCall()
		call.Now = apClock
		if r := qtDo(t, call, "--dir", c.bundle, "close", name, "--reason", "why", "--confirm", fx.planDigest); r.code != ExitOK {
			t.Errorf("at the ceremony time: (%d, %q)", int(r.code), r.stderr)
		}
		clHistoryClean(t, c)
	})

	t.Run("the refusals, each with nothing written", func(t *testing.T) {
		c := clStopped(t, fx, false)
		before := rcListing(t, c.bundle)
		refuse := func(what, ceremonyName, code, words string, args ...string) {
			t.Helper()
			r := clClose(t, c, ceremonyName, fx.planDigest, append([]string{"--output", "json"}, args...)...)
			o := apObject(t, r.stdout)
			if r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "["+code+"]" || !strings.Contains(r.stderr, words) {
				t.Errorf("%s: (%d, %q) %v", what, int(r.code), r.stderr, o["reasons"])
			}
		}
		refuse("a ceremony that is not there", "20260101T000000Z-apply", "no-attempt", "there is no ceremony history/20260101T000000Z-apply in this bundle")
		refuse("a name that is no folder", "../x", "no-attempt", "is not the name of a ceremony folder")
		crqSame(t, "the refusals", before, rcListing(t, c.bundle))
		// a plan that is not the plan of the attempt
		d := clStopped(t, fx, false)
		dn := clName(t, d)
		if err := os.WriteFile(filepath.Join(d.bundle, "history", dn, "plan.json"), []byte(`{"version":1}`), 0o644); err != nil {
			t.Fatal(err)
		}
		r := clClose(t, d, dn, fx.planDigest, "--output", "json")
		o := apObject(t, r.stdout)
		if r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[attempt-damaged]" {
			t.Errorf("a damaged plan: (%d, %q) %v", int(r.code), r.stderr, o["reasons"])
		}
		// a stopped run that left its trust set and root file standing
		s := fx.copy(t)
		if err := os.Remove(rcRecordFile(t, s.bundle)); err != nil {
			t.Fatal(err)
		}
		sr := clClose(t, s, clName(t, s), fx.planDigest, "--output", "json")
		so := apObject(t, sr.stdout)
		if sr.code != ExitRefused || fmt.Sprint(so["reasons"]) != "[set-stands]" || !strings.Contains(sr.stderr, "closing that case is not built yet") {
			t.Errorf("set-stands: (%d, %q) %v", int(sr.code), sr.stderr, so["reasons"])
		}
		if n := strings.Count(sr.stderr, "nothing was written"); n != 1 {
			t.Errorf("set-stands says \"nothing was written\" %d times: %q", n, sr.stderr)
		}
		// an attempt that a record settles
		done := fx.copy(t)
		rr := clClose(t, done, clName(t, done), fx.planDigest, "--output", "json")
		ro := apObject(t, rr.stdout)
		if rr.code != ExitRefused || fmt.Sprint(ro["reasons"]) != "[already-resolved]" {
			t.Errorf("already resolved: (%d, %q) %v", int(rr.code), rr.stderr, ro["reasons"])
		}
		// a history that does not hold
		broken := fx.copy(t)
		_ = os.Remove(filepath.Join(broken.bundle, "roots", "A", "root.json"))
		br := clClose(t, broken, clName(t, broken), fx.planDigest, "--output", "json")
		bo := apObject(t, br.stdout)
		if br.code != ExitRefused || fmt.Sprint(bo["reasons"]) != "[history]" || !strings.Contains(br.stderr, "ritueel check history") {
			t.Errorf("a history that does not hold: (%d, %q) %v", int(br.code), br.stderr, bo["reasons"])
		}
		// a closed attempt is resolved, and a second close says so
		again := clStopped(t, fx, false)
		an := clName(t, again)
		if r := clClose(t, again, an, fx.planDigest); r.code != ExitOK {
			t.Fatalf("(%d, %q)", int(r.code), r.stderr)
		}
		second := clClose(t, again, an, fx.planDigest, "--output", "json")
		if so := apObject(t, second.stdout); second.code != ExitRefused || fmt.Sprint(so["reasons"]) != "[already-resolved]" {
			t.Errorf("the second close: (%d, %q) %v", int(second.code), second.stderr, so["reasons"])
		}
	})

	t.Run("the reason: held to its rules, and printed escaped", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		before := rcListing(t, c.bundle)
		for why, reason := range map[string]string{
			"empty": "", "blank": "   ", "long": strings.Repeat("a", 201), "a line break": "a\nb", "a control code": "a\x07b",
			"not UTF-8": "a\xffb", "a bidirectional control": "a\u202eb",
		} {
			r := qtDo(t, nil, "--dir", c.bundle, "close", name, "--reason", reason, "--confirm", fx.planDigest)
			if r.code != ExitUsage {
				t.Errorf("%s: (%d, %q)", why, int(r.code), r.stderr)
			}
		}
		for why, args := range map[string][]string{
			"no --reason": {"close", name, "--confirm", fx.planDigest},
			"no name":     {"close", "--reason", "x", "--confirm", fx.planDigest},
			"two names":   {"close", name, name, "--reason", "x"},
			"two reasons": {"close", name, "--reason", "x", "--reason", "y"},
		} {
			if r := qtDo(t, nil, append([]string{"--dir", c.bundle}, args...)...); r.code != ExitUsage {
				t.Errorf("%s: (%d, %q)", why, int(r.code), r.stderr)
			}
		}
		crqSame(t, "usage errors", before, rcListing(t, c.bundle))
		r := qtDo(t, nil, "--dir", c.bundle, "close", name, "--reason", "  the stick was lost é  ", "--confirm", fx.planDigest)
		if r.code != ExitOK || !strings.Contains(r.stderr, `the reason given: the stick was lost \u00e9`+"\n") {
			t.Errorf("(%d, %q)", int(r.code), r.stderr)
		}
	})

	t.Run("a cut after every write step leaves the bundle as it was, and the next close succeeds", func(t *testing.T) {
		count := &clCount{}
		probe := clStopped(t, fx, false)
		pn := clName(t, probe)
		if _, err := clCloseThrough(t, probe, pn, fx.planDigest, count, 0); err != nil {
			t.Fatal(err)
		}
		steps := count.n
		if steps < 6 {
			t.Fatalf("only %d write steps were counted", steps)
		}
		for at := 1; at <= steps; at++ {
			c := clStopped(t, fx, false)
			name := clName(t, c)
			before := clVisible(t, c)
			_, err := clCloseThrough(t, c, name, fx.planDigest, &clCount{}, at)
			if err == nil {
				t.Errorf("a cut at the step %d did not stop the close", at)
				continue
			}
			// the bundle is as it was, or closed: seen by a reader that skips the temporary names
			now := clVisible(t, c)
			closed := len(now) == len(before)+1
			if closed && !strings.Contains(err.Error(), "the closing record was written and the attempt is settled, but the flush of the folder history/ after it failed") {
				t.Errorf("a cut at the step %d left it closed, and the words say: %v", at, err)
			}
			if !closed && !strings.Contains(err.Error(), "no closing record was written; a temporary folder may stand in history/, which every reader skips; the same close can be run again") {
				t.Errorf("a cut at the step %d left it as it was, and the words say: %v", at, err)
			}
			if !closed && strings.Join(now, "|") != strings.Join(before, "|") {
				t.Errorf("a cut at the step %d: %v, before %v", at, now, before)
			}
			if !closed {
				if h := qtDo(t, nil, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
					t.Errorf("a cut at the step %d: check history (%d, %q)", at, int(h.code), h.stderr)
				}
			}
			// the same close, run again, succeeds; the tool says nothing about deleting
			second := clClose(t, c, name, fx.planDigest, "--output", "json")
			if closed {
				if second.code != ExitRefused {
					t.Errorf("a cut at the step %d left it closed: (%d, %q)", at, int(second.code), second.stderr)
				}
			} else if second.code != ExitOK {
				t.Errorf("a cut at the step %d, then close: (%d, %q)", at, int(second.code), second.stderr)
			}
			if strings.Contains(second.stderr, "delete") && !strings.Contains(second.stderr, "nothing is to be deleted") {
				t.Errorf("the lines tell to delete: %q", second.stderr)
			}
			clHistoryClean(t, c)
		}
	})

	// The plan was made against a bundle with no ceremony record, and the bundle holds the closing record now: the refusal as stale comes before
	// the one as used (the code plan-used is for a plan that is not stale), and either way nothing is written.
	t.Run("two closes of one attempt cannot both write: the one that comes second is refused as already resolved", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		count := &clCount{}
		var first result
		count.onStep = func(n int) {
			if n == 1 {
				// the first close runs to its end between the reads of the second and its first write
				first = clClose(t, c, name, fx.planDigest)
			}
		}
		_, err := clCloseThrough(t, c, name, fx.planDigest, count, 0, apClock.Add(100*24*time.Hour))
		var refused *ceremony.RefusedError
		if first.code != ExitOK || !errors.As(err, &refused) || refused.Reasons[0] != ceremony.ReasonAlreadyResolved ||
			!strings.Contains(err.Error(), "is no longer an open attempt: something settled it while this close ran; no closing record was written; a temporary folder may stand in history/, which every reader skips; the same close can be run again") {
			t.Fatalf("first (%d), second: %v", int(first.code), err)
		}
		var closings []string
		for _, n := range clVisible(t, c) {
			if strings.Contains(n, "-close-") {
				closings = append(closings, n)
			}
		}
		if len(closings) != 1 {
			t.Errorf("closing folders: %v", closings)
		}
		clHistoryClean(t, c)
		// any later close is the same refusal, with fixed words
		later := clClose(t, c, name, fx.planDigest, "--output", "json")
		if o := apObject(t, later.stdout); later.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[already-resolved]" {
			t.Errorf("a later close: (%d, %q)", int(later.code), later.stderr)
		}
	})

	t.Run("a second look at the history that fails is a fault of the run, and does not say that something stands at the name", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		ab, _ := os.ReadFile(filepath.Join(c.bundle, "history", name, "attempt.json"))
		taken := filepath.Join(c.bundle, "history", "20261120T100000Z-close-"+files.Digest(ab)[:8])
		ctx, cancel := context.WithCancel(context.Background())
		count := &clCount{}
		count.onFinalRename = func() {
			// something appears at the name after the first look, and the second look is cancelled
			_ = os.Mkdir(taken, 0o755)
			cancel()
		}
		_, err := clCloseThroughCtx(ctx, t, c, name, fx.planDigest, count, 0)
		var refused *ceremony.RefusedError
		if err == nil || errors.As(err, &refused) || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "stands at the name") {
			t.Errorf("%v", err)
		}
	})

	t.Run("a plan or an attempt that does not match the ceremony named is refused as damaged", func(t *testing.T) {
		for name, edit := range map[string]func(plan *files.Plan, attempt *files.Attempt){
			"the plan of another ceremony":            func(p *files.Plan, a *files.Attempt) { p.Ceremony = "20260101T000000Z-apply" },
			"another root in the attempt":             func(p *files.Plan, a *files.Attempt) { a.Root = "B" },
			"a root in the attempt, none in the plan": func(p *files.Plan, a *files.Attempt) { p.Root = nil },
		} {
			c := clStopped(t, fx, false)
			cn := clName(t, c)
			dir := filepath.Join(c.bundle, "history", cn)
			pb, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
			ab, _ := os.ReadFile(filepath.Join(dir, "attempt.json"))
			plan, err := files.ReadPlan(pb)
			if err != nil {
				t.Fatal(err)
			}
			attempt, err := files.ReadAttempt(ab)
			if err != nil {
				t.Fatal(err)
			}
			edit(plan, attempt)
			npb, err := plan.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			attempt.PlanSHA256 = files.Digest(npb)
			nab, err := attempt.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "plan.json"), npb, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "attempt.json"), nab, 0o644); err != nil {
				t.Fatal(err)
			}
			before := rcListing(t, c.bundle)
			r := clClose(t, c, cn, files.Digest(npb), "--output", "json")
			if o := apObject(t, r.stdout); r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[attempt-damaged]" {
				t.Errorf("%s: (%d, %q) %v", name, int(r.code), r.stderr, o["reasons"])
			}
			crqSame(t, name, before, rcListing(t, c.bundle))
		}
	})

	t.Run("something else at the name of the closing folder is not a close that got there first", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		ab, err := os.ReadFile(filepath.Join(c.bundle, "history", name, "attempt.json"))
		if err != nil {
			t.Fatal(err)
		}
		taken := "20261120T100000Z-close-" + files.Digest(ab)[:8]
		for kind, make := range map[string]func(p string) error{
			"a file":   func(p string) error { return os.WriteFile(p, []byte("x"), 0o644) },
			"a folder": func(p string) error { return os.Mkdir(p, 0o755) },
		} {
			d := clStopped(t, fx, false)
			if err := make(filepath.Join(d.bundle, "history", taken)); err != nil {
				t.Fatal(err)
			}
			before := rcListing(t, d.bundle)
			r := clClose(t, d, clName(t, d), fx.planDigest, "--output", "json")
			o := apObject(t, r.stdout)
			if r.code != ExitRefused || fmt.Sprint(o["reasons"]) == "[already-resolved]" {
				t.Errorf("%s: (%d, %q) %v", kind, int(r.code), r.stderr, o["reasons"])
				continue
			}
			if fmt.Sprint(o["reasons"]) == "[closing-name-taken]" {
				if !strings.Contains(r.stderr, "something that is not the closing record of this attempt stands at the name of the closing folder, history/"+taken+", so the closing record cannot be written; ritueel check history shows what stands there; nothing was written") {
					t.Errorf("%s: %q", kind, r.stderr)
				}
			} else if fmt.Sprint(o["reasons"]) != "[history]" {
				t.Errorf("%s: %v", kind, o["reasons"])
			}
			var left []string
			for _, l := range rcListing(t, d.bundle) {
				if strings.Contains(l, ".rt-") {
					left = append(left, l)
				}
			}
			if len(left) != 0 || len(rcListing(t, d.bundle)) != len(before) {
				t.Errorf("%s: a refusal before the write left %v", kind, left)
			}
		}
	})

	t.Run("a ceremony folder with no time in its name has no closing name", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		dir := filepath.Join(c.bundle, "history", name)
		odd := filepath.Join(c.bundle, "history", "odd-apply")
		pb, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
		ab, _ := os.ReadFile(filepath.Join(dir, "attempt.json"))
		plan, err := files.ReadPlan(pb)
		if err != nil {
			t.Fatal(err)
		}
		attempt, err := files.ReadAttempt(ab)
		if err != nil {
			t.Fatal(err)
		}
		plan.Ceremony, attempt.Ceremony = "odd-apply", "odd-apply"
		npb, _ := plan.Canonical()
		attempt.PlanSHA256 = files.Digest(npb)
		nab, _ := attempt.Canonical()
		if err := os.Rename(dir, odd); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(odd, "plan.json"), npb, 0o644)
		_ = os.WriteFile(filepath.Join(odd, "attempt.json"), nab, 0o644)
		r := clClose(t, c, "odd-apply", files.Digest(npb), "--output", "json")
		o := apObject(t, r.stdout)
		if r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[attempt-damaged]" || !strings.Contains(r.stderr, "the name of the folder of the ceremony does not start with a time, so no closing folder can be named for it") {
			t.Errorf("(%d, %q) %v", int(r.code), r.stderr, o["reasons"])
		}
	})

	t.Run("a plan that lists several roots: a root file of any of them stands", func(t *testing.T) {
		stop := func(t *testing.T, keep string) (dir, name, digest string) {
			d, keys := arBundle(t)
			path, dg := arPlan(t, apClock, d, "--key-dir", keys)
			if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", d, "apply", path, "--key-dir", keys, "--confirm", dg); r.code != ExitOK {
				t.Fatalf("the first apply: %d %s", r.code, r.stderr)
			}
			ceremonyDir := filepath.Dir(filepath.Join(d, filepath.FromSlash(path)))
			_ = os.Remove(filepath.Join(ceremonyDir, "record.json"))
			_ = os.RemoveAll(filepath.Join(d, "trust"))
			for _, l := range []string{"A", "B"} {
				if l != keep {
					_ = os.RemoveAll(filepath.Join(d, "roots", l))
				}
			}
			return d, filepath.Base(ceremonyDir), dg
		}
		for _, keep := range []string{"B", "A", ""} {
			d, name, dg := stop(t, keep)
			call := qtNewCall()
			call.Now = apClock.Add(time.Hour)
			r := qtDo(t, call, "--dir", d, "--output", "json", "close", name, "--reason", "x", "--confirm", dg)
			o := apObject(t, r.stdout)
			if keep == "" {
				if r.code != ExitOK {
					t.Errorf("no root file: (%d, %q) %v", int(r.code), r.stderr, o["reasons"])
				}
				continue
			}
			if r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[set-stands]" {
				t.Errorf("only the root file of %s stands: (%d, %q) %v", keep, int(r.code), r.stderr, o["reasons"])
			}
		}
	})

	t.Run("the usage text says where the reason goes", func(t *testing.T) {
		r := qtDo(t, nil, "close", "--help")
		if !strings.Contains(r.stdout+r.stderr, "stored in the ceremony record of the bundle and is read by whoever reads the bundle, so put no secret and no private detail in it") {
			t.Errorf("%s%s", r.stdout, r.stderr)
		}
	})

	t.Run("the same plan run again is refused, and nothing is written", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		if r := clClose(t, c, name, fx.planDigest); r.code != ExitOK {
			t.Fatalf("(%d, %q)", int(r.code), r.stderr)
		}
		r := adRun(t, nil, "--dir", c.bundle, "--output", "json", "apply", fx.plan, "--import", fx.export, "--key-dir", apKeys(t), "--confirm", fx.planDigest, "--passphrase-fd", adPipe(t, "", adNewPass))
		o := apObject(t, r.stdout)
		t.Logf("apply of the same plan after the close: (%d) %v %q", int(r.code), o["reasons"], r.stderr)
		if r.code != ExitRefused || fmt.Sprint(o["reasons"]) != "[plan-stale]" {
			t.Errorf("(%d, %q) %v", int(r.code), r.stderr, o["reasons"])
		}
		if h := qtDo(t, nil, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
			t.Errorf("check history: %d", int(h.code))
		}
	})
}

// clVisible is the folders of history that a reader sees: the temporary names are skipped, as every reader of the history skips them.
func clVisible(t *testing.T, c *rcCase) []string {
	t.Helper()
	var out []string
	for _, n := range clHistory(t, c) {
		if !strings.HasPrefix(n, fsx.TempPrefix) {
			out = append(out, n)
		}
	}
	return out
}

// A folder whose writing steps are counted, and the step at which it fails: the n-th call of Mkdir, CreateExcl, a write, a sync, a rename or a close.
type clCount struct {
	mu sync.Mutex
	n  int
	// onStep, when set, is called with the number of each step before it is made, and not under the lock
	onStep func(n int)
	// onFinalRename, when set, is called before the rename of the temporary folder to its final name
	onFinalRename func()
}

type clFS struct {
	fsx.FS
	count *clCount
	at    int
}

func (c *clCount) step(at int) error {
	c.mu.Lock()
	c.n++
	n, hook := c.n, c.onStep
	c.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if at > 0 && c.n == at {
		return fs.ErrInvalid
	}
	return nil
}

func (f *clFS) OpenDir(name string) (fsx.FS, error) {
	d, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &clFS{FS: d, count: f.count, at: f.at}, nil
}
func (f *clFS) Mkdir(name string, perm fs.FileMode) error {
	if err := f.count.step(f.at); err != nil {
		return err
	}
	return f.FS.Mkdir(name, perm)
}
func (f *clFS) CreateExcl(name string, perm fs.FileMode) (fsx.File, error) {
	if err := f.count.step(f.at); err != nil {
		return nil, err
	}
	file, err := f.FS.CreateExcl(name, perm)
	if err != nil {
		return nil, err
	}
	return &clFile{File: file, count: f.count, at: f.at}, nil
}
func (f *clFS) RenameNoReplace(a, b string) error {
	if strings.Contains(b, "-close-") && f.count.onFinalRename != nil {
		f.count.onFinalRename()
	}
	if err := f.count.step(f.at); err != nil {
		return err
	}
	return f.FS.RenameNoReplace(a, b)
}
func (f *clFS) Sync() error {
	if err := f.count.step(f.at); err != nil {
		return err
	}
	return f.FS.Sync()
}

type clFile struct {
	fsx.File
	count *clCount
	at    int
}

func (f *clFile) Write(p []byte) (int, error) {
	if err := f.count.step(f.at); err != nil {
		return 0, err
	}
	return f.File.Write(p)
}
func (f *clFile) Sync() error {
	if err := f.count.step(f.at); err != nil {
		return err
	}
	return f.File.Sync()
}

// clCloseThrough runs the close of the ceremony on the bundle of the case through a folder that fails at the step at (0: never), and counts the steps.
func clCloseThrough(t *testing.T, c *rcCase, name, digest string, count *clCount, at int, now ...time.Time) (*ceremony.CloseDone, error) {
	return clCloseThroughCtx(context.Background(), t, c, name, digest, count, at, now...)
}

func clCloseThroughCtx(ctx context.Context, t *testing.T, c *rcCase, name, digest string, count *clCount, at int, now ...time.Time) (*ceremony.CloseDone, error) {
	at2 := apClock.Add(48 * time.Hour)
	if len(now) > 0 {
		at2 = now[0]
	}
	t.Helper()
	root, err := fsx.OpenFS(c.bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	w := &fsx.Writer{FS: &clFS{FS: root, count: count, at: at}}
	console := ceremony.NewConsole(&qtLocked{}, &qtLocked{})
	return ceremony.Close(ctx, ceremony.CloseIn{
		Writer:   w,
		Env:      ceremony.Env{Now: func() time.Time { return at2 }, Out: console},
		Ceremony: name, Reason: "cut", Confirm: ceremony.Confirm{Flag: true, Digest: digest},
	})
}
