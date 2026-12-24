//go:build linux

package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The phases of a personal bundle through apply --plan-only, for histories made by hand: a record of a completed apply is copied from the adoption,
// with its list of changes and its place in the chain changed, and the history stays clean where it can.

// qvAppendApply appends a record of a completed apply to the chain of the case: the ceremony folder with the plan, the wanted files and the
// transcript of the first record, and the list of changes that the test gives. It returns the digest of the new record.
func (c *qvCase) appendApply(prev, name string, applied []any) string {
	c.t.Helper()
	first := qvReadRecords(c.t, c.bundle)[0]
	rec := *first.Rec
	rec.Ceremony = name
	rec.PrevRecordSHA256 = prev
	rec.Artifacts = []files.FileRef{}
	rec.Applied = applied
	rec.Root, rec.Revocations, rec.Signatures, rec.TrustSequence = nil, nil, nil, 0
	rec.AttemptSHA256, rec.BirthsSHA256, rec.SignaturesSHA256 = "", "", ""
	b, err := rec.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	c.write("history/"+name+"/record.json", b)
	c.write("history/"+name+"/transcript.txt", c.read(qvCeremony+"/transcript.txt"))
	c.write("history/"+name+"/plan.json", c.read(qvCeremony+"/plan.json"))
	rcCopyTree(c.t, c.path(qvCeremony+"/wanted"), c.path("history/"+name+"/wanted"))
	return files.Digest(b)
}

// addClosing appends to the chain a closing record, and the attempt that it closes (a ceremony folder with an attempt and no record), by hand. The
// name of the folder is the time part of the closed ceremony's folder, then -close-, then the first eight characters of the digest of the attempt.
func (c *qvCase) addClosing(prev, closed string) string {
	c.t.Helper()
	att, err := files.ReadAttempt(c.read(qvCeremony + "/attempt.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	att.Ceremony = closed
	ab, err := att.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	c.write("history/"+closed+"/attempt.json", ab)
	transcript := []byte("a closing, by hand\n")
	rec := &files.Record{
		Version: files.FormatVersion, Ceremony: strings.TrimSuffix(closed, "-apply") + "-close-" + files.Digest(ab)[:8], Command: files.CommandClose, Outcome: files.OutcomeClosed,
		PrevRecordSHA256: prev, FinishedAt: "2026-12-01T10:00:00Z", RanOn: "workstation", Confirmation: &files.Confirmation{By: "flag", At: "2026-12-01T10:00:00Z"},
		Artifacts: []files.FileRef{}, TranscriptSHA256: files.Digest(transcript), Closes: &files.Closes{Ceremony: closed, AttemptSHA256: files.Digest(ab), Reason: "by hand"},
	}
	b, err := rec.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	c.write("history/"+rec.Ceremony+"/record.json", b)
	c.write("history/"+rec.Ceremony+"/transcript.txt", transcript)
	return files.Digest(b)
}

func qvChange(change, object string) []any {
	return []any{map[string]any{"change": change, "object": object}}
}

// planOnly runs apply --plan-only on the case at the time and returns the result and the reasons of the object.
func (c *qvCase) planOnly(export string, now time.Time) (result, []string) {
	c.t.Helper()
	before := c.snapshot()
	r := c.runPlain(now, "--dir", c.bundle, "--output", "json", "apply", "--plan-only", "--import", export)
	if r.code != ExitOK {
		crqSame(c.t, "a refused plan writes nothing", before, c.snapshot())
	}
	var reasons []string
	if r.stdout != "" {
		reasons = agReasons(apObject(c.t, r.stdout))
	}
	return r, reasons
}

// qvAnyRefusal stands for a refusal whose code and words are not pinned here.
const qvAnyRefusal ExitCode = 99

const qvChangeNoFiles = "the bundle holds a completed adoption, and the files of its key are not what the record says: a record of a change of the user IDs does not list exactly the two files of its trust set; nothing was written"
const qvKindWords = "the bundle holds a ceremony record that is not the adoption of a key or a change of its user IDs; nothing was written"

func TestQvPhasesOfAHandMadeHistory(t *testing.T) {
	fx := rcAdopt(t, 0)
	now := apClock.Add(10 * 24 * time.Hour)

	t.Run("records after the adoption", func(t *testing.T) {
		for name, k := range map[string]struct {
			applied []any
			code    ExitCode
			reason  string
			words   string
		}{
			"a second adoption":               {qvChange("adopt", "openpgp/A"), ExitRefused, "ceremony-kind", qvKindWords},
			"a change of the user IDs":        {qvChange("identity", "openpgp/A"), ExitRefused, "key-state", qvChangeNoFiles},
			"a ceremony of another kind":      {qvChange("create", "x509/A"), ExitRefused, "ceremony-kind", qvKindWords},
			"a ceremony that changes nothing": {nil, ExitRefused, "ceremony-kind", qvKindWords},
		} {
			c := qvNew(t, fx)
			c.appendApply(qvReadRecords(t, c.bundle)[0].SHA, "20261125T100000Z-apply", k.applied)
			if h := c.run(now, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
				t.Errorf("%s: check history (%d, %q)", name, int(h.code), h.stderr)
				continue
			}
			r, reasons := c.planOnly(fx.export, now)
			if k.code == qvAnyRefusal {
				if r.code == ExitOK {
					t.Errorf("%s: a plan is made", name)
				}
				continue
			}
			if k.code == qvAnyRefusal {
				if r.code == ExitOK {
					t.Errorf("%s: a plan is made", name)
				}
				continue
			}
			if r.code != k.code || !strings.Contains(r.stderr, k.words) || (k.reason != "" && !slices.Equal(reasons, []string{k.reason})) {
				t.Errorf("%s: (%d, %v, %q), want %d %s %q", name, int(r.code), reasons, r.stderr, int(k.code), k.reason, k.words)
			}
			if k.code == ExitUsage {
				// with no --import the bundle that holds one adoption has nothing to apply
				if n := apPlanOnly(t, now, c.bundle); n.code != ExitOK || n.stdout != nothingToApply {
					t.Errorf("%s: with no --import: (%d, %q, %q)", name, int(n.code), n.stdout, n.stderr)
				}
			}
		}
	})

	// A closing record in every position of the chain.

	// The cap: more than 64 completed applies is a fault of the run and not a state: apply makes no plan and says why, exit 1; status never says that
	// nothing is due.
	t.Run("64 and 65 completed applies", func(t *testing.T) {
		for _, n := range []int{64, 65, 70} {
			c := qvNew(t, fx)
			prev := qvReadRecords(t, c.bundle)[0].SHA
			for i := 1; i < n; i++ {
				prev = c.appendApply(prev, fmt.Sprintf("2027%02d%02dT100000Z-apply", i/28+1, i%28+1), qvChange("create", "x509/A"))
			}
			if h := c.run(now, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
				t.Fatalf("%d: check history (%d, %q)", n, int(h.code), h.stderr)
			}
			r, reasons := c.planOnly(fx.export, now.AddDate(2, 0, 0))
			st := c.status(now.AddDate(2, 0, 0))
			if n == 64 {
				if r.code != ExitRefused || !slices.Equal(reasons, []string{"ceremony-kind"}) || st.Code == 12 {
					t.Errorf("64: plan (%d, %v), status %d %v", int(r.code), reasons, st.Code, st.names())
				}
				continue
			}
			const want = "the history of this bundle holds more completed ceremonies than this version reads; nothing was written"
			if r.code != ExitRefused || !slices.Equal(reasons, []string{"history-too-long"}) || !strings.Contains(r.stderr, want) {
				t.Errorf("%d: plan (%d, %v, %q)", n, int(r.code), reasons, r.stderr)
			}
			if st.Code != 11 || strings.Join(st.names(), "|") != "alert history history-too-long" || st.showsKey(fx.fingerprint) {
				t.Errorf("%d: status (%d) %v", n, st.Code, st.names())
			}
		}
	})
}

// addStoppedAdoption adds, by hand, the ceremony of a second adoption that stopped after its signatures: the folder with the attempt, the plan (which
// names the end of the chain) and the two journals of the first adoption, made consistent with each other under a new name. The attempt is open.
func (c *qvCase) addStoppedAdoption(name string) {
	c.t.Helper()
	plan, err := files.ReadPlan(c.read(qvCeremony + "/plan.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	plan.Ceremony = name
	plan.LastRecordSHA256 = qvChainEnd(c.t, qvReadRecords(c.t, c.bundle))
	pb, err := plan.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	att, err := files.ReadAttempt(c.read(qvCeremony + "/attempt.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	att.Ceremony, att.PlanSHA256 = name, files.Digest(pb)
	ab, err := att.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	c.write("history/"+name+"/plan.json", pb)
	c.write("history/"+name+"/attempt.json", ab)
	c.write("history/"+name+"/births.jsonl", c.read(qvCeremony+"/births.jsonl"))
	c.write("history/"+name+"/signatures.jsonl", c.read(qvCeremony+"/signatures.jsonl"))
	rcCopyTree(c.t, c.path(qvCeremony+"/wanted"), c.path("history/"+name+"/wanted"))
}

// qvChainEnd is the digest of the end of the chain of the records.
func qvChainEnd(t *testing.T, recs []qvRecord) string {
	t.Helper()
	if len(recs) == 0 {
		return ""
	}
	chain := qvChain(t, recs)
	return chain[len(chain)-1].SHA
}

// A chain of closing records, as long as a person could make by closing again and again, is read whole: the history holds, apply makes a plan, and
// status says nothing is due and prints a bounded list.
func TestQvAVeryLongChainOfClosingRecords(t *testing.T) {
	fx := rcAdopt(t, 0)
	c := clStopped(t, fx, false)
	w := qvWrap(t, c.bundle)
	if r := qtDo(t, qvCallAt(apClock.Add(48*time.Hour)), "--dir", w.bundle, "close", clName(t, c), "--reason", "x", "--confirm", fx.planDigest); r.code != ExitOK {
		t.Fatal(r.stderr)
	}
	prev := qvReadRecords(t, w.bundle)[0].SHA
	const n = 200
	for i := 0; i < n; i++ {
		prev = w.addClosing(prev, fmt.Sprintf("2027%02d%02dT%02d%02d00Z-apply", i/200%12+1, i/40%28+1, i/60%24, i%60))
	}
	now := apClock.Add(30 * 24 * time.Hour)
	h := w.run(now, "--dir", w.bundle, "check", "history")
	if h.code != ExitOK || !strings.HasPrefix(h.stdout, fmt.Sprintf("history: %d ceremony records, end ", n+1)) {
		t.Fatalf("check history (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	s := w.status(now)
	if s.Code != 0 || len(s.Findings) != 0 || qvLinesWith(s.text.stdout, "closed attempt: ") != 16 || !strings.Contains(s.text.stdout, fmt.Sprintf("and %d more closed attempts\n", n+1-16)) {
		t.Errorf("status (%d) %v\n%.600s", s.Code, s.names(), s.text.stdout)
	}
	r, _ := w.planOnly(fx.export, now)
	if r.code != ExitOK {
		t.Errorf("plan (%d, %q)", int(r.code), r.stderr)
	}
}
