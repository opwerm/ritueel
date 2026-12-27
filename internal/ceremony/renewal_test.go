package ceremony_test

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// The format of a renewal is read, and no command makes, runs or closes one.
func TestAPlanOfARenewalIsNeitherRunNorClosed(t *testing.T) {
	w := suNew(t)
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	seq := int64(2)
	plan, err := (&files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, TrustSequence: &seq,
		LastRecordSHA256: strings.Repeat("d", 64), Root: &files.PlanRoot{Label: "A"},
		Applies: []any{map[string]any{"change": files.ChangeRenew, "object": "delegations/work"}},
		Renewal: &files.RenewalPlan{PreviousSet: "trust/1-3fa9c1d2", Writes: []string{"trust/2-*/a.pgp"},
			Items: []files.RenewalItem{{Object: "delegations/work", Key: strings.Repeat("a", 40),
				EndsBefore: "2027-12-01T10:00:00Z", Ends: "2028-09-01T10:00:00Z"}}},
	}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadPlan(plan); err != nil {
		t.Fatalf("the format refuses the plan: %v", err)
	}
	if p, err := ceremony.ReadPlanOut(plan); p != nil || err == nil || !strings.Contains(err.Error(), "plan of a renewal") {
		t.Errorf("ReadPlanOut = %v, %v, want the refusal of a renewal", p, err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(plan), Root: "A"}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"plan.json": string(plan), "attempt.json": string(attempt), "births.jsonl": "", "signatures.jsonl": ""} {
		w.write("history/"+folder+"/"+name, data)
	}
	w.now = w.now.Add(time.Minute)
	out := w.cli("", "close", folder, "--reason", "the run stopped", "--confirm", files.Digest(plan))
	if out.code == cli.ExitOK || !strings.Contains(out.stderr, "plan of a renewal") {
		t.Errorf("close of a renewal: exit %d, %s", out.code, out.stderr)
	}
	if w.exists("history/" + folder + "-close") {
		t.Error("a closing record was written")
	}
}
