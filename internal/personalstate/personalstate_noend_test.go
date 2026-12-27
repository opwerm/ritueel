package personalstate_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate"
)

// A certificate that states no end gives a state with no end: HasEnd is false and End is the zero time, and not an end in the year 1.
// A certificate that states an end gives it, to the second. Both are read from a bundle by Read, with the history clean.
func TestQuReadACertificateThatStatesNoEndHasNoEnd(t *testing.T) {
	key := quKeyOf(t, 0)
	bundle := quAdopt(t, key)
	end := time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		spec   exporttest.Spec
		hasEnd bool
		end    time.Time
	}{
		"no end":                    {exporttest.Spec{}, false, time.Time{}},
		"an end":                    {exporttest.Spec{EndsAfter: end.Sub(exporttest.Epoch)}, true, end},
		"no end, and revoked":       {exporttest.Spec{Revoked: true}, false, time.Time{}},
		"an end, and revoked":       {exporttest.Spec{Revoked: true, EndsAfter: end.Sub(exporttest.Epoch)}, true, end},
		"an end of one second less": {exporttest.Spec{EndsAfter: end.Sub(exporttest.Epoch) - time.Second}, true, end.Add(-time.Second)},
	} {
		t.Run(name, func(t *testing.T) {
			b := quCopy(t, bundle)
			quSwapCertificate(t, b, c.spec)
			st, err := personalstate.Read(context.Background(), quFS(t, b))
			if err != nil {
				t.Fatal(err)
			}
			if st.HasEnd != c.hasEnd || !st.End.Equal(c.end) || (!c.hasEnd && !st.End.IsZero()) {
				t.Errorf("HasEnd %v, End %v; want %v, %v", st.HasEnd, st.End, c.hasEnd, c.end)
			}
			if c.hasEnd && st.End.Location() != time.UTC {
				t.Errorf("the end is in %v", st.End.Location())
			}
			if st.Revoked != c.spec.Revoked {
				t.Errorf("Revoked %v", st.Revoked)
			}
		})
	}
}

// What a failed read says of the key is the claim of a record that was not held to its files: Read gives no state, and Unverified
// holds the label and the fingerprint that the record names, with the open attempts, which a command shows as the claim of the record.
func TestQuReadGivesNoStateWithAnErrorAndMarksWhatIsNotVerified(t *testing.T) {
	key := quKeyOf(t, 0)
	bundle := quAdopt(t, key)
	b := quCopy(t, bundle)
	quRootMap(t, b, func(m map[string]any) { m["openpgp_fingerprint"] = strings.Repeat("a", 40) })
	_, folder := quRecordPath(t, b)
	names := []string{"20261121T000000Z-apply", "20261122T000000Z-apply"}
	for _, n := range names {
		if err := os.MkdirAll(filepath.Join(b, "history", n), 0o755); err != nil {
			t.Fatal(err)
		}
		quWrite(t, filepath.Join(b, "history", n, "attempt.json"), quRead(t, filepath.Join(folder, "attempt.json")))
	}
	st, err := personalstate.Read(context.Background(), quFS(t, b))
	var pe *personalstate.Error
	if !errors.As(err, &pe) || pe.Stage != personalstate.StageFiles {
		t.Fatalf("the error: %v", err)
	}
	if st != nil {
		t.Errorf("a state comes back with an error: %+v", st)
	}
	u := pe.Unverified
	if u.Label != "A" || u.Fingerprint != key.Fingerprint || u.Records != 1 || u.Last == "" || !u.AttemptOpen || !slices.Equal(u.Unfinished, names) {
		t.Errorf("what was settled: %+v", u)
	}

	// A root file of another label is refused by the history, one stage earlier: nothing is settled.
	quRootMap(t, b, func(m map[string]any) { m["openpgp_fingerprint"], m["label"] = key.Fingerprint, "B" })
	st, err = personalstate.Read(context.Background(), quFS(t, b))
	if !errors.As(err, &pe) || pe.Stage != personalstate.StageHistory || st != nil || pe.Reason != "the history is not clean: 1 findings fail it" {
		t.Fatalf("the error: %v", err)
	}
	if f := pe.Report.Failing(); len(f) != 1 || !strings.Contains(f[0].Line(), "it lists a root.json of another label than its folder") {
		t.Errorf("the findings %+v", f)
	}
}
