package ceremony_test

import (
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A context that ends at any reading of the clock before the attempt is written ends the run with no attempt: every refusal comes before the attempt. The reads of the clock before
// the first write of the attempt are counted in a whole run; then the context ends at each of them in turn.

func TestLcAContextThatEndsBeforeTheAttemptLeavesNoAttemptInAnAdoption(t *testing.T) {
	var before, reads atomic.Int32
	s := crNew(t, true)
	s.bundle.r.hook = func(_ int, desc string) {
		if before.Load() == 0 && strings.Contains(desc, "attempt.json") {
			before.Store(reads.Load())
		}
	}
	s.clockHook = func(n int) *time.Time { reads.Store(int32(n)); return nil }
	if _, err := s.run(false); err != nil {
		t.Fatal(err)
	}
	if before.Load() < 3 {
		t.Fatalf("the clock was read %d times before the attempt", before.Load())
	}
	for k := 1; k <= int(before.Load()); k++ {
		s := crNew(t, true)
		s.clockHook = func(n int) *time.Time {
			if n == k {
				s.cancel()
			}
			return nil
		}
		_, err := s.run(false)
		if err == nil {
			t.Errorf("the context ended at read %d, and the run ended well", k)
		}
		matches, _ := filepath.Glob(filepath.Join(s.bundleDir(), "history", "*", "attempt.json"))
		if len(matches) != 0 {
			t.Errorf("the context ended at read %d of the clock before the attempt, and an attempt was written: %v (%v)", k, matches, err)
		}
	}
}
