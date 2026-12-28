package ceremony

import "testing"

// A plan that version 0.1.0 wrote gives the reason of its day for a delegation whose subkey is bound. The plans of this
// version read it, in each kind of plan that has it.
func TestAPlanWithTheReasonOf010IsStillRead(t *testing.T) {
	for _, reason := range []string{bindLeftBound, bindLeftBoundOld} {
		if stage, name, ok := bindLeftOutPlace(LeftOut{Object: "delegations/laptop", Reason: reason}, "B"); stage != 0 || name != "laptop" || !ok {
			t.Errorf("%q: %d %q %v", reason, stage, name, ok)
		}
	}
	if _, _, ok := bindLeftOutPlace(LeftOut{Object: "delegations/laptop", Reason: "another reason"}, "B"); ok {
		t.Error("another reason is read")
	}
}
