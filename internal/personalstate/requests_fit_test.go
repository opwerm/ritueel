package personalstate_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
)

// An adoption binds no subkey, so a record of it that holds a request gives no state.
func TestTheAdoptionWithARequestGivesNoState(t *testing.T) {
	fsys := quFS(t, quAdopt(t, quKeyOf(t, 0)))
	in, err := history.Inspect(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := personalstate.ReadFacts(fsys, in.State)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := personalstate.ReadFromFacts(fsys, in, facts); err != nil {
		t.Fatalf("the adoption as it is: %v", err)
	}
	if err := personalstate.SetAdoptionRequests(facts, []files.RecordRequest{{Stem: "daily"}}); err != nil {
		t.Fatal(err)
	}
	st, err := personalstate.ReadFromFacts(fsys, in, facts)
	var pe *personalstate.Error
	if st != nil || !errors.As(err, &pe) || pe.Stage != personalstate.StageFiles || !strings.Contains(err.Error(), "do not fit the subkeys") {
		t.Errorf("the state %v, the error %v", st, err)
	}
}
