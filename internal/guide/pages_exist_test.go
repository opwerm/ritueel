package guide_test

import (
	"os"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

// Every guide that a goal of the list names is a page of the documentation.
func TestTheGuideOfEveryGoalExists(t *testing.T) {
	for _, g := range guide.Goals() {
		if _, err := os.Stat("../../docs/" + g.Guide + ".md"); err != nil {
			t.Errorf("%s names the guide %q: %v", g.ID, g.Guide, err)
		}
	}
}
