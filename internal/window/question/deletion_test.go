package question

import (
	"context"
	"strings"
	"testing"
)

func TestTheYesToADeletionSaysSoAndTakesNoPaste(t *testing.T) {
	d, s := newScreen(t)
	ctx, cancel := context.WithCancel(t.Context())
	p := plan()
	p.Words, p.Warn, p.Destroys, p.Signatures = []string{"It is lost.", "Nothing else."}, []bool{true}, true, 0
	ended := confirmOf(ctx, d, p)
	take(t, s.shown)
	body := s.last()
	cancel()
	_ = take(t, ended)
	for _, want := range []string{"Nothing is deleted yet.", `<li class="warn"><strong>Warning:</strong> It is lost.</li>`, "<li>Nothing else.</li>", "data-nopaste"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not have %q", want)
		}
	}
	if strings.Contains(body, "Signatures") || strings.Contains(body, "Nothing is signed") {
		t.Error("the page of a deletion speaks of signatures")
	}
}
