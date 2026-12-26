package prompt

import (
	"context"
	"strings"
	"testing"
)

func TestTheRootSignPINQuestionSaysWhatItIsFor(t *testing.T) {
	term := newPM("typed-value")
	got, err := pmSource(t, term).RootSignPIN(context.Background(), "root-a", "101")
	if err != nil || string(got) != "typed-value" || term.reads != 1 || term.restores != 1 {
		t.Fatalf("%v, %d reads", err, term.reads)
	}
	asked := strings.Join(term.written(), "")
	for _, w := range []string{"root card root-a, serial 101", "not shown", "before anything is written", "not asked again", "three tries"} {
		if !strings.Contains(asked, w) {
			t.Errorf("the question misses %q: %q", w, asked)
		}
	}
	if strings.Contains(asked, "typed-value") {
		t.Error("the value is written")
	}
}
