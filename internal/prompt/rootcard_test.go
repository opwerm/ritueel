package prompt

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The questions of the adoption of a root card. The names have RootCard.

func TestTheRootCardQuestionsSayWhatIsAskedAndClearNothingThatIsReturned(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		ask   func(s *Source) ([]byte, error)
		words []string
	}{
		"PUK now":    {func(s *Source) ([]byte, error) { return s.RootCardPUK(ctx, false) }, []string{"has now", "not shown", "factory value", "three tries"}},
		"PUK before": {func(s *Source) ([]byte, error) { return s.RootCardPUK(ctx, true) }, []string{"before the stopped adoption", "not shown", "tried first"}},
		"key now":    {func(s *Source) ([]byte, error) { return s.RootCardManagementKey(ctx, false) }, []string{"has now", "48 hex digits", "not shown", "touch"}},
		"key before": {func(s *Source) ([]byte, error) { return s.RootCardManagementKey(ctx, true) }, []string{"before the stopped adoption", "48 hex digits", "not shown"}},
		"stopped": {func(s *Source) ([]byte, error) { return s.StoppedRootCardPassphrase(ctx, "sealed/cards/x.age") },
			[]string{"sealed file sealed/cards/x.age", "not shown", "no try of the card"}},
	} {
		term := newPM("typed-value")
		got, err := tc.ask(pmSource(t, term))
		if err != nil || string(got) != "typed-value" || term.reads != 1 || term.restores != 1 {
			t.Errorf("%s: %v, %d reads", name, err, term.reads)
		}
		asked := strings.Join(term.written(), "")
		for _, w := range tc.words {
			if !strings.Contains(asked, w) {
				t.Errorf("%s: the question misses %q: %q", name, w, asked)
			}
		}
		if strings.Contains(asked, "typed-value") {
			t.Errorf("%s: the value is written", name)
		}
	}
}

func TestANewRootCardPassphraseIsTypedTwice(t *testing.T) {
	term := newPM(sealedPass, sealedPass+"x")
	got, err := pmSource(t, term).NewRootCardPassphrase(context.Background())
	asked := strings.Join(term.written(), "")
	if !errors.Is(err, ErrMismatch) || got != nil || term.reads != 2 || !pmZero(term.handed) {
		t.Errorf("%v, %d reads", err, term.reads)
	}
	for _, w := range []string{"root card", "both are lost", "of its own", "new PUK and management key", "Type the same passphrase again", "generated"} {
		if !strings.Contains(asked, w) {
			t.Errorf("the questions miss %q: %q", w, asked)
		}
	}
}
