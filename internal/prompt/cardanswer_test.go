package prompt

import (
	"context"
	"strings"
	"testing"
)

// The questions of an answer to a request for card secrets. The names have CardAnswer.

func TestCardAnswerHandOverQuestionSaysWhatThePassphraseIsFor(t *testing.T) {
	term := newPM(sealedPass, sealedPass)
	got, err := pmSource(t, term).NewHandOverPassphrase(context.Background())
	if err != nil || string(got) != sealedPass {
		t.Fatal(err)
	}
	asked := strings.Join(term.written(), "")
	for _, w := range []string{"used for nothing else", "only to the person who asked you", "PUK and the management key", "Type the same passphrase again"} {
		if !strings.Contains(asked, w) {
			t.Errorf("the questions miss %q: %q", w, asked)
		}
	}
}
