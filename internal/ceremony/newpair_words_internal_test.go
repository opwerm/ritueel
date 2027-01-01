package ceremony

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
)

// The last words of the birth of a new pair name the keys to publish, and for a test key they say to publish nothing.
func TestTheEndOfANewPairOfTestKeysPublishesNothing(t *testing.T) {
	for _, test := range []bool{false, true} {
		var said bytes.Buffer
		s := &mainRun{
			run:   &run{console: NewConsole(&said, &said)},
			birth: &files.MainKeyBirthPlan{Certifier: &files.MainKeyCertifier{Label: "B"}, OverlapUntil: "2026-08-31", Keys: []files.MainKeyPlan{{Label: "D"}, {Label: "E"}}},
			made:  &MainKeyMade{Keys: []MainKeyBorn{{Label: "D"}, {Label: "E"}}},
		}
		s.summary(&Done{Roots: []RootInfo{{Label: "D", Test: test}}}, &history.Report{})
		publish, nothing := strings.Contains(said.String(), "then publish the keys B and D together (ritueel keys publish), and make new daily keys"),
			strings.Contains(said.String(), "these are TEST keys (TEST ONLY): publish nothing; make new daily keys")
		if publish == test || nothing != test {
			t.Errorf("a test key %v:\n%s", test, said.String())
		}
	}
}
