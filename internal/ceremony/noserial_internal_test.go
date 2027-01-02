package ceremony

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
)

// No words of a card show a digit of its serial number.
func TestTheWordsOfACardShowNoSerialNumber(t *testing.T) {
	const serial, digits = "99999999", "9"
	st := rootcard.State{Serial: 99999999, PUK: rootcard.Secret{Factory: rootcard.Yes}}
	setup := &PlanOut{CardSetup: &files.CardSetup{Card: "daily", Serial: serial}}
	load := &PlanOut{CardLoad: &files.CardLoad{Card: "daily", Serial: serial, Key: files.LoadKey{Fingerprint: "ABCD"}}}
	revocation := &CardRevocation{Serial: serial, By: personalstate.MainKey{Label: "B", CardSerial: serial}}
	texts := map[string]string{
		"set-up":       strings.Join(setup.setupWords(), "\n"),
		"load":         strings.Join(load.loadWords(), "\n"),
		"revocation":   strings.Join(revocation.Words(), "\n"),
		"not found":    rootCardOpenError("root-a", serial, rootcard.ErrNoCard, "nothing was written").Error(),
		"one try left": pinCheckRemains("root-a", 1, st),
		"locked":       pinCheckRemains("root-a", 0, st),
	}
	for what, text := range texts {
		// the words of a plan begin with its time, which has digits of its own
		if _, after, ok := strings.Cut(text, "\n"); ok && strings.HasPrefix(text, "ceremony ") {
			text = after
		}
		if strings.Contains(text, strings.Repeat(digits, 4)) {
			t.Errorf("%s shows the serial number:\n%s", what, text)
		}
	}
}
