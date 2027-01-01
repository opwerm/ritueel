package cli_test

import (
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// A set-up of a root card stopped: the card has the PIN of the person, and its PUK or management key may still be those of
// the factory. The check of the PIN works on such a card, and with one try left it says what is true of it.
func TestCheckPINOfAHalfReadyCard(t *testing.T) {
	const ownPUK, ownKey = "13572468", "old management key 24 by"
	for what, o := range map[string]rootcardtest.Options{
		"cut after the PIN":            {},
		"cut after the PUK":            {PUK: ownPUK},
		"cut after the management key": {PUK: ownPUK, ManagementKey: []byte(ownKey)},
	} {
		t.Run(what, func(t *testing.T) {
			r := cpNew(t)
			serial, err := strconv.ParseUint(severaltest.Serial, 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			o.Serial, o.PIN = uint32(serial), cpPIN
			r.card = rootcardtest.New(t, o)

			code, text := r.check("root-a", &cpTerminal{lines: []string{cpPIN}})
			r.want(code, cli.ExitOK, text, "took the PIN")

			code, text = r.check("root-a", &cpTerminal{lines: []string{cpWrong}})
			r.want(code, cli.ExitBackend, text, "Tries left: 2")
			code, text = r.check("root-a", &cpTerminal{lines: []string{cpPIN}})
			r.want(code, cli.ExitOK, text, "took the PIN", "has all of them again")

			for range 2 {
				code, text = r.check("root-a", &cpTerminal{lines: []string{cpWrong}})
			}
			r.want(code, cli.ExitBackend, text, "One try left. Stop and look up the PIN", "sends no PIN", "ykman")
			code, text = r.check("root-a", &cpTerminal{lines: []string{cpPIN}})
			r.want(code, cli.ExitBackend, text, "one try left", "no PIN was sent")
			if r.tries() != 1 {
				t.Errorf("%d tries", r.tries())
			}
			// a card with both secrets of its own may be a card in use: nobody is told to empty it
			halfReady := what != "cut after the management key"
			reset := "ykman --device " + severaltest.Serial + " piv reset"
			if strings.Contains(text, reset) != halfReady || strings.Contains(text, "leaves GPG keys and passkeys") != halfReady ||
				strings.Contains(text, "Its keys are still on it") == halfReady {
				t.Errorf("the words: %s", text)
			}
		})
	}
}
