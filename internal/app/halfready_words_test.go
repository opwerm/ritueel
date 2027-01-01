//go:build linux

package app

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
)

// A card is offered to be emptied only when ritueel may say so. A locked card with a PUK and a management key of its own is
// unlocked instead.
func TestWhatAHalfReadyRootCardIsOffered(t *testing.T) {
	state := func(tries int, puk, key rootcard.Answer, slots ...rootcard.SlotState) rootcard.State {
		return rootcard.State{PIN: rootcard.Secret{TriesLeft: tries}, PUK: rootcard.Secret{Factory: puk}, ManagementKeyFactory: key, Slots: slots}
	}
	held := rootcard.SlotState{Key: rootcard.Yes}
	const reset, unlock, sure = "ykman piv reset", "ritueel cards unlock root-a", "ykman piv access change-pin"
	for name, tc := range map[string]struct {
		s      rootcard.State
		wanted []string
	}{
		"locked, both its own":           {state(0, rootcard.No, rootcard.No), []string{unlock}},
		"locked, factory key":            {state(0, rootcard.No, rootcard.Yes), []string{reset}},
		"locked, factory PUK":            {state(0, rootcard.Yes, rootcard.Yes), []string{reset}},
		"locked, holds a key":            {state(0, rootcard.No, rootcard.No, held), []string{unlock}},
		"one try, both its own":          {state(1, rootcard.No, rootcard.No), []string{sure}},
		"one try, factory PUK":           {state(1, rootcard.Yes, rootcard.Yes), []string{sure, reset}},
		"one try, factory PUK, a key":    {state(1, rootcard.Yes, rootcard.Yes, held), []string{sure}},
		"one try, the card does not say": {state(1, rootcard.NotReported, rootcard.NotReported), []string{sure}},
	} {
		words := halfReadyWords("root-a", tc.s)
		for _, command := range []string{reset, unlock, sure} {
			want := false
			for _, w := range tc.wanted {
				want = want || w == command
			}
			if strings.Contains(words, command) != want {
				t.Errorf("%s, %q: %s", name, command, words)
			}
		}
		if strings.Contains(words, reset) && !strings.Contains(words, "so that only root-a is plugged in") {
			t.Errorf("%s names no one card: %s", name, words)
		}
	}
}
