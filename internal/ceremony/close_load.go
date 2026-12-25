package ceremony

import (
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
)

// This file is what close says of the stopped load of an encryption key. Its closing record lists no file and names no root: a load writes none. Nothing
// of the card is looked at, and what it may hold is said.

// loads reports whether the closed ceremony is a load.
func (f *closeFacts) loads() bool { return f.plan.CardLoad != nil }

// loadLines say what the stopped load was of, and what its card may hold.
func (f *closeFacts) loadLines() []string {
	l, esc := f.plan.CardLoad, jsonset.EscapeExact
	lines := []string{
		fmt.Sprintf("the stopped ceremony loads the encryption key %s on the card %s, serial %s", esc(l.Key.Fingerprint), esc(l.Card), esc(l.Serial)),
		"the card may hold that key, the key that it held, or none, and the touch setting of its decryption slot may have changed",
		"the closing record lists no file: a load writes none",
	}
	if l.Replaces != nil {
		lines = append(lines, "until a load completes, keep the old backup "+esc(l.Replaces.Sealed.Path)+" in GnuPG for old mail")
	}
	return lines
}

// loadWayOn says how to go on after the close of a load.
func loadWayOn(way *closeWay) []string {
	lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
	switch {
	case way != nil && way.known && len(way.words) == 0:
		return append(lines, "run ritueel apply again in this bundle: it makes a new plan, runs the load again and completes it")
	case way != nil && way.known:
		return append(lines, "ritueel apply cannot be run again in this bundle yet: "+strings.Join(way.words, "; "))
	}
	return append(lines, "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says")
}
