package cardreset

import (
	"errors"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
)

// Lines are the words of an error of this package for the person's own screen, one line for each reason. busy is true when
// the card could not be read. The lines can hold paths and names of owners, so they go to no log.
func Lines(err error) (out []string, busy bool) {
	var e *Error
	if !errors.As(err, &e) {
		return []string{cardfacts.CouldNotDo}, false
	}
	for _, r := range e.Refusals {
		out = append(out, r.Words+" "+r.WayOut)
		busy = busy || r.Reason == cardview.ReasonNotReadable
	}
	for _, n := range e.NotRead {
		out = append(out, "Not read: "+n.Path+": "+n.Why)
	}
	return out, busy
}
