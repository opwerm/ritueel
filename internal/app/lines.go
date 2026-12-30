package app

import (
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
)

// oldKeyName stands where the page wants the name of the card of a main key, for the old key, which has no card.
const oldKeyName = "Your old key"

// touchWait is how long a card waits for a touch.
const touchWait = 15 * time.Second

// track is the list of a run, as the events change it.
type track struct {
	lines []TouchLine
	// touched counts the touches that are done.
	touched int
	// waits is the card that blinks, "" when none does, and until when.
	waits string
	until time.Time
	// broken is true when a card still waited as the run stopped.
	broken bool
}

// subjects are the words of the page for the keys of a day-to-day card.
var subjects = map[string]string{signing: "sign", login: "login"}

// newTrack is the list before the run. names are the names of the cards by the labels of the main keys.
func newTrack(lines []ceremony.Line, names map[string]string) *track {
	t := &track{}
	for _, l := range lines {
		out := TouchLine{Code: string(l.Code), Card: l.Card, Key: nameOfKey(names, l.Key), Touches: int(l.Touches)}
		switch l.Code {
		case ceremony.LineCertifyKey, ceremony.LineRenewCertification:
			out.Subject = nameOfKey(names, l.Subject)
		case ceremony.LineSignCertificate:
			out.Subject = l.Subject // the name of the service
		default:
			what, _, _ := strings.Cut(l.Subject, "-")
			out.Subject = subjects[what]
		}
		t.lines = append(t.lines, out)
	}
	return t
}

func nameOfKey(names map[string]string, label string) string {
	if label == "" {
		return ""
	}
	if name := names[label]; name != "" {
		return name
	}
	return oldKeyName
}

// touches is how many touches the list has.
func (t *track) touches() (n int) {
	for _, l := range t.lines {
		n += l.Touches
	}
	return n
}

// told takes one event.
func (t *track) told(e ceremony.Event, now time.Time) {
	var line *TouchLine
	if e.Line > 0 && e.Line <= len(t.lines) {
		line = &t.lines[e.Line-1]
	}
	switch e.Kind {
	case ceremony.EventTouchWaits:
		if line != nil {
			t.waits, t.until = line.Card, now.Add(touchWait)
		}
	case ceremony.EventTouchDone:
		t.waits = ""
		if line != nil && !e.Maybe && line.Done < line.Touches {
			line.Done++
			t.touched++
		}
	case ceremony.EventLineDone:
		if line != nil {
			// a card that had a part of the work done already asks for fewer touches
			t.touched += line.Touches - line.Done
			line.Done, line.Finished = line.Touches, true
		}
	case ceremony.EventStopped:
		t.broken, t.waits = e.Touch > 0 || t.waits != "", ""
	}
}

// shown is a copy of the lines for a state.
func (t *track) shown() []TouchLine { return slices.Clone(t.lines) }

// again are the lines after a stop: nothing of the run counts, and what was finished is done once more.
func (t *track) again() []TouchLine {
	out := t.shown()
	for i := range out {
		out[i].Again, out[i].Done, out[i].Finished = out[i].Finished, 0, false
	}
	return out
}
