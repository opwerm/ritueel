package app

import (
	"context"
	"errors"
	"slices"

	"ritueel.id/ritueel/internal/cardtouch"
)

// This file makes cards blink, so that a person picks or finds one by touching it: see package cardtouch. The page asks for it
// and ends it. A touch is only a choice: in a step it counts as the click on that card in the list and as nothing else, and on
// "Your cards" it says which card it is.
//
// The smart card side of no card is open while cards blink: the blink holds the cards, as a reading and a ceremony do, and every
// other act ends it first. It has ended, and every device is closed, before it lets the cards go.

// The blinks that the page asks for.
const (
	blinkPick = "pick" // the new cards of the list of a step
	blinkCard = "card" // "Make it blink"
	blinkAll  = "all"  // "Which card is this?"
)

// The words of a blink.
const (
	blinkPickWords   = "Your new cards blink. Touch the one for this step, or choose it in the list."
	blinkCardWords   = "The card blinks. Touch it to stop."
	blinkAllWords    = "Your cards blink. Touch the one that you want to know."
	blinkNoTouch     = "No card was touched."
	blinkTwo         = "Two cards were touched, so ritueel takes neither."
	blinkBusy        = "Another program is using this card, so it cannot blink. Choose it in the list."
	blinkBusyHere    = "Another program is using this card, so it cannot blink."
	blinkKilled      = "If ritueel was closed while the card blinked: do not touch the card. Take it out and put it in again."
	blinkStuck       = "Do not touch the card. Take it out and put it in again."
	blinkPickCannot  = "A card that does not blink: choose it in the list."
	blinkCardCannot  = "This card cannot blink."
	blinkAllCannot   = "A card that does not blink cannot be found this way."
	blinkNoAccess    = "ritueel may not open the card to make it blink: see “Make a card blink” on the Cards page of the reference."
	blinkTouchedCard = "You touched this card."
)

// BlinkView is what the page says of the cards that blink, or that blinked last.
type BlinkView struct {
	// Of is "pick", "card" or "all".
	Of string `json:"of"`
	// On is true while ritueel waits for the touch, Waits are the cards that blink, and Found is the card that was touched.
	On    bool         `json:"on,omitempty"`
	Waits List[string] `json:"waits"`
	Found string       `json:"found,omitempty"`
	Lines List[string] `json:"lines"`
}

// blinkRun is one blink.
type blinkRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	of     string
	ids    []string
	cards  []cardtouch.Card
	states []cardtouch.State // under the lock of the sitting
}

// view is what the page says of the run. ended is true once it is over, late when nobody touched a card in time.
func (r *blinkRun) view(ended, late bool) *BlinkView {
	v := &BlinkView{Of: r.of, On: !ended, Waits: List[string]{}, Lines: List[string]{}}
	var touched []string
	has := func(s cardtouch.State) bool { return slices.Contains(r.states, s) }
	for i, s := range r.states {
		switch {
		case s == cardtouch.Waiting && !ended:
			v.Waits = append(v.Waits, r.ids[i])
		case s == cardtouch.Touched:
			touched = append(touched, r.ids[i])
		}
	}
	say := func(words string) { v.Lines = append(v.Lines, words) }
	switch {
	case len(v.Waits) > 0:
		say(map[string]string{blinkPick: blinkPickWords, blinkCard: blinkCardWords, blinkAll: blinkAllWords}[r.of])
	case len(touched) == 1:
		v.Found = touched[0]
		say(blinkTouchedCard)
	case len(touched) > 1:
		say(blinkTwo)
	case late && has(cardtouch.Waited):
		say(blinkNoTouch)
	}
	if has(cardtouch.Busy) {
		if r.of == blinkPick {
			say(blinkBusy)
		} else {
			say(blinkBusyHere)
		}
		say(blinkKilled)
	}
	if has(cardtouch.Stuck) {
		say(blinkStuck)
	}
	if has(cardtouch.Cannot) {
		say(map[string]string{blinkPick: blinkPickCannot, blinkCard: blinkCardCannot, blinkAll: blinkAllCannot}[r.of])
	}
	// on the list of a step nothing is said of it: the click is there
	if has(cardtouch.NoAccess) && r.of != blinkPick {
		say(blinkNoAccess)
	}
	return v
}

// blinkSeats are the cards that a blink of the kind is about now, none when it is not the time for it. The caller holds the lock.
func (s *Sitting) blinkSeats(of, card string) (out []seat) {
	seats := s.cards.plugged()
	if of != blinkPick {
		if s.blinkOff() {
			return nil
		}
		for _, p := range seats {
			if p.serial != 0 && (of == blinkAll || p.id == card) {
				out = append(out, p)
			}
		}
		return out
	}
	if !s.picking() {
		return nil
	}
	for _, c := range s.goal.Now.Pick {
		if c.Reading {
			return nil // it is not known yet which card that is, and it is asked over its smart card side
		}
		if c.InUse != "" || c.Why != "" {
			continue
		}
		if i := slices.IndexFunc(seats, func(p seat) bool { return p.id == c.ID && p.serial != 0 }); i >= 0 {
			out = append(out, seats[i])
		}
	}
	if len(out) < 2 { // one new card needs no touch
		return nil
	}
	return out
}

// blinkOff reports whether the cards of "Your cards" cannot blink now. The caller holds the lock.
func (s *Sitting) blinkOff() bool { return s.lead != nil || s.practising }

// picking reports whether a step waits for a card of its list. The caller holds the lock.
func (s *Sitting) picking() bool {
	return s.wait != nil && slices.Contains(s.wait.takes, actPick) && s.goal != nil && s.goal.Now.Phase == PhasePick
}

// startBlink ends the blink before it and begins one. A wish that does not fit what is shown does nothing.
func (s *Sitting) startBlink(of, card string) {
	s.stopBlink()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropBlink()
	seats := s.blinkSeats(of, card)
	if len(seats) == 0 || s.life.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.life, s.blinkFor)
	r := &blinkRun{cancel: cancel, done: make(chan struct{}), of: of, states: make([]cardtouch.State, len(seats))}
	for _, p := range seats {
		at := cardtouch.At{}
		at.Port, at.Bus, at.Address = p.plug.Place()
		r.ids, r.cards = append(r.ids, p.id), append(r.cards, cardtouch.Card{At: at, Serial: uint32(p.serial)})
	}
	s.blinking, s.blinkView = r, r.view(false, false)
	s.goals.Go(func() { s.blink(ctx, r) })
	s.told()
}

func (s *Sitting) blink(ctx context.Context, r *blinkRun) {
	defer close(r.done)
	defer r.cancel()
	var states []cardtouch.State
	s.cards.use.Lock()
	if ctx.Err() == nil {
		states = cardtouch.Blink(ctx, s.cfg.Readers.Touch, r.cards, func(i int, state cardtouch.State) {
			s.update(func() {
				r.states[i] = state
				if s.blinking == r {
					s.blinkView = r.view(false, false)
				}
			})
		})
	}
	s.cards.use.Unlock()
	late := errors.Is(ctx.Err(), context.DeadlineExceeded)
	s.update(func() {
		if s.blinking != r { // it was ended
			return
		}
		s.blinking = nil
		copy(r.states, states)
		s.blinkView = r.view(true, late)
		// the touch of a step is the click on that card: the step goes on as after a click, and checks the card as then
		if r.of == blinkPick && s.blinkView.Found != "" && s.picking() {
			w, id := s.wait, s.blinkView.Found
			s.wait, s.goal.Now.Answered, s.blinkView = nil, true, nil
			w.got <- act{word: actPick, card: id}
		}
	})
}

// dropBlink forgets the blink and asks it to end. It does not wait. The caller holds the lock.
func (s *Sitting) dropBlink() (ran *blinkRun) {
	ran, s.blinking = s.blinking, nil
	if ran != nil {
		ran.cancel()
	}
	s.blinkView = nil
	return ran
}

// cancelBlink ends the blink, for a card that came or left.
func (s *Sitting) cancelBlink() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blinking == nil && s.blinkView == nil {
		return
	}
	s.dropBlink()
	s.told()
}

// stopBlink ends the blink and returns when no card blinks and every device is closed.
func (s *Sitting) stopBlink() {
	s.mu.Lock()
	var ran *blinkRun
	if s.blinking != nil || s.blinkView != nil {
		ran = s.dropBlink()
		s.told()
	}
	s.mu.Unlock()
	if ran != nil {
		<-ran.done
	}
}
