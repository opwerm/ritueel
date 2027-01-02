package app

import (
	"context"
	"errors"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window/question"
)

// pinFloor is the least number of tries with which a ceremony sends the PIN of a root card (record 0005, rule 19).
const pinFloor = 3

// checkRootPINs asks for the PIN of each root card of the run that has too few tries for a ceremony, before the yes: a right PIN
// gives the tries back and the step goes on. goOn is false when the run does not begin: with a stop the person read why, and
// without one they said no.
func (l *Leader) checkRootPINs(ctx context.Context, a *asker) (goOn bool, stop *StopView, err error) {
	for _, s := range a.needPINs() {
		if s.Kind != next.RootCardPIN || a.tries[s.Card] >= pinFloor {
			continue
		}
		serial, err := serialOf(s.Serial)
		if err != nil {
			return false, nil, err
		}
		if err := a.plan.opens.check(uint32(serial)); err != nil {
			return false, nil, err
		}
		err = l.checkRootPIN(ctx, s.Card, s.Serial)
		switch {
		case ctx.Err() != nil:
			return false, nil, ctx.Err()
		case errors.Is(err, question.ErrNo):
			return false, nil, nil
		case err != nil:
			if err := l.Say(ctx, haltTitle, checkSentence(err)); err != nil {
				return false, nil, err
			}
			stop = &StopView{Why: StopStopped}
			l.rest = Now{Phase: PhaseMissed, Stop: stop}
			return false, stop, l.s.look(ctx)
		}
		a.tries[s.Card] = pinFloor
	}
	return true, nil, nil
}

// checkRootPIN is the check of the PIN of one root card, with its page.
func (l *Leader) checkRootPIN(ctx context.Context, card, serial string) error {
	return l.askRootPIN(ctx, card, serial, "", false, nil)
}

// askRootPIN is [Leader.checkRootPIN] for a page whose first sentence is first, when it is not empty. wrong says that the
// card refused the PIN that was typed before.
// again, when it is not nil, judges the card once more after the answer: see [ceremony.PINCheckIn].
func (l *Leader) askRootPIN(ctx context.Context, card, serial, first string, wrong bool, again func(context.Context) error) error {
	_, err := ceremony.CheckRootPIN(ctx, ceremony.PINCheckIn{Card: card, Serial: serial, Row: wanted.FirstBundleRow,
		Open: l.s.cfg.Readers.RootCheck, NoSerial: true, Again: again, Ask: func(ctx context.Context, words []string, tries int) ([]byte, error) {
			if first != "" {
				words[0] = first
			}
			pins, err := l.s.cfg.Window.PINs(ctx, question.PINs{Title: "Check the PIN of " + card, Lines: words, Button: "Check the PIN",
				PINs: []question.CardPIN{{What: question.RootCardPIN, Card: card, Tries: tries, Wrong: wrong}}})
			if err != nil {
				return nil, err
			}
			return pins[0], nil
		}})
	return err
}

// checkSentence is what a person reads about a check that did not end well. The words of a refusal about the PIN are those of the
// command line, and hold no serial number and no path.
func checkSentence(err error) string {
	var backend *ceremony.BackendError
	if errors.As(err, &backend) && backend.Msg != "" {
		return strings.ToUpper(backend.Msg[:1]) + backend.Msg[1:] + "."
	}
	return sentence(err)
}
