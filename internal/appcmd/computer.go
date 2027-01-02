package appcmd

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/cardtouch"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/weblink"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/apppage"
)

// reasonCardHeld is the code of a card that another program uses, as the command line has it.
const reasonCardHeld = "card-held"

// ThisComputer is the computer that the program runs on: its window, its USB readers, its disks and its normal browser.
// Only the program calls it, and no test.
func ThisComputer(getenv func(string) string) *Computer {
	return &Computer{
		Page: apppage.Files,
		Open: func(ctx context.Context, o window.Options) (Window, error) {
			w, err := window.Open(ctx, o)
			if err != nil {
				return nil, err // not w: a nil *window.Window in a Window is not a nil Window
			}
			return w, nil
		},
		Readers: app.Readers{
			Watch:    usbreader.Watch,
			Identify: usbreader.Identify,
			Touch:    cardtouch.Host(),
			DayPIN: func(ctx context.Context, serial openpgpapp.Serial) (daycard.PINSession, error) {
				s, err := openDay(ctx, serial)
				if err != nil {
					return nil, err
				}
				return s, nil
			},
			DayHand: func(ctx context.Context, serial openpgpapp.Serial) (daycard.PINActSession, error) {
				s, err := openDay(ctx, serial)
				if err != nil {
					return nil, err
				}
				return s, nil
			},
			// The root cards are opened by the drivers of the packages that use them, so those members stay nil.
			Cards: next.Cards{
				Ports: usbreader.List,
				Day: func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
					s, err := openDay(ctx, serial)
					if err != nil {
						return nil, err
					}
					return s, nil
				},
				Management: func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
					s, err := bySerial(ctx, serial, usbreader.List, func(c usbreader.Choice) (*mgmtapp.Session, error) {
						return usbreader.OpenManagement(c, mgmtapp.Options{})
					})
					if err != nil {
						return nil, err
					}
					return s, nil
				},
			},
		},
		Disks:   places.New(getenv),
		Links:   weblink.NewOpener(getenv).Open,
		Getenv:  getenv,
		Publish: publishProcess(getenv),
	}
}

func openDay(ctx context.Context, serial openpgpapp.Serial) (*openpgpapp.Session, error) {
	return bySerial(ctx, serial, usbreader.List, func(c usbreader.Choice) (*openpgpapp.Session, error) {
		return usbreader.Open(c, openpgpapp.Options{})
	})
}

// bySerial opens the card with the serial number, at whatever port it is. Another card is only asked which one it is.
func bySerial[S any](ctx context.Context, serial openpgpapp.Serial, list func() ([]string, error), open func(usbreader.Choice) (S, error)) (S, error) {
	var none S
	ports, err := list()
	if err != nil {
		return none, err
	}
	held, other := false, error(nil)
	for _, port := range ports {
		if err := ctx.Err(); err != nil {
			return none, err
		}
		s, err := open(usbreader.Choice{Port: port, Serial: serial.String()})
		switch {
		case err == nil:
			return s, nil
		case errors.Is(err, openpgpapp.ErrWrongSerial):
		case errors.Is(err, usbreader.ErrBusy):
			held = true
		default:
			other = err
		}
	}
	switch {
	case held:
		return none, &ceremony.BackendError{Reasons: []string{reasonCardHeld}, Msg: "another program holds a card"}
	case other != nil:
		return none, other
	}
	return none, openpgpapp.ErrWrongSerial
}
