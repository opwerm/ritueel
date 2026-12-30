// Package yes asks for the yes to a ceremony on the question page of the window (records 0018 and 0029). It stands between
// the engine, which knows no page, and the page, which knows no ceremony. A plan that signs is confirmed by typing the name
// or the e-mail address that the page asks for, and a step that signs nothing by a button.
//
// The package holds no rule of its own. The page reads the plan again before it gives the yes, and the engine does so once
// more after it.
package yes

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/window/question"
)

// Page is the part of a window that asks for a yes. Both a window and a desk of package question are one.
type Page interface {
	Confirm(ctx context.Context, p question.Plan) error
	Begin(ctx context.Context, s question.Step) error
}

type asker struct{ page Page }

// In is the window of the engine whose questions the page shows.
func In(page Page) ceremony.Window { return asker{page} }

// Sign asks for the typed yes.
func (a asker) Sign(ctx context.Context, q ceremony.WindowQuestion) (ceremony.WindowAnswer, error) {
	p := question.Plan{
		Title: q.Title, Name: q.Name, Email: q.Email, Words: q.Words, Signatures: q.Signatures, Digest: q.Digest, Again: q.Again,
	}
	for _, c := range q.Cards {
		p.Cards = append(p.Cards, question.Card{Name: c.Name, Serial: c.Serial})
	}
	if err := a.page.Confirm(ctx, p); err != nil {
		return ceremony.WindowAnswer{}, noYes(err)
	}
	return ceremony.WindowAnswer{Digest: q.Digest, ByEmail: p.ByEmail()}, nil
}

// Begin asks for the button.
func (a asker) Begin(ctx context.Context, q ceremony.WindowQuestion) (ceremony.WindowAnswer, error) {
	s := question.Step{Title: q.Title, Lines: q.Words, Button: q.Button, Digest: q.Digest, Again: q.Again}
	if err := a.page.Begin(ctx, s); err != nil {
		return ceremony.WindowAnswer{}, noYes(err)
	}
	return ceremony.WindowAnswer{Digest: q.Digest}, nil
}

// noYes says to the engine whether the person said no, which includes a window that was closed. Any other error is a window
// that could not ask.
func noYes(err error) error {
	if errors.Is(err, question.ErrNo) {
		return fmt.Errorf("%w: %w", ceremony.ErrNotConfirmed, err)
	}
	return err
}
