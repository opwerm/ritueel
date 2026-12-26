package prompt

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/jsonset"
)

// This file asks for the PIN of the root card that holds the published main key, for a run that signs with it.

const rootSignPINQuestion = "The PIN of the root card %s, serial %s (it is not shown).\n" +
	"It is checked now, before anything is written, and kept in memory for this run only, for the signatures of this card.\n" +
	"A PIN that the card does not take ends the run and is not asked again. It spends one of three tries: "

// RootSignPIN asks for the PIN of the root card, once, with the echo off. The line is not judged here. The caller
// clears it. An input that is not a terminal is an [ErrPINNotTerminal].
func (s *Source) RootSignPIN(ctx context.Context, card, serial string) ([]byte, error) {
	question := fmt.Sprintf(rootSignPINQuestion, jsonset.EscapeExact(card), jsonset.EscapeExact(serial))
	line, err := s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, question) })
	if errors.Is(err, ErrNotTerminal) {
		return nil, ErrPINNotTerminal
	}
	return line, err
}
