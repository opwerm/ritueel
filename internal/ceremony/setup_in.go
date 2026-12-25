package ceremony

import (
	"context"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// AdminPINAnswer is the answer to the question which Admin PIN a card has, or had, when the bundle holds a sealed one of an earlier set-up.
type AdminPINAnswer int

// The answers. The zero value is no answer.
const (
	// AdminPINFactory: the card was reset, so it has the factory PIN.
	AdminPINFactory AdminPINAnswer = iota + 1
	// AdminPINSealed: the PIN is the one in the current sealed file of the card, which its passphrase opens.
	AdminPINSealed
	// AdminPINTyped: another PIN, which the person types.
	AdminPINTyped
)

// SetupPrompts is what the run of the set-up of a card asks a person at a terminal. Each call asks once; the run decides what is asked again. The run
// wipes every secret that it gets, and after an error a call returns none.
type SetupPrompts interface {
	// NewPassphrase asks for the passphrase of the new sealed file, typed twice.
	NewPassphrase(ctx context.Context) ([]byte, error)
	// SealedPassphrase asks for the passphrase of the sealed file at the path, which exists already. again is true after one that did not open it.
	SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// WhichAdminPIN asks which PIN the card has. before is true when the run finishes a stopped set-up: the question is then which one it had
	// before that.
	WhichAdminPIN(ctx context.Context, before bool) (AdminPINAnswer, error)
	// CurrentAdminPIN asks for the PIN itself. before is as in WhichAdminPIN. empty is true for an empty line, which stands for the factory PIN.
	CurrentAdminPIN(ctx context.Context, before bool) (pin apdu.Secret, empty bool, err error)
}

// SetupIn is what the run of the set-up of a card takes from outside the bundle. The run opens the card with [RunIn.OpenCard].
type SetupIn struct {
	// Prompts is required.
	Prompts SetupPrompts
}
