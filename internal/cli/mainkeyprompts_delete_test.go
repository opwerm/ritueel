package cli

import (
	"context"
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

func TestTheTerminalRefusesTheDeleteOfAStoppedBirth(t *testing.T) {
	typed, err := mainKeyPrompts{}.Deletes(context.Background(), []ceremony.MainKeyHalfBorn{{Label: "B"}})
	var refusal *ceremony.BackendError
	if typed != nil || !errors.As(err, &refusal) {
		t.Errorf("%q %v", typed, err)
	}
}
