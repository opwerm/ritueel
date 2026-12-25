package ceremony

import (
	"context"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// PlanEncryptionKeys sets the switch of the make of an encryption key for one test.
func PlanEncryptionKeys(t testing.TB, on bool) {
	t.Helper()
	was := planEncryptionKeys
	planEncryptionKeys = on
	t.Cleanup(func() { planEncryptionKeys = was })
}

// EncryptionBlockNeverFits makes every secret block too long for its backup, for one test.
func EncryptionBlockNeverFits(t testing.TB) {
	t.Helper()
	was := encryptionBlockFits
	encryptionBlockFits = func(int) bool { return false }
	t.Cleanup(func() { encryptionBlockFits = was })
}

// EncryptionHasNoRoom makes every certificate too full for one more subkey, for one test.
func EncryptionHasNoRoom(t testing.TB) {
	t.Helper()
	was := encryptionRoom
	encryptionRoom = func(*openpgp.ForeignKey, *openpgp.EncryptionSubkey, time.Time, int) error {
		return openpgp.ErrAdoptionLimit
	}
	t.Cleanup(func() { encryptionRoom = was })
}

// PlanEncryptionAgain is the step of a run that makes the plan of a saved one again, for the plan of a make: copies are the wanted files that the
// saved plan was made from. It returns the bytes of the plan that it made.
func PlanEncryptionAgain(w *fsx.Writer, plan *PlanOut, copies []wanted.File, now func() time.Time) ([]byte, error) {
	r := &run{ctx: context.Background(), in: RunIn{Writer: w, Env: Env{Now: now}, Plan: plan}, plan: plan, copies: copies}
	op, err := r.planAgain()
	if err != nil {
		return nil, err
	}
	return op.plan.JSON, nil
}
