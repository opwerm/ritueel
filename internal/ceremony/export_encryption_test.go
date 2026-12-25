package ceremony

import (
	"context"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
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

// PlanLoadAtCount plans the load of a Found again as for a history that holds count loads of cards.
func PlanLoadAtCount(f *Found, count int) error {
	f.Facts.LoadCount = count
	return planLoad(f, []dueLoad{*f.load})
}

// HeldPublic is the check of a key of a load against the certificate at a time.
func HeldPublic(f *Found, key files.LoadKey, replaced bool, now time.Time) error {
	_, _, err := heldPublic(f.Key, key, replaced, now)
	return err
}

// ReadLoadBackup is the read of a backup by the run of a load. A run finds a fault of a completed make's backup in the history before it reads it.
func ReadLoadBackup(w *fsx.Writer, f files.FileRef) error {
	_, err := (&loadRun{run: &run{in: RunIn{Writer: w}}}).readBackup(f)
	return err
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
