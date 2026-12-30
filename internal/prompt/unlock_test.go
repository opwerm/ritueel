package prompt

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTheQuestionsOfAnUnlock(t *testing.T) {
	ctx := context.Background()
	term := newPM("first pass phrase", "second pass phrase", "zq7xw4", "zq7xw4", "zq7xw4", "nv3km8", "root-a")
	src := pmSource(t, term)

	got, err := src.UnlockPassphrase(ctx, []string{"One sentence.", "Another one."}, false)
	if err != nil || string(got) != "first pass phrase" {
		t.Fatal(err)
	}
	if got, err = src.UnlockPassphrase(ctx, nil, true); err != nil || string(got) != "second pass phrase" {
		t.Fatal(err)
	}
	if got, err = src.UnlockNewPIN(ctx, "root-a", ""); err != nil || !bytes.Equal(got, []byte("zq7xw4")) {
		t.Fatal(err)
	}
	if got, err = src.UnlockNewPIN(ctx, "root-a", "The two entries were not the same."); !errors.Is(err, ErrMismatch) || got != nil {
		t.Fatalf("two entries that differ: %v", err)
	}
	if !pmZero(term.handed[4:6]) {
		t.Error("two entries that differ were not cleared")
	}
	if got, err = src.UnlockConfirm(ctx, "root-a"); err != nil || string(got) != "root-a" {
		t.Fatal(err)
	}
}

func TestTheQuestionsOfAnUnlockNeedATerminal(t *testing.T) {
	term := newPM("zq7xw4", "zq7xw4")
	term.terminal = false
	src := pmSource(t, term)
	if _, err := src.UnlockNewPIN(context.Background(), "root-a", ""); !errors.Is(err, ErrPINNotTerminal) {
		t.Error(err)
	}
	if _, err := src.UnlockPassphrase(context.Background(), nil, false); !errors.Is(err, ErrNotTerminal) {
		t.Error(err)
	}
	if term.reads != 0 || strings.Contains(unlockPINQuestion, "—") {
		t.Error("an entry was read")
	}
}
