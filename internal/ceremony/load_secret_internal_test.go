package ceremony

import (
	"bytes"
	"context"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

type ldKeeps struct{ typed []byte }

func (k *ldKeeps) BackupPassphrase(context.Context, string, bool) ([]byte, error) {
	k.typed = []byte("a typed passphrase")
	return k.typed, nil
}

func (k *ldKeeps) SealedPassphrase(context.Context, string, bool) ([]byte, error) { return nil, nil }

// What was typed is wiped also when the opening of the backup panics. The run has no state of a key here, so the opening panics.
func TestALoadKeyRunWipesThePassphraseWhenTheOpeningPanics(t *testing.T) {
	ask := &ldKeeps{}
	s := &loadRun{run: &run{ctx: context.Background(), in: RunIn{Load: LoadIn{Prompts: ask}}}}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the opening did not panic")
			}
		}()
		_, _, _ = s.askBackupPassphrase([]byte("a backup"), files.LoadKey{})
	}()
	if len(ask.typed) == 0 || !bytes.Equal(ask.typed, make([]byte, len(ask.typed))) {
		t.Errorf("the passphrase stays: %q", ask.typed)
	}
}
