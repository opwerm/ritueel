package prompt

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const backupPass = "backup phrase for the prompt tests"

func TestANewBackupPassphraseIsTypedTwiceAndIsOneOfItsOwn(t *testing.T) {
	const adopted, published = "The one of your key file is refused.", "ritueel does not compare it with another."
	for name, tc := range map[string]struct {
		typed          []string
		want           error
		underPublished bool
		says, saysNot  string
	}{
		"the same":            {[]string{backupPass, backupPass}, nil, false, adopted, "compare"},
		"differ":              {[]string{backupPass, backupPass + "x"}, ErrMismatch, false, adopted, "compare"},
		"under the published": {[]string{backupPass, backupPass}, nil, true, published, "key file"},
	} {
		term := newPM(tc.typed...)
		got, err := pmSource(t, term).NewBackupPassphrase(context.Background(), tc.underPublished)
		want := backupPass
		if tc.want != nil {
			want = ""
		}
		if !errors.Is(err, tc.want) || string(got) != want || term.reads != 2 || term.restores != 1 {
			t.Errorf("%s: %v, %d reads", name, err, term.reads)
		}
		if asked := strings.Join(term.written(), ""); !strings.Contains(asked, "backup of the encryption key") || !strings.Contains(asked, tc.says) || strings.Contains(asked, tc.saysNot) {
			t.Errorf("%s: asked %q", name, asked)
		}
		clear(got)
		if !pmZero(term.handed) {
			t.Errorf("%s: a typed line is not cleared", name)
		}
	}
}

// The passphrase of a backup that exists is not held to the rules of a new one: a wrong one is found by the file, and asked again.
func TestTheBackupPassphraseIsAskedOnceAndNamesTheFile(t *testing.T) {
	term := newPM("short")
	got, err := pmSource(t, term).BackupPassphrase(context.Background(), "sealed/encryption/x.age")
	const ask = "Passphrase of the backup sealed/encryption/x.age (the one that you typed when it was made): "
	if err != nil || string(got) != "short" || term.reads != 1 || !strings.Contains(strings.Join(term.written(), ""), ask) {
		t.Errorf("%v, %d reads, %q", err, term.reads, term.written())
	}
}
