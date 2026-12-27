package prompt

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const sealedPass = "sealed file phrase for the tests"

func TestANewSealedPassphraseIsTypedTwiceAndAdvisesTheOneOfTheKeyFile(t *testing.T) {
	const adopted, published = "your key file or your backup", "the one of your backup of the encryption key, or a new one"
	for name, tc := range map[string]struct {
		typed          []string
		want           error
		underPublished bool
		says, saysNot  string
	}{
		"the same":            {[]string{sealedPass, sealedPass}, nil, false, adopted, "encryption key"},
		"differ":              {[]string{sealedPass, sealedPass + "x"}, ErrMismatch, false, adopted, "encryption key"},
		"under the published": {[]string{sealedPass, sealedPass}, nil, true, published, "key file"},
	} {
		term := newPM(tc.typed...)
		got, err := pmSource(t, term).NewSealedPassphrase(context.Background(), tc.underPublished)
		want := sealedPass
		if tc.want != nil {
			want = ""
		}
		if !errors.Is(err, tc.want) || string(got) != want || term.reads != 2 || term.restores != 1 {
			t.Errorf("%s: %v, %d reads", name, err, term.reads)
		}
		if asked := strings.Join(term.written(), ""); !strings.Contains(asked, "sealed file of the card") || !strings.Contains(asked, tc.says) || strings.Contains(asked, tc.saysNot) {
			t.Errorf("%s: asked %q", name, asked)
		}
		clear(got)
		if !pmZero(term.handed) {
			t.Errorf("%s: a typed line is not cleared", name)
		}
	}
}

// The passphrase of a file that exists is not held to the rules of a new one: a wrong one is found by the file, and asked again.
func TestTheSealedPassphraseIsAskedOnceAndNamesTheFile(t *testing.T) {
	term := newPM("short")
	got, err := pmSource(t, term).SealedPassphrase(context.Background(), "sealed/cards/day-00000000.age")
	if err != nil || string(got) != "short" || term.reads != 1 || !strings.Contains(strings.Join(term.written(), ""), "Passphrase of the sealed file sealed/cards/day-00000000.age: ") {
		t.Errorf("%v, %d reads, %q", err, term.reads, term.written())
	}
}

func TestWhichAdminPINIsOneOfThreeAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		typed  []string
		before bool
		want   PINChoice
		err    error
		asks   string
	}{
		"factory":             {[]string{"1"}, false, ChoiceFactory, nil, "does the card's OpenPGP application have?"},
		"sealed, before":      {[]string{"2"}, true, ChoiceSealed, nil, "had before the stopped set-up?"},
		"another, after two":  {[]string{"", "4", "3"}, false, ChoiceOther, nil, "3: another one, which you type"},
		"three that are none": {[]string{"0", "12", "a", "1"}, false, 0, ErrNoEntry, "a wrong one spends a try"},
	} {
		term := newPM(tc.typed...)
		got, err := pmSource(t, term).WhichAdminPIN(context.Background(), tc.before)
		if !errors.Is(err, tc.err) || got != tc.want || term.restores != 1 || !pmZero(term.handed) {
			t.Errorf("%s: %d, %v", name, got, err)
		}
		if !strings.Contains(strings.Join(term.written(), ""), tc.asks) {
			t.Errorf("%s: asked %q", name, term.written())
		}
	}
}
