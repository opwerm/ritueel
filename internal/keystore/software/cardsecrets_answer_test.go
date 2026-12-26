package software

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// answerKinds are the errors that a run tells apart.
var answerKinds = []error{ErrParams, ErrPassphrase, ErrWrongPassphrase, ErrSealedFile, ErrAnswerOtherCard, ErrAnswerOtherRequest}

// wantAnswerRefusal holds err to exactly one of the kinds, with no content and no secret in any form of it.
func wantAnswerRefusal(t *testing.T, what string, c *CardSecrets, err, kind error) {
	t.Helper()
	if c != nil || err == nil {
		t.Errorf("%s: a content, or no error: %v", what, err)
		return
	}
	for _, k := range answerKinds {
		if errors.Is(err, k) != errors.Is(kind, k) {
			t.Errorf("%s: the error is %v, want only %v", what, err, kind)
		}
	}
	noSecretIn(t, what, err)
}

func noSecretIn(t *testing.T, what string, v any) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		text := fmt.Sprintf(verb, v)
		for _, s := range []string{testPUK, testManagementKey, testPass, "12345678", "0102030405060708", "age-encryption"} {
			if strings.Contains(text, s) {
				t.Errorf("%s: %s shows %q: %s", what, verb, s, text)
			}
		}
	}
}

func TestTheAnswerToARequestOpens(t *testing.T) {
	lowWork(t)
	file, err := SealCardSecrets([]byte(testPass), testPIVSecrets())
	if err != nil {
		t.Fatal(err)
	}
	c, err := OpenCardSecretsAnswer([]byte(testPass), file, "root-a", "0123", 1)
	if err != nil || !SameCardSecrets(c, testPIVSecrets()) {
		t.Fatalf("%v", err)
	}
	noSecretIn(t, "the content", c)
	noSecretIn(t, "the content by value", *c)
	noSecretIn(t, "a secret", c.Secrets[0])
	c.Wipe()
}

func TestAnAnswerThatIsNotTheOneOfTheRequestIsRefused(t *testing.T) {
	lowWork(t)
	good := sealedOf(t, testContent2)
	changed := bytes.Clone(good)
	changed[len(changed)-1] ^= 1
	with := func(old, new string) []byte {
		s := strings.Replace(testContent2, old, new, 1)
		if s == testContent2 {
			t.Fatalf("%q is not in the content", old)
		}
		return sealedOf(t, s)
	}
	openPGP, err := SealCardSecrets([]byte(testPass), testSecrets())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what         string
		pass         string
		file         []byte
		card, serial string
		generation   int
		kind         error
	}{
		{"a wrong passphrase", testPass + "x", good, "root-a", "123", 1, ErrWrongPassphrase},
		{"a short passphrase", "short", good, "root-a", "123", 1, ErrPassphrase},
		{"a changed byte", testPass, changed, "root-a", "123", 1, ErrSealedFile},
		{"a cut file", testPass, good[:len(good)-5], "root-a", "123", 1, ErrSealedFile},
		{"not a sealed file", testPass, []byte(testContent2), "root-a", "123", 1, ErrSealedFile},
		{"an empty file", testPass, nil, "root-a", "123", 1, ErrSealedFile},
		{"the secrets of an OpenPGP card", testPass, openPGP, "root-a", "123", 1, ErrSealedFile},
		{"the factory PUK", testPass, with(testPUK, "12345678"), "root-a", "123", 1, ErrSealedFile},
		{"the factory management key", testPass, with(testManagementKey, strings.Repeat("0102030405060708", 3)), "root-a", "123", 1, ErrSealedFile},
		{"another card", testPass, good, "root-a", "124", 1, ErrAnswerOtherCard},
		{"another card with another name", testPass, good, "root-b", "124", 2, ErrAnswerOtherCard},
		{"another card file", testPass, good, "root-b", "123", 1, ErrAnswerOtherRequest},
		{"another generation", testPass, good, "root-a", "123", 2, ErrAnswerOtherRequest},
		{"no card in the request", testPass, good, "", "123", 1, ErrParams},
		{"no serial in the request", testPass, good, "root-a", "", 1, ErrParams},
		{"a serial of zero in the request", testPass, good, "root-a", "0", 1, ErrParams},
		{"no generation in the request", testPass, good, "root-a", "123", 0, ErrParams},
	} {
		c, err := OpenCardSecretsAnswer([]byte(tc.pass), tc.file, tc.card, tc.serial, tc.generation)
		wantAnswerRefusal(t, tc.what, c, err, tc.kind)
	}
}
