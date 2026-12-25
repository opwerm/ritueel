package wanted_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

func TestTheEncryptionGenerationOfARootFile(t *testing.T) {
	const head = "version: 1\nkind: openpgp\n"
	for text, want := range map[string]int{
		"":                  0,
		"encryption: false": 0,
		"encryption: true":  1,
		"encryption: true\nencryption_generation: 1":         1,
		"encryption: true\nencryption_generation: 2":         2,
		"encryption: true\nencryption_generation: 999999999": 999999999,
	} {
		r, err := wanted.ParseRoot("openpgp", []byte(head+text+"\n"))
		if err != nil || r.EncryptionGeneration() != want {
			t.Errorf("%q: %v, generation %d, want %d", text, err, r.EncryptionGeneration(), want)
		}
	}
	for _, v := range []string{"0", "-1", "01", "1.5", "\"2\"", "true", "", "[1]", "1000000000"} {
		if _, err := wanted.ParseRoot("openpgp", []byte(head+"encryption: true\nencryption_generation: "+v+"\n")); err == nil {
			t.Errorf("encryption_generation: %s is accepted", v)
		}
	}
	for name, c := range map[string]struct{ text, want string }{
		"with no encryption":    {head + "encryption_generation: 2\n", "only with encryption: true"},
		"with encryption false": {head + "encryption: false\nencryption_generation: 2\n", "only with encryption: true"},
		"in an x509 file":       {"version: 1\nkind: x509\nencryption_generation: 2\n", "OpenPGP root file"},
		"twice":                 {head + "encryption: true\nencryption_generation: 1\nencryption_generation: 2\n", ""},
	} {
		_, err := wanted.ParseRoot("openpgp", []byte(c.text))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
	var none *wanted.Root
	if none.EncryptionGeneration() != 0 {
		t.Error("a nil root has a generation")
	}
}

func TestTheDecryptionTouchOfACard(t *testing.T) {
	card := func(kind, apps, rest string) (*wanted.Card, error) {
		return wanted.ParseCard("daily", []byte("version: 1\nserial: \"1\"\nkind: "+kind+"\napplications: ["+apps+"]\n"+rest))
	}
	for _, c := range []struct{ kind, apps, rest, want string }{
		{"day-to-day", "openpgp", "", "on"},
		{"day-to-day", "openpgp", "decryption_touch: on\n", "on"},
		{"day-to-day", "openpgp, fido2", "decryption_touch: cached\n", "cached"},
		{"rehearsal", "openpgp", "decryption_touch: cached\n", "cached"},
		{"day-to-day", "fido2", "", ""},
		{"root", "openpgp", "", ""},
		{"server", "openpgp", "", ""},
	} {
		got, err := card(c.kind, c.apps, c.rest)
		if err != nil || got.DecryptionTouch != c.want {
			t.Errorf("%s [%s] %q: %v, %+v, want %q", c.kind, c.apps, c.rest, err, got, c.want)
		}
	}
	for name, c := range map[string]struct{ kind, apps, value, want string }{
		"off":             {"day-to-day", "openpgp", "off", "with the PIN alone"},
		"fixed":           {"day-to-day", "openpgp", "fixed", "without a reset"},
		"cached-fixed":    {"day-to-day", "openpgp", "cached-fixed", "without a reset"},
		"another word":    {"day-to-day", "openpgp", "always", "on or cached"},
		"a boolean":       {"day-to-day", "openpgp", "true", "string"},
		"no value":        {"day-to-day", "openpgp", "", "empty value"},
		"a root card":     {"root", "openpgp", "on", "day-to-day or rehearsal"},
		"a server card":   {"server", "openpgp", "on", "day-to-day or rehearsal"},
		"with no openpgp": {"day-to-day", "fido2", "cached", "day-to-day or rehearsal"},
	} {
		_, err := card(c.kind, c.apps, "decryption_touch: "+c.value+"\n")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
	if _, err := card("day-to-day", "openpgp", "decryption_touch: on\ndecryption_touch: cached\n"); err == nil {
		t.Error("decryption_touch twice is accepted")
	}
}
