package wanted_test

import (
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// The member touch of a delegation: what a card asks for at each use of the key that is made on it.

const (
	touchFile = "want/delegations/daily.yaml"
	touchLine = 6
)

// withTouch is the delegation of a person for the capability, with the text given as the value of touch.
func withTouch(t testing.TB, capability, value string) string {
	t.Helper()
	return swap(t, personalSign, "capability: sign", "capability: "+capability) + "touch: " + value + "\n"
}

func TestTheTouchOfADelegationIsRead(t *testing.T) {
	for _, r := range []struct{ name, text, want string }{
		{"absent for sign", personalSign, ""},
		{"absent for authenticate", swap(t, personalSign, "sign", "authenticate"), ""},
		{"on for sign", withTouch(t, "sign", "on"), wanted.TouchOn},
		{"off for sign", withTouch(t, "sign", "off"), wanted.TouchOff},
		{"cached for sign", withTouch(t, "sign", "cached"), wanted.TouchCached},
		{"on for authenticate", withTouch(t, "authenticate", "on"), wanted.TouchOn},
		{"off for authenticate", withTouch(t, "authenticate", "off"), wanted.TouchOff},
		{"cached for authenticate", withTouch(t, "authenticate", "cached"), wanted.TouchCached},
		{"on in quotes", withTouch(t, "authenticate", `"on"`), wanted.TouchOn},
		{"before the capability", swap(t, personalSign, "capability", "touch: cached\ncapability"), wanted.TouchCached},
	} {
		t.Run(r.name, func(t *testing.T) {
			d, err := wanted.ParseDelegation("daily", []byte(r.text), mustPersonal(t))
			if err != nil {
				t.Fatal(err)
			}
			if d.Touch != r.want {
				t.Errorf("touch is %q, want %q", d.Touch, r.want)
			}
		})
	}
}

func TestTheTouchOfADelegationIsStrict(t *testing.T) {
	on := withTouch(t, "sign", "on")
	parse := func(text string) error {
		d, err := wanted.ParseDelegation("daily", []byte(text), mustPersonal(t))
		if (d == nil) == (err == nil) {
			return errBoth
		}
		return err
	}
	rows := []refusalRow{
		{"a boolean", withTouch(t, "sign", "true"), on, touchLine, []string{"touch must be a string"}},
		{"a number", withTouch(t, "sign", "1"), "", touchLine, []string{"touch must be a string"}},
		{"nothing", withTouch(t, "sign", ""), "", touchLine, []string{"a null or an empty value"}},
		{"null", withTouch(t, "sign", "null"), "", touchLine, []string{"a null or an empty value"}},
		{"an empty text", withTouch(t, "sign", `""`), "", touchLine, []string{"touch must be"}},
		{"On", withTouch(t, "sign", "On"), "", touchLine, []string{"touch must be"}},
		{"ON", withTouch(t, "authenticate", "ON"), "", touchLine, []string{"touch must be"}},
		{"yes", withTouch(t, "sign", "yes"), "", touchLine, []string{"touch must be"}},
		{"always, the word of a PIV slot", withTouch(t, "sign", "always"), "", touchLine, []string{"touch must be"}},
		{"fixed, the word of a card tool", withTouch(t, "sign", "fixed"), "", touchLine, []string{"touch must be"}},
		{"a space after the word", withTouch(t, "sign", `"on "`), "", touchLine, []string{"touch must be"}},
		{"a list", withTouch(t, "sign", "[on]"), "", touchLine, []string{"touch"}},
		{"a mapping", withTouch(t, "sign", "{sign: on}"), "", touchLine, []string{"touch"}},
		{"twice", on + "touch: on\n", on, touchLine + 1, []string{"touch"}},
		{"in upper case", swap(t, on, "touch", "Touch"), on, touchLine, []string{`the member "Touch" is not known`}},
	}
	runRefusals(t, touchFile, parse, rows)
}

// touch is for a key on a card of a person: every other delegation that names it is refused.
func TestTheTouchOfADelegationIsForAKeyOnACard(t *testing.T) {
	const word = "touch"
	_ = refuseDelegation(t, goodX509Delegation+"touch: on\n", 6, word, "x509-intermediate")
	_ = refuseDelegation(t, goodSSHDelegation+"touch: on\n", 5, word, "ssh-ca-key")
	for _, value := range []string{"on", "off", "cached"} {
		_ = refuseDelegation(t, goodOpenPGPDelegation+"touch: "+value+"\n", 7, word, "a personal bundle only")
	}
	software := mustSettings(t, swap(t, personalPerson, "[openpgp-card, software]", "[software]"))
	d, err := wanted.ParseDelegation("daily", []byte(withTouch(t, "sign", "on")), software)
	if d != nil {
		t.Error("a value beside the error")
	}
	_ = wantFault(t, err, touchFile, touchLine, "policy.stores", "does not list openpgp-card")
	card := mustSettings(t, swap(t, personalPerson, "[openpgp-card, software]", "[openpgp-card]"))
	if _, err := wanted.ParseDelegation("daily", []byte(withTouch(t, "sign", "on")), card); err != nil {
		t.Errorf("a policy with the card alone: %v", err)
	}
}
