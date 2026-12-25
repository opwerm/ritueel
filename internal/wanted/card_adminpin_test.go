package wanted_test

import (
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

func TestTheAdminPINGenerationOfACard(t *testing.T) {
	const head = "version: 1\nserial: \"1\"\nkind: day-to-day\napplications: [openpgp]\n"
	for text, want := range map[string]int{
		"":                                1,
		"admin_pin_generation: 1\n":       1,
		"admin_pin_generation: 2\n":       2,
		"admin_pin_generation: 9999999\n": 9999999,
	} {
		c, err := wanted.ParseCard("daily", []byte(head+text))
		if err != nil || c.AdminPINGeneration != want {
			t.Errorf("%q: %v, %v, want the generation %d", text, c, err, want)
		}
	}
	for _, v := range []string{"0", "-1", "01", "1.5", "\"2\"", "true", "", "[1]", "1000000000"} {
		if c, err := wanted.ParseCard("daily", []byte(head+"admin_pin_generation: "+v+"\n")); err == nil {
			t.Errorf("admin_pin_generation: %s is accepted: %d", v, c.AdminPINGeneration)
		}
	}
}
