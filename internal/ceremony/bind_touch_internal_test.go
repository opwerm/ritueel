package ceremony

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/wanted"
)

// A plan that is read says that the touch setting was held only when the setting that it shows is the wanted one.
func TestTheWantedTouchOfAPlanIsTheAttestedOne(t *testing.T) {
	card := func(touch, wanted string) PlanSubkey {
		return PlanSubkey{Store: "openpgp-card", Fingerprint: "ab", Firmware: "5.8.0", Touch: touch, TouchWanted: wanted}
	}
	for _, s := range []PlanSubkey{card("on", ""), card("off", "off"), card("on", "on"), card("on, fixed", "on"), card("cached, fixed", "cached"), {Store: "software"}, {Store: "openpgp-card"}} {
		if !s.attestedForm() {
			t.Errorf("refused: %+v", s)
		}
	}
	for _, s := range []PlanSubkey{card("off", "on"), card("on", "cached"), card("on", "on, fixed"), card("on", "always"), {Store: "software", TouchWanted: "on"}, {Store: "openpgp-card", Firmware: "5.8.0", Touch: "on"}, {Store: "openpgp-card", Fingerprint: "ab"}} {
		if s.attestedForm() {
			t.Errorf("accepted: %+v", s)
		}
	}
}

// A stored plan whose firmware, touch or unread extensions are not of their form is refused when it is read.
func TestAStoredPlanWithAFaultOfTheAttestedMembersIsRefused(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	check := func(change func(s *PlanSubkey)) error {
		fingerprint := strings.Repeat("a", wanted.FingerprintLen)
		s := PlanSubkey{
			Delegation: "daily", Request: "daily", Store: "openpgp-card", Card: "day-daily", Firmware: "5.8.0", Touch: "on",
			Capability: "sign", Fingerprint: strings.Repeat("b", wanted.FingerprintLen), Created: timeText(at), Ends: timeText(at.AddDate(1, 0, 0)),
		}
		change(&s)
		b := Bindings{
			Label: "A", Fingerprint: fingerprint, Algorithm: "ECDSA P-384", CertificateSHA256: strings.Repeat("c", 64),
			End: endNever, Subkeys: []PlanSubkey{s}, Writes: changeWrites(2, fingerprint, nil),
		}
		return b.check(at, 2)
	}
	if err := check(func(s *PlanSubkey) { s.UnreadExtensions = "1.3.6.1.4.1.41482.5.10 1.3.6.1.4.1.41482.5.11" }); err != nil {
		t.Fatalf("the good plan is refused: %v", err)
	}
	for name, change := range map[string]func(s *PlanSubkey){
		"no firmware":                 func(s *PlanSubkey) { s.Firmware = "" },
		"two numbers":                 func(s *PlanSubkey) { s.Firmware = "5.8" },
		"a leading zero":              func(s *PlanSubkey) { s.Firmware = "5.08.0" },
		"no number":                   func(s *PlanSubkey) { s.Firmware = "5.8.x" },
		"no touch":                    func(s *PlanSubkey) { s.Touch = "" },
		"an unknown touch":            func(s *PlanSubkey) { s.Touch = "always" },
		"a wanted touch of another":   func(s *PlanSubkey) { s.TouchWanted = "off" },
		"words for an extension":      func(s *PlanSubkey) { s.UnreadExtensions = "1.3 and more" },
		"a line end in an extension":  func(s *PlanSubkey) { s.UnreadExtensions = "1.3\n1.4" },
		"a key in a file with a card": func(s *PlanSubkey) { s.Store = "software" },
	} {
		if err := check(change); err == nil || !strings.Contains(err.Error(), "what the attestation of a card says") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Nothing is bound for a delegation whose card was not read.
func TestASubkeyIsNotBoundWhenItsCardWasNotRead(t *testing.T) {
	d := &wanted.Delegation{Name: "daily", Card: "day-daily"}
	for name, cards := range map[string][]*wanted.Card{
		"no card":                  nil,
		"a card that was not read": {{Name: "day-daily", Serial: "12345678"}},
		"a nil card":               {nil},
	} {
		if c, err := cardOf(cards, d); c != nil || err == nil || !strings.Contains(err.Error(), "was not read") {
			t.Errorf("%s: %v, %v", name, c, err)
		}
	}
	card, err := wanted.ParseCard("day-other", []byte("version: 1\nserial: \"12345678\"\nkind: day-to-day\napplications: [openpgp]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := cardOf([]*wanted.Card{card}, d); c != nil || err == nil {
		t.Errorf("the card of another name: %v, %v", c, err)
	}
}
