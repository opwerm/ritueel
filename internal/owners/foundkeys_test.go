package owners_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/owners"
)

func foundPlan() *owners.Plan {
	p := gpgPlan()
	p.Answers = owners.FoundKeysAnswers()
	fp := strings.Repeat("0123456789", 4)
	p.FoundKeys = []owners.FoundKeys{{Label: "B", Add: []string{fp}, End: []owners.FoundEnd{{Fingerprint: fp, Reason: "compromised"}},
		RootCard: "root-a", OldMail: true, Packets: "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nabc\n-----END PGP PUBLIC KEY BLOCK-----\n"}}
	return p
}

func TestThePlanOfFoundKeysIsReadAsItWasWritten(t *testing.T) {
	s, _ := newStore(t)
	o := owners.Owner{Name: "Ada", Folder: "ada"}
	p := foundPlan()
	ok(t, s.SavePlan(o, p))
	got, err := s.ReadPlan(o)
	ok(t, err)
	if !reflect.DeepEqual(got.FoundKeys, p.FoundKeys) {
		t.Errorf("read %+v", got.FoundKeys)
	}
}

func TestADamagedPlanOfFoundKeysIsRefused(t *testing.T) {
	s, _ := newStore(t)
	o := owners.Owner{Name: "Ada", Folder: "ada"}
	for what, change := range map[string]func(p *owners.Plan){
		"found keys in another goal":  func(p *owners.Plan) { p.Answers = gpgPlan().Answers },
		"no found keys in that goal":  func(p *owners.Plan) { p.FoundKeys = nil },
		"no label":                    func(p *owners.Plan) { p.FoundKeys[0].Label = "" },
		"one label twice":             func(p *owners.Plan) { p.FoundKeys = append(p.FoundKeys, p.FoundKeys[0]) },
		"no fingerprint":              func(p *owners.Plan) { p.FoundKeys[0].Add = []string{"ab"} },
		"no such reason":              func(p *owners.Plan) { p.FoundKeys[0].End[0].Reason = "lost" },
		"keys to add with no packets": func(p *owners.Plan) { p.FoundKeys[0].Packets = "" },
		"not a public key":            func(p *owners.Plan) { p.FoundKeys[0].Packets = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----" },
		"too many packets":            func(p *owners.Plan) { p.FoundKeys[0].Packets += strings.Repeat("a", 800<<10) },
		"a serial as the card":        func(p *owners.Plan) { p.FoundKeys[0].RootCard = "1234567" },
	} {
		p := foundPlan()
		change(p)
		if err := s.SavePlan(o, p); err == nil {
			t.Errorf("%s: it was written", what)
		}
	}
	// a file that was changed by hand is damaged
	ok(t, s.SavePlan(o, foundPlan()))
	path := filepath.Join(s.OwnerPath(o), "plan.json")
	data, err := os.ReadFile(path)
	ok(t, err)
	ok(t, os.WriteFile(path, []byte(strings.Replace(string(data), `"compromised"`, `"none"`, 1)), 0o600))
	var damaged *owners.Damaged
	if _, err := s.ReadPlan(o); !errors.As(err, &damaged) {
		t.Errorf("a changed file: %v", err)
	}
}
