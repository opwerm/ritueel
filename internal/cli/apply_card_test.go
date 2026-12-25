//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// A request whose key is on a card, in a later ceremony of a personal bundle: the evidence is checked with the
// certificates that the program carries (here those of a made-up maker) and held to the card file that the delegation
// names. The serial numbers are made up, and long enough that no digest in the output holds one by chance.
const (
	cardOfTheFile = 34561234
	anotherCard   = 23456789
)

// askCard is a request of the store openpgp-card for the delegation daily, whose card file has the serial number
// cardOfTheFile, with the evidence of a card with the serial number given.
func askCard(c *acCase, m *attesttest.Maker, serial int64, change func(f attesttest.CardFields) attesttest.CardFields) *exporttest.SubkeyRequest {
	c.t.Helper()
	r := c.ask("daily", "sign", strconv.Itoa(cardOfTheFile), "1")
	evidence := m.CardEvidence(c.t, r.Subkey, func(s *attesttest.Slot) {
		fields := s.Card.With(attesttest.CardSerial, attesttest.Integer(c.t, serial))
		if change != nil {
			fields = change(fields)
		}
		s.Card = &fields
	})
	c.put("requests/daily/daily.proof.json", string(withEvidence(c.t, r.Proof, handoff.StoreOpenPGPCard, evidence)))
	return r
}

func TestAKeyOnTheCardOfTheDelegationIsPlannedAndBound(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	m := useMadeUpMaker(t, c.now)
	r := askCard(c, m, cardOfTheFile, nil)
	p := c.do("apply", "--plan-only", "--key-dir", c.keys)
	if p.code != ExitOK {
		t.Fatalf("the plan: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
	for _, want := range []string{"the attestation of the maker shows that the card day-daily made the key itself", "the firmware is 5.8.0", `the touch setting was "on"`} {
		if !strings.Contains(p.stdout+p.stderr, want) {
			t.Errorf("the plan does not say %q:\n%s\n%s", want, p.stdout, p.stderr)
		}
	}
	if strings.Contains(p.stdout+p.stderr, "nothing proves") {
		t.Errorf("the words of a software key for a key on a card:\n%s\n%s", p.stdout, p.stderr)
	}

	// The plan file holds what was attested, and lists the card file, so that a later change of that file makes the plan stale.
	c.now = c.now.Add(time.Second)
	c.bind()
	paths, err := filepath.Glob(filepath.Join(c.bundle, "history", "*", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	type planFile struct {
		Wanted []struct {
			Path string `json:"path"`
		} `json:"wanted"`
		Bindings struct {
			Subkeys []struct {
				Fingerprint string `json:"fingerprint"`
				Store       string `json:"store"`
				Card        string `json:"card"`
				Firmware    string `json:"firmware"`
				Touch       string `json:"touch"`
			} `json:"subkeys"`
		} `json:"bindings"`
	}
	found := false
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var plan planFile
		if err := json.Unmarshal(data, &plan); err != nil {
			t.Fatal(err)
		}
		for _, s := range plan.Bindings.Subkeys {
			if s.Fingerprint != r.Fingerprint {
				continue
			}
			found = true
			if s.Store != "openpgp-card" || s.Card != "day-daily" || s.Firmware != "5.8.0" || s.Touch != "on" {
				t.Errorf("the subkey of the plan: %+v", s)
			}
			card := false
			for _, w := range plan.Wanted {
				card = card || w.Path == "want/cards/day-daily.yaml"
			}
			if !card {
				t.Errorf("the plan does not list the card file: %+v", plan.Wanted)
			}
		}
	}
	if !found {
		t.Errorf("no plan of %d holds the subkey", len(paths))
	}
	if h := c.do("check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// Evidence that is genuine and of another card, or that says the wrong thing of the key, is refused before a plan is
// written, in words that name no serial number.
func TestAKeyThatIsNotOnTheCardOfTheDelegationIsRefusedByThePlan(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	m := useMadeUpMaker(t, c.now)
	with := func(n int, value []byte) func(f attesttest.CardFields) attesttest.CardFields {
		return func(f attesttest.CardFields) attesttest.CardFields { return f.With(n, value) }
	}
	noTouch := func(f attesttest.CardFields) attesttest.CardFields { return f.Without(attesttest.CardTouch) }
	otherPrint := attesttest.Octets(t, []byte("made-up fingerprint.")...)
	for name, tc := range map[string]struct {
		serial int64
		change func(f attesttest.CardFields) attesttest.CardFields
		words  []string
	}{
		"another genuine card":      {anotherCard, nil, []string{"policy", "not the card in the file that the delegation names"}},
		"an imported key":           {cardOfTheFile, with(attesttest.CardSource, attesttest.Integer(t, 0)), []string{"proof-invalid", "made the key itself"}},
		"an old firmware":           {cardOfTheFile, with(attesttest.CardFirmware, attesttest.Octets(t, 5, 7, 2)), []string{"proof-invalid", "older than 5.7.4"}},
		"another key's fingerprint": {cardOfTheFile, with(attesttest.CardFingerprint, otherPrint), []string{"proof-invalid", "not that of the subkey"}},
		"no touch setting":          {cardOfTheFile, noTouch, []string{"proof-invalid", "touch setting"}},
		"a creation time of zero":   {cardOfTheFile, with(attesttest.CardCreated, attesttest.Octets(t, 0, 0, 0, 0)), []string{"proof-invalid", "creation time"}},
	} {
		t.Run(name, func(t *testing.T) {
			askCard(c, m, tc.serial, tc.change)
			before := sharedMustTree(t, c.bundle)
			r := c.do("apply", "--plan-only", "--key-dir", c.keys)
			if r.code != ExitRefused {
				t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			for _, w := range append(tc.words, "the request requests/daily is refused", "nothing was written") {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("standard error lacks %q: %q", w, r.stderr)
				}
			}
			for _, serial := range []int{cardOfTheFile, anotherCard} {
				if strings.Contains(r.stdout+r.stderr, strconv.Itoa(serial)) {
					t.Errorf("a serial number is printed: %q %q", r.stdout, r.stderr)
				}
			}
			if d := sharedDifference(before, sharedMustTree(t, c.bundle)); d != "" {
				t.Errorf("a refused request changed the bundle: %s", d)
			}
		})
	}
}

// The certificates of one maker do not make a card of another maker genuine.
func TestAKeyOnACardOfAnotherMakerIsRefusedByThePlan(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	m := useMadeUpMaker(t, c.now)
	askCard(c, m, cardOfTheFile, nil)
	useVectorMaker(t)
	if r := c.do("apply", "--plan-only", "--key-dir", c.keys); r.code != ExitRefused || !strings.Contains(r.stderr, "proof-invalid") {
		t.Errorf("(%d, %q)", int(r.code), r.stderr)
	}
}
