//go:build linux

package cli

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The member touch of the delegation holds the attestation of a key on a card, in "check request" and in the plan.
func TestTheTouchOfTheDelegationHoldsTheKeyOnTheCard(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	m := useMadeUpMaker(t, c.now)
	// ask puts a request whose card says the touch byte given, under a delegation that asks for wanted, or for none.
	ask := func(wanted string, touch byte) {
		askCard(c, m, cardOfTheFile, func(f attesttest.CardFields) attesttest.CardFields {
			return f.With(attesttest.CardTouch, attesttest.Octets(t, touch))
		})
		text := "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day-daily\n"
		if wanted != "" {
			text += "touch: \"" + wanted + "\"\n"
		}
		c.put("want/delegations/daily.yaml", text)
	}
	// Each plan is made a second after the one before, because a plan folder has the time of its plan in its name.
	run := func() result {
		c.now = c.now.Add(time.Second)
		return c.do("apply", "--plan-only", "--key-dir", c.keys)
	}

	for name, tc := range map[string]struct {
		wanted string
		touch  byte
		shown  string
		words  string
	}{
		"the same setting":           {"on", 1, "on", `(it was held to the delegation, which asks for "on")`},
		"a fixed one is the same":    {"on", 2, "on, fixed", `(it was held to the delegation, which asks for "on")`},
		"cached, fixed":              {"cached", 4, "cached, fixed", `(it was held to the delegation, which asks for "cached")`},
		"no member, it is shown":     {"", 0, "off", "(it is shown only, because the delegation asks for none)"},
		"no member, cached is shown": {"", 3, "cached", "(it is shown only, because the delegation asks for none)"},
	} {
		t.Run(name, func(t *testing.T) {
			ask(tc.wanted, tc.touch)
			plan := run()
			want := "the touch setting was " + strconv.Quote(tc.shown) + " when the key was attested " + tc.words
			if plan.code != ExitOK || !strings.Contains(plan.stdout+plan.stderr, want) {
				t.Errorf("the plan does not say %q: (%d, %q, %q)", want, int(plan.code), plan.stdout, plan.stderr)
			}
		})
	}

	for name, tc := range map[string]struct {
		wanted string
		touch  byte
	}{
		"off for on":     {"on", 0},
		"cached for on":  {"on", 3},
		"on for off":     {"off", 1},
		"on for cached":  {"cached", 2},
		"off for cached": {"cached", 0},
	} {
		t.Run(name, func(t *testing.T) {
			ask(tc.wanted, tc.touch)
			before := sharedMustTree(t, c.bundle)
			if r := run(); r.code != ExitRefused || !strings.Contains(r.stderr, "policy") || !strings.Contains(r.stderr, "the touch setting of the key is not the one that the delegation asks for") {
				t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			if d := sharedDifference(before, sharedMustTree(t, c.bundle)); d != "" {
				t.Errorf("a refused request changed the bundle: %s", d)
			}
		})
	}

	// A key in a file shows no touch, so it is refused when the delegation asks for a setting.
	r := c.ask("daily", "sign", strconv.Itoa(cardOfTheFile), "1")
	c.put("want/delegations/daily.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day-daily\ntouch: \"off\"\n")
	if got := run(); got.code != ExitRefused || !strings.Contains(got.stderr, "policy") || !strings.Contains(got.stderr, "a key in a file shows none") {
		t.Errorf("a key in a file, %s: (%d, %q, %q)", r.Fingerprint, int(got.code), got.stdout, got.stderr)
	}

	// An extension that is not known is named in the words of the plan.
	askCard(c, m, cardOfTheFile, func(f attesttest.CardFields) attesttest.CardFields { return f.With(11, attesttest.Octets(t, 1)) })
	if got := run(); got.code != ExitOK || !strings.Contains(got.stdout+got.stderr, "does not know and did not read: 1.3.6.1.4.1.41482.5.11") {
		t.Errorf("an extension that is not known: (%d, %q, %q)", int(got.code), got.stdout, got.stderr)
	}

	// A plan that holds a wanted setting is written, run and read again from the history.
	ask("on", 2)
	c.now = c.now.Add(time.Second)
	c.bind()
	if h := c.do("check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}
