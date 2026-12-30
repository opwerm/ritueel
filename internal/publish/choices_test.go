package publish_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/publish"
)

// plan is a Plan in one line.
func planText(p publish.Plan) string {
	var out []string
	for _, e := range p.End {
		out = append(out, "end "+e.Fingerprint+" "+e.Reason.Text)
	}
	for _, f := range p.Add {
		out = append(out, "add "+f.Fingerprint)
	}
	for _, k := range p.Stolen {
		out = append(out, "stolen "+k.Label)
	}
	for _, f := range p.Open {
		out = append(out, "open "+f.Fingerprint)
	}
	return strings.Join(out, ", ")
}

func TestWhatThePersonSaysBecomesOnePlan(t *testing.T) {
	a, b := &publish.Key{Label: "A"}, &publish.Key{Label: "B"}
	found := []publish.Found{
		{Fingerprint: "one", Main: a, Group: publish.OnCard, Own: true},
		{Fingerprint: "two", Main: a, Group: publish.PlaceUnknown, Own: true},
		{Fingerprint: "extra", Main: a, Group: publish.PlaceUnknown},
		{Fingerprint: "gone", Main: a, Group: publish.AlreadyEnded, Own: true},
		{Fingerprint: "other", Main: b, Group: publish.PlaceUnknown, Own: true},
		{Fingerprint: "odd", Main: b, Group: publish.OnlyOnGitHub},
	}
	say := func(fp string, s publish.Say) publish.Choice { return publish.Choice{Fingerprint: fp, Say: s} }
	sup, lost := openpgp.Superseded.Text, openpgp.Compromised.Text
	for name, tc := range map[string]struct {
		said []publish.Choice
		want string
		err  error
	}{
		"nothing is decided by ritueel": {nil, "open one, open two, open extra, open other, open odd", nil},
		"two reasons": {[]publish.Choice{say("two", publish.SayLost), say("one", publish.SayUnused)},
			"end one " + sup + ", end two " + lost + ", open extra, open other, open odd", nil},
		"a key that is added and ended": {[]publish.Choice{say("extra", publish.SayMine), say("extra", publish.SayUnused)},
			"end extra " + sup + ", add extra, open one, open two, open other, open odd", nil},
		"a key that is mine and stays": {[]publish.Choice{say("extra", publish.SayMine)},
			"add extra, open one, open two, open other, open odd", nil},
		"a key that is not mine": {[]publish.Choice{say("odd", publish.SayNotMine), say("other", publish.SayUnused), say("one", publish.SayUnused)},
			"end one " + sup + ", stolen B, open two, open extra", nil},
		"said twice":                       {[]publish.Choice{say("one", publish.SayLost), say("one", publish.SayLost)}, "end one " + lost + ", open two, open extra, open other, open odd", nil},
		"no such key":                      {[]publish.Choice{say("none", publish.SayLost)}, "", publish.ErrNoSuchKey},
		"a key that ended":                 {[]publish.Choice{say("gone", publish.SayLost)}, "", publish.ErrEnded},
		"two answers":                      {[]publish.Choice{say("one", publish.SayLost), say("one", publish.SayUnused)}, "", publish.ErrTwoAnswers},
		"mine and not mine":                {[]publish.Choice{say("extra", publish.SayMine), say("extra", publish.SayNotMine)}, "", publish.ErrTwoAnswers},
		"not mine and ended by the person": {[]publish.Choice{say("extra", publish.SayNotMine), say("extra", publish.SayLost)}, "", publish.ErrTwoAnswers},
		"mine asked of a key of my copy":   {[]publish.Choice{say("one", publish.SayMine)}, "", publish.ErrOwnCopy},
		"ended before it is said mine":     {[]publish.Choice{say("extra", publish.SayUnused)}, "", publish.ErrMineFirst},
		"an unknown word":                  {[]publish.Choice{say("one", "remove")}, "", publish.ErrSay},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := publish.Decide(found, tc.said)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error %v, want %v", err, tc.err)
			}
			if got := planText(p); got != tc.want {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
	// an ended key that the own copy lacks is asked about too (record 0021, rule 13)
	p, err := publish.Decide([]publish.Found{{Fingerprint: "old", Main: a, Group: publish.AlreadyEnded}}, []publish.Choice{say("old", publish.SayNotMine)})
	if err != nil || !slices.Equal(p.Stolen, []*publish.Key{a}) {
		t.Errorf("%+v %v", p, err)
	}
}

func TestTheListThatIsOnlyReadStandsInOnePlaceAndIsEmpty(t *testing.T) {
	// The record names no server yet (record 0021, "Proposed"), so none is chosen here.
	if got := publish.ReadOnly(); len(got) != 0 {
		t.Errorf("%v", got)
	}
	own := publish.List{Servers: []string{"a.example.org", "b.example.org"}, Own: true}
	if got := publish.LookingAt(own, []string{"b.example.org", "c.example.org"}); !slices.Equal(got, []string{"a.example.org", "b.example.org", "c.example.org"}) {
		t.Errorf("%v", got)
	}
}
