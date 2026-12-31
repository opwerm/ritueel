package personalstate

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// A record that adds subkeys says how many, and the trust set has as many new ones under one main key.
func TestTheSubkeysThatARecordAddsAreCounted(t *testing.T) {
	const add, end = files.ChangeAddSubkey, files.ChangeRevokeSubkey
	record := func(words ...string) *files.Record {
		rec := &files.Record{}
		for _, w := range words {
			rec.Applied = append(rec.Applied, map[string]any{"change": w, "object": "openpgp/B"})
		}
		return rec
	}
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	set := func() *personalset.Several {
		s := &personalset.Several{Certificates: map[string][]byte{}}
		for _, label := range []string{"A", "B", "C"} {
			s.Certificates[b.Fingerprint(label)] = b.Certificate(label)
		}
		return s
	}
	none := set()
	b.AddSubkey("B", severaltest.Born.Add(time.Hour))
	one := set()
	b.AddSubkey("B", severaltest.Born.Add(2*time.Hour))
	two := set()
	b.AddSubkey("A", severaltest.Born.Add(3*time.Hour))
	underTwo := set()
	for name, c := range map[string]struct {
		before, now *personalset.Several
		words       []string
		good        bool
	}{
		"one":                 {none, one, []string{add}, true},
		"one, and an end":     {none, one, []string{add, end}, true},
		"two":                 {none, two, []string{add, add}, true},
		"none of one":         {none, none, []string{add}, false},
		"two of one":          {none, two, []string{add}, false},
		"one under each":      {one, underTwo, []string{add, add}, false},
		"no set stands there": {nil, one, []string{add}, false},
	} {
		if err := onlyAdds(c.before, c.now, record(c.words...)); (err == nil) != c.good || err != nil && !strings.Contains(err.Error(), "adds subkeys") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for want, records := range map[Kind][][]string{
		KindNamedKeys:  {{add}, {add, add}, {add, end, end}},
		KindRevocation: {{end}, {end, end}},
		KindOther:      {{end, add}, {add, end, add}, {add, files.ChangeRenew}},
	} {
		for _, words := range records {
			if got := kindOfChanges(record(words...)); got != want {
				t.Errorf("%v is of the kind %v, want %v", words, got, want)
			}
		}
	}
}
