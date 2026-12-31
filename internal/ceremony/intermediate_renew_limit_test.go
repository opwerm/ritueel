package ceremony

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

// A key is signed again under its own delegation only, and a key that can be copied until three years after its first
// certificate (record 0002, rule 15; record 0024, rule 11).
func TestAKeyIsSignedAgainWithinItsLimit(t *testing.T) {
	first := time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)
	signed := func(name, store string, plain bool) []pastIntermediate {
		return []pastIntermediate{{RecordRequest: files.RecordRequest{Stem: name, Key: "k", Store: store, Plain: plain}, at: first}}
	}
	last := first.AddDate(3, 0, 0)
	for name, x := range map[string]struct {
		signed  []pastIntermediate
		canCopy bool
		at      time.Time
		refused string
	}{
		"on the last day":                  {signed("mesh", files.StoreSoftware, false), true, last, ""},
		"a second after it":                {signed("mesh", files.StoreSoftware, false), true, last.Add(time.Second), "at most"},
		"a plain certificate of before":    {signed("mesh", "", true), false, last.Add(time.Second), "at most"},
		"a card key, later":                {signed("mesh", files.StorePIV, false), false, last.AddDate(5, 0, 0), ""},
		"a card key that is now in a file": {signed("mesh", files.StorePIV, false), true, last.Add(time.Second), "at most"},
		"another delegation":               {signed("mail", files.StorePIV, false), false, first.AddDate(0, 1, 0), "signed already"},
	} {
		a := &askedIntermediate{delegation: &wanted.Delegation{Name: "mesh"}, stem: "mesh-2027", signed: x.signed}
		got, err := a.signedBefore("k", x.canCopy, x.at)
		switch {
		case x.refused == "" && (err != nil || !got.Equal(first)):
			t.Errorf("%s: %v %v", name, got, err)
		case x.refused != "" && (err == nil || !strings.Contains(err.Error(), x.refused)):
			t.Errorf("%s: %v", name, err)
		}
	}
}
