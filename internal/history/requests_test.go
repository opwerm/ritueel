package history

import (
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func TestTheRequestsThatARunKeepsAreBounded(t *testing.T) {
	ck := &checker{rd: &reader{fileReads: 2}, recs: []recInfo{{}}, col: newCollector(MaxFindingsPerCode)}
	rec := &files.Record{Requests: []files.RecordRequest{{Stem: "a"}, {Stem: "b"}}}
	if err := ck.noteRequests(rec); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if err := ck.noteRequests(rec); !errors.Is(err, ErrTooMuch) {
		t.Errorf("over the limit: %v", err)
	}
}

// The records are named by their places: 0 is the first of the chain, 1 follows it, 2 and 3 fork
// after 1, and 4 is off the chain.
func TestTheNewestRecordOfAStemIsTheOneFurthestAlongTheChain(t *testing.T) {
	for name, c := range map[string]struct {
		named []int
		want  []int
	}{
		"the later of two":                 {[]int{0, 1}, []int{1}},
		"the order of reading is no order": {[]int{1, 0}, []int{1}},
		"both ends of a fork":              {[]int{1, 2, 3}, []int{2, 3}},
		"a record off the chain is older":  {[]int{4, 0}, []int{0}},
		"only off the chain":               {[]int{4}, []int{4}},
	} {
		ck := &checker{
			recs:    []recInfo{{digest: "0"}, {digest: "1"}, {digest: "2"}, {digest: "3"}, {digest: "4"}},
			onChain: map[string]bool{"0": true, "1": true, "2": true, "3": true},
			depth:   map[string]int{"0": 0, "1": 1, "2": 2, "3": 2, "4": 9},
		}
		for _, at := range c.named {
			ck.requests = append(ck.requests, requestWant{rec: at, stem: "a"})
		}
		var got []int
		for _, w := range ck.newestRequests() {
			got = append(got, w.rec)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: the records %v are held, want %v", name, got, c.want)
		}
	}
}
