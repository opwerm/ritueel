package cardfacts

import (
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/cardview"
)

// The answers of the two lists: a mark of any list counts, also beside a list that was not read, and "no mark" needs both.
func TestTheMarkOfTwoLists(t *testing.T) {
	for _, tc := range []struct{ one, two, want cardview.Tri }{
		{cardview.No, cardview.No, cardview.No},
		{cardview.Yes, cardview.No, cardview.Yes},
		{cardview.No, cardview.Yes, cardview.Yes},
		{cardview.Yes, cardview.Unknown, cardview.Yes},
		{cardview.Unknown, cardview.Yes, cardview.Yes},
		{cardview.Unknown, cardview.No, cardview.Unknown},
		{cardview.No, cardview.Unknown, cardview.Unknown},
	} {
		r := &reader{out: Result{NeverEmpty: cardview.No}}
		r.mark(tc.one)
		r.mark(tc.two)
		if r.out.NeverEmpty != tc.want {
			t.Errorf("%v and %v give %v, want %v", tc.one, tc.two, r.out.NeverEmpty, tc.want)
		}
	}
	r := &reader{out: Result{NeverEmpty: cardview.No}}
	r.noList("", errors.New("broken"))
	if r.out.NeverEmpty != cardview.Unknown {
		t.Errorf("a list that was not read gives %v", r.out.NeverEmpty)
	}
}
