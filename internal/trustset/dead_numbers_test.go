package trustset_test

import (
	"testing"

	"ritueel.id/ritueel/internal/trustset"
)

// at sets the number of the next list and the dead numbers before it; a list with no list before it is said to be first.
func at(c *chain, sequence int64, dead ...int64) next {
	return next{labels: []string{"A", "B"}, change: func(in *trustset.Input) {
		in.Sequence, in.DeadNumbers = sequence, dead
		if in.Previous == nil {
			in.First, in.LastRecordSHA256 = true, lastRecord(int(sequence))
		}
	}}
}

// A stopped and closed ceremony keeps its number. The lists after it count it as taken, and every other number must be a list.
func TestNextListsAfterDeadNumbers(t *testing.T) {
	cases := map[string]struct {
		steps []int64
		dead  map[int64][]int64
	}{
		"one dead number before the first list": {[]int64{2, 3, 4}, map[int64][]int64{2: {1}, 3: {1}, 4: {1}}},
		"two dead numbers before the first":     {[]int64{3, 4, 5}, map[int64][]int64{3: {1, 2}, 4: {2, 1}, 5: {1, 2}}},
		"a dead number between two lists":       {[]int64{1, 3, 4}, map[int64][]int64{3: {2}, 4: {2}}},
		"dead numbers before and between":       {[]int64{2, 5, 6}, map[int64][]int64{2: {1}, 5: {1, 3, 4}, 6: {1, 3, 4}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newChain(t)
			for _, n := range tc.steps {
				c.add(at(c, n, tc.dead[n]...))
			}
		})
	}
}

func TestDeadNumbersDoNotHideAList(t *testing.T) {
	c := newChain(t)
	c.add(at(c, 2, 1))
	c.add(at(c, 3, 1))
	with := func(sequence int64, change func(*trustset.Input), dead ...int64) trustset.Input {
		in := c.input(at(c, sequence, dead...))
		if change != nil {
			change(&in)
		}
		return in
	}
	refuses(t, with(4, nil), "needs the previous list and 3 earlier lists")
	refuses(t, with(4, func(in *trustset.Input) { in.Earlier = in.Earlier[1:] }, 1), "needs the previous list and 2 earlier lists")
	refuses(t, with(5, nil, 1), "needs the previous list and 3 earlier lists")
	refuses(t, with(4, nil, 1, 4), "is not before the new list")
	refuses(t, with(4, nil, 1, 9), "is not before the new list")
	refuses(t, with(4, nil, 0), "is not before the new list")
	refuses(t, with(4, nil, 1, 1), "is given twice")
	// A real list cannot be called dead to make the count: here the list of number 2 is left out.
	refuses(t, with(4, func(in *trustset.Input) {
		in.Earlier = in.Earlier[1:]
		in.Earlier[0].Name = "3-0123abcd"
		in.Earlier = append(in.Earlier, historyList("2-0123abcd", rootsOf(t, false, "A", "B")))
	}, 1, 2), "is the number of an earlier list")
	// The list before must be the one of the highest number that is not dead.
	refuses(t, with(5, nil, 1, 2), "the previous list has sequence 3, the new list needs it to be 4")
}
