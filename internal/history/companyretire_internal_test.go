package history

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootlist"
)

var retireAt = time.Date(2028, 2, 29, 10, 0, 0, 0, time.UTC)

// The list after the end of a key is the one before without that key: it names no removal, and one key stays.
func TestTheRootListWhenARootKeyEnds(t *testing.T) {
	root := func(l string) rootlist.Root { return rootlist.Root{Label: l, X509SPKISHA256: strings.Repeat(l, 64)} }
	held := &rootlist.List{Roots: []rootlist.Root{root("A"), root("B"), root("C")}}
	for name, c := range map[string]struct {
		held *rootlist.List
		list rootlist.List
		want string
	}{
		"whole":                  {held, rootlist.List{Roots: []rootlist.Root{root("B"), root("C")}}, ""},
		"the key is still there": {held, rootlist.List{Roots: held.Roots}, "is not the root keys of the list before it without A"},
		"two keys end":           {held, rootlist.List{Roots: []rootlist.Root{root("B")}}, "is not the root keys of the list before it without A"},
		"another key is new":     {held, rootlist.List{Roots: []rootlist.Root{root("B"), root("C"), root("D")}}, "is not the root keys of the list before it without A"},
		"a removal": {held, rootlist.List{Roots: []rootlist.Root{root("B"), root("C")}, Removals: make([]rootlist.Removal, 1)},
			"names a removal, and a key that ends in good order is not a revoked key"},
		"the last key":   {&rootlist.List{Roots: held.Roots[:1]}, rootlist.List{}, "ends the last root key"},
		"no key of this": {&rootlist.List{Roots: held.Roots[1:]}, rootlist.List{Roots: held.Roots[1:]}, "is not a key of the list before it"},
	} {
		n := &companyRetirement{label: "A", trustSequence: 3, set: "3-00000000", ceremonyTime: "2028-02-29T10:00:00Z",
			plan: &files.CompanyRetirePlan{ListEnds: "2029-03-29T10:00:00Z"}}
		list := c.list
		list.Sequence, list.SignedAt, list.ExpiresAt = 3, retireAt, retireAt.AddDate(0, 13, 0)
		if got := n.rootsDiffer(c.held, &list); c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
