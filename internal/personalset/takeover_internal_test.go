package personalset

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// The walk from the first published key to the published one, over keys that are revoked. A key is written as its
// label, the label of the key that vouched for it, and "!" when it is revoked. A is adopted.
func TestTheWalkToThePublishedKey(t *testing.T) {
	for _, c := range []struct {
		keys, published, former, says string
	}{
		{keys: "BA CB", published: "B"},
		{keys: "BA CB!", published: "B"},
		{keys: "BA! CB", published: "C", former: "B"},
		{keys: "BA! CB!", published: "B"},
		{keys: "BA! CB DC", published: "C", former: "B"},
		{keys: "BA! CB! DC", published: "D", former: "B,C"},
		{keys: "BA! CB! DC!", published: "C", former: "B"},
		{keys: "BA! CB! DB", published: "D", former: "B"},
		{keys: "BA! CB! DC! EC", published: "E", former: "B,C"},
		{keys: "BA! CB DB!", published: "C", former: "B"},
		{keys: "BA! CB DB", says: "more than one standby"},
		{keys: "BA! CB! DB! EC FD", says: "more than one standby"},
		{keys: "BA CB DC", says: "did not vouch for"},
		{keys: "BA! CB DC EC", published: "C", former: "B"},
		{keys: "BA! CB! DB EC", says: "did not vouch for"},
		{keys: "BA", says: "holds no standby"},
		{keys: "BA!", says: "holds no standby"},
	} {
		var all []*setKey
		var first *setKey
		for _, f := range strings.Fields("A- " + c.keys) {
			k := &setKey{
				MainKey: MainKey{Label: f[:1], Fingerprint: f[:1], VouchedBy: f[1:2], Adopted: f[:1] == "A"},
				key:     &openpgp.ForeignKey{Primary: openpgp.ForeignPrimary{Revoked: strings.HasSuffix(f, "!")}},
			}
			all = append(all, k)
			if k.VouchedBy == "A" {
				first = k
			}
		}
		got, former, err := publishedOf(all, first)
		switch {
		case c.says != "":
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: %v, want %q", c.keys, err, c.says)
			}
		case err != nil:
			t.Errorf("%s: %v", c.keys, err)
		case got.Label != c.published || !slices.Equal(former, strings.FieldsFunc(c.former, func(r rune) bool { return r == ',' })):
			t.Errorf("%s: published %s, former %v", c.keys, got.Label, former)
		}
	}
}
