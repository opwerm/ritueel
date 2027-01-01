package personalset

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// walkKeys are the keys that the text says, in the words of [TestTheWalkToThePublishedKey], and the first published one.
func walkKeys(text string) (all []*setKey, first *setKey) {
	for _, f := range strings.Fields("A- " + text) {
		k := &setKey{
			MainKey: MainKey{Label: f[:1], Fingerprint: f[:1], VouchedBy: f[1:2], Adopted: f[:1] == "A"},
			key:     &openpgp.ForeignKey{Primary: openpgp.ForeignPrimary{Revoked: strings.HasSuffix(f, "!")}},
			pair:    strings.Contains(f, "+"),
		}
		all = append(all, k)
		if k.VouchedBy == "A" {
			first = k
		}
	}
	return all, first
}

// publishedBefore is [publishedOf] as versions 0.1.0 and 0.2.0 have it, word for word: a set that they wrote has the
// published key that they found.
func publishedBefore(all []*setKey, first *setKey) (*setKey, []string, error) {
	vouchedBy := func(k *setKey) []*setKey {
		return slices.DeleteFunc(slices.Clone(all), func(o *setKey) bool { return o.Adopted || o == first || o.VouchedBy != k.Label })
	}
	published, former := first, []string(nil)
	chain := map[string]bool{first.Label: true}
	for published.key.Primary.Revoked {
		next := slices.DeleteFunc(vouchedBy(published), func(o *setKey) bool { return o.key.Primary.Revoked })
		if len(next) == 0 {
			next = slices.DeleteFunc(vouchedBy(published), func(o *setKey) bool { return len(vouchedBy(o)) == 0 })
		}
		if len(next) == 0 {
			break
		}
		if len(next) > 1 {
			return nil, nil, refuse(published.Fingerprint+CertificateExt, nil, "is of a revoked published key with more than one standby that could take its place")
		}
		former = append(former, published.Fingerprint)
		published = next[0]
		chain[published.Label] = true
	}
	for _, k := range all {
		if !k.Adopted && k != first && !chain[k.VouchedBy] {
			return nil, nil, refuse(k.Fingerprint+CertificateExt, nil, "is of a standby key that the published key did not vouch for")
		}
	}
	if len(vouchedBy(first)) == 0 {
		return nil, nil, refuse("", nil, "the set holds no standby that the published key vouched for")
	}
	return published, former, nil
}

// Every set of up to five born keys with no new pair, each key vouched for by any earlier one and revoked or not, has the
// published key and the refusal that it had before new pairs were known.
func TestASetWithNoNewPairReadsAsBefore(t *testing.T) {
	sets := 0
	var try func(text string, labels string)
	try = func(text, labels string) {
		all, first := walkKeys(text)
		k1, f1, err1 := publishedBefore(all, first)
		k2, f2, err2 := publishedOf(all, first)
		if k1 != k2 || !slices.Equal(f1, f2) || (err1 == nil) != (err2 == nil) || err1 != nil && err1.Error() != err2.Error() {
			t.Errorf("%s: %v %v %v, and it was %v %v %v", text, k2, f2, err2, k1, f1, err1)
		}
		sets++
		if len(labels) == 5 {
			return
		}
		next := string("BCDEF"[len(labels)])
		for _, by := range strings.Split(labels, "") {
			try(text+" "+next+by, labels+next)
			try(text+" "+next+by+"!", labels+next)
		}
	}
	try("BA", "B")
	try("BA!", "B")
	if sets != 2*(1+2+2*4+2*4*6+2*4*6*8) {
		t.Errorf("%d sets were tried", sets)
	}
}

// Only the vouch file of the key before the one that root.json names makes a standby one of a new pair.
func TestTheMarkOfANewPair(t *testing.T) {
	const pair = "openpgp-E-by-B.pgp"
	for name, c := range map[string]struct {
		keys    string
		vouches []string
		want    string
	}{
		"a pair":                       {"BA CB DB ED", []string{"openpgp-E-by-D.pgp", pair}, "E"},
		"no such file":                 {"BA CB DB ED", []string{"openpgp-E-by-D.pgp", "openpgp-E-by-A.pgp", "openpgp-C-by-A.pgp"}, ""},
		"a file by another older key":  {"BA CB DB ED", []string{"openpgp-E-by-C.pgp"}, ""},
		"a key that is not in the set": {"BA CB ED", []string{pair}, ""},
	} {
		all, _ := walkKeys(c.keys)
		byLabel := map[string]*setKey{}
		for _, k := range all {
			byLabel[k.Label] = k
		}
		markPairs(byLabel, all, c.vouches)
		got := ""
		for _, k := range all {
			if k.pair {
				got += k.Label
			}
		}
		if got != c.want {
			t.Errorf("%s: marked %q, want %q", name, got, c.want)
		}
	}
}

// The walk from the first published key to the published one, over keys that are revoked. A key is written as its
// label, the label of the key that vouched for it, "+" when the key before that one vouched for it too, as in a new pair,
// and "!" when it is revoked. A is adopted.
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

		// a new pair, D and E, takes the place of B at its birth
		{keys: "BA CB DB ED+", published: "D", former: "B"},
		{keys: "BA CB! DB ED+", published: "D", former: "B"},
		{keys: "BA! CB DB ED+", published: "D", former: "B"},          // B is ended, and C stands still
		{keys: "BA! CB! DB ED+", published: "D", former: "B"},         // and C too
		{keys: "BA CB DB ED+!", published: "D", former: "B"},          // E is lost
		{keys: "BA CB DB ED+! FD", published: "D", former: "B"},       // and replaced
		{keys: "BA CB DB! ED+", published: "E", former: "B,D"},        // D is lost during the overlap
		{keys: "BA! CB DB! ED+", published: "E", former: "B,D"},       // and after it
		{keys: "BA CB DB! ED+!", published: "D", former: "B"},         // both are lost: B is not taken back
		{keys: "BA CB DB! ED+! FD", published: "F", former: "B,D"},    //
		{keys: "BA! CB DB ED+ FD GF+", published: "F", former: "B,D"}, // a second replacement
		{keys: "BA! CB EC DC", published: "C", former: "B"},
		{keys: "BA! CB DB ED", says: "more than one standby"},              // D is a standby that bore one: no pair
		{keys: "BA CB DB ED", says: "did not vouch for"},                   // B did not vouch for E
		{keys: "BA CB DB ED+ FB GF+", says: "two new pairs"},               //
		{keys: "BA CB DB ED+ FC", says: "did not vouch for"},               // C was never published
		{keys: "BA CB DB ED+ FE", says: "did not vouch for"},               // E is a standby
		{keys: "BA! CB DB ED+ FB", published: "D", former: "B"},            // the history refuses F
		{keys: "BA! CB! DC EC FE+", published: "E", former: "B,C"},         // a pair of the key that took over
		{keys: "BA! CB! DC! EC! FE+", published: "F", former: "B,C,E"},     //
		{keys: "BA CB DB! ED+ FE", published: "E", former: "B,D"},          // a new standby behind E
		{keys: "BA CB DB! ED+ FE GE HG+", published: "G", former: "B,D,E"}, //
	} {
		all, first := walkKeys(c.keys)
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
