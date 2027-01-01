package wanted_test

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// The keys that are born on root cards.

const (
	bornAdopted   = `  - {label: A, role: adopted, fingerprint: a1b2c3d4e5f60718293a4b5c6d7e8f9012345678, valid_until: "2029-11-26", retire_on: "2027-06-01", retire_reason: replaced by B}` + "\n"
	bornPublished = `  - {label: B, role: published, card: root-a, replaces: A, overlap_until: "2027-05-26", user_ids: [person@example.org, work@example.org]}` + "\n"
	bornStandby   = `  - {label: C, role: standby, card: root-b, user_ids: [work@example.org]}` + "\n"
	bornRoot      = "version: 1\nkind: openpgp\nencryption: true\nkeys:\n" + bornAdopted + bornPublished + bornStandby
	bornCardA     = "version: 1\nserial: \"00000001\"\nkind: root\napplications: [piv]\n"
	bornCardB     = "version: 1\nserial: \"00000002\"\nkind: root\napplications: [piv]\n"
	bornIDs       = "version: 1\nuser_ids:\n  - {name: Example Person, address: work@example.org}\n"
)

// bornBundle is what a case of the card-born keys changes.
type bornBundle struct {
	root, person, ids string
	cards             map[string]string
}

func goodBorn() bornBundle {
	return bornBundle{
		root: bornRoot, person: swap0(goodPersonal, "[openpgp-card]", "[openpgp-card, software, piv]"), ids: bornIDs,
		cards: map[string]string{"root-a": bornCardA, "root-b": bornCardB},
	}
}

// testBorn is the good bundle of a test key: rehearsal cards and the test mark in every name.
func testBorn() bornBundle {
	b := goodBorn()
	b.root = swap0(b.root, "kind: openpgp\n", "kind: openpgp\ntest: true\n")
	b.person = swap0(b.person, "name: Example Person", "name: Example Person (TEST ONLY)")
	b.ids = swap0(b.ids, "name: Example Person", "name: Example Person (TEST ONLY)")
	for n, c := range b.cards {
		b.cards[n] = swap0(c, "kind: root", "kind: rehearsal")
	}
	return b
}

func (b bornBundle) check(t *testing.T) error {
	t.Helper()
	root, err := wanted.ParseRoot("openpgp", []byte(b.root))
	if err != nil {
		return err
	}
	names := make([]string, 0, len(b.cards))
	for n := range b.cards {
		names = append(names, n)
	}
	slices.Sort(names)
	var cards []*wanted.Card
	for _, n := range names {
		cards = append(cards, mustCard(t, n, b.cards[n]))
	}
	var ids *wanted.UserIDs
	if b.ids != "" {
		if ids, err = wanted.ParseUserIDs([]byte(b.ids)); err != nil {
			t.Fatal(err)
		}
	}
	return wanted.CheckPersonal(mustSettings(t, b.person), []*wanted.Root{root}, nil, cards, ids, personalNow)
}

func TestCardBornKeysAreRead(t *testing.T) {
	for name, b := range map[string]bornBundle{"a real key": goodBorn(), "a test key": testBorn()} {
		if err := b.check(t); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	keys := mustRoot(t, "openpgp", bornRoot).Keys()
	a, b, c := keys[0], keys[1], keys[2]
	if a.Role != wanted.RoleAdopted || a.RetireOn.String() != "2027-06-01" || a.RetireReason != "replaced by B" || len(a.UserIDs()) != 0 {
		t.Errorf("the adopted key: %+v", a)
	}
	if b.Role != wanted.RolePublished || b.Card != "root-a" || b.Replaces != "A" || b.OverlapUntil.String() != "2027-05-26" || !b.ValidUntil.IsZero() || b.Fingerprint != "" ||
		!slices.Equal(b.UserIDs(), []string{"person@example.org", "work@example.org"}) {
		t.Errorf("the published key: %+v", b)
	}
	if c.Role != wanted.RoleStandby || c.Card != "root-b" || !slices.Equal(c.UserIDs(), []string{"work@example.org"}) {
		t.Errorf("the standby: %+v", c)
	}
	ids := b.UserIDs()
	ids[0] = "changed@example.org"
	if keys[1].UserIDs()[0] != "person@example.org" {
		t.Error("UserIDs gives the list of the key, not a copy")
	}
	alone := goodBorn()
	alone.root = swap0(bornRoot, bornStandby, "")
	alone.ids, alone.root = "", swap0(alone.root, ", work@example.org", "")
	if err := alone.check(t); err != nil {
		t.Errorf("a published key with no standby and no user ID file: %v", err)
	}
}

// firstBorn is the good bundle of a person who had no key before: the published key says so, and no key is adopted.
func firstBorn() bornBundle {
	b := goodBorn()
	b.root = swap0(swap0(b.root, bornAdopted, ""), `replaces: A, overlap_until: "2027-05-26"`, "replaces: none")
	return b
}

func TestAPublishedKeyThatReplacesNone(t *testing.T) {
	b := firstBorn()
	if err := b.check(t); err != nil {
		t.Fatal(err)
	}
	keys := mustRoot(t, "openpgp", b.root).Keys()
	if p := keys[0]; len(keys) != 2 || p.Role != wanted.RolePublished || !p.First || p.Replaces != "" || !p.OverlapUntil.IsZero() || p.Card != "root-a" {
		t.Errorf("the published key: %+v", keys[0])
	}
	if keys[1].First || mustRoot(t, "openpgp", bornRoot).Keys()[1].First {
		t.Error("another key says that it is the first one")
	}
	// It is the word that says it, and never a member that is missing.
	for _, c := range []struct{ name, old, repl, words string }{
		{"replaces is missing", "replaces: none, ", "", "overlap_until is required for the role published"},
		{"replaces is missing beside an overlap", "replaces: none", `overlap_until: "2027-05-26"`, "replaces is required for the role published"},
		{"replaces is empty", "replaces: none", `replaces: ""`, "overlap_until is required"},
		{"the word in capitals", "replaces: none", "replaces: NONE", "overlap_until is required"},
		{"the word null", "replaces: none", "replaces: null", ""},
		{"an overlap with no earlier key", "replaces: none", `replaces: none, overlap_until: "2027-05-26"`, "overlap_until is absent beside replaces: none"},
		{"an adopted key beside it", "keys:\n", "keys:\n" + bornAdopted, "replaces of the published key is none, and this file lists an adopted key"},
		{"replaces on the standby", "role: standby,", "role: standby, replaces: none,", "is for the published key only"},
		{"a day of expiry", "replaces: none", `replaces: none, valid_until: "2029-11-26"`, "is for the adopted key only"},
		{"one card for both", "card: root-b", "card: root-a", "are on one card"},
	} {
		b := firstBorn()
		b.root = swap(t, b.root, c.old, c.repl)
		if err := b.check(t); err == nil || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The root file of a new pair (record 0035): D replaces B, and the entry of B may stay beside it.
const (
	pairOld = `  - {label: B, role: published, card: root-a, replaces: none, user_ids: [person@example.org]}` + "\n"
	pairNew = `  - {label: D, role: published, card: root-c, replaces: B, overlap_until: "2028-05-26", user_ids: [person@example.org]}` + "\n"
	pairTwo = `  - {label: E, role: standby, card: root-d, user_ids: [person@example.org]}` + "\n"
)

func pairBorn() bornBundle {
	b := goodBorn()
	b.root = "version: 1\nkind: openpgp\nencryption: true\nkeys:\n" + pairOld + pairNew + pairTwo
	b.cards["root-c"] = swap0(bornCardA, "00000001", "00000003")
	b.cards["root-d"] = swap0(bornCardA, "00000001", "00000004")
	return b
}

func TestTheKeysOfANewPairAreRead(t *testing.T) {
	retired := swap0(pairOld, "replaces: none", `replaces: none, retire_on: "2028-03-01", retire_reason: the card is worn`)
	for name, c := range map[string]struct{ old, repl, day string }{
		"the old key first":                    {"", "", ""},
		"the old key last":                     {pairOld + pairNew + pairTwo, pairNew + pairTwo + pairOld, ""},
		"the old key with a day":               {pairOld, retired, "2028-03-01"},
		"the old key replaced the adopted one": {pairOld, swap0(pairOld, "replaces: none", `replaces: A, overlap_until: "2027-05-26"`), ""},
	} {
		b := pairBorn()
		b.root = swap0(b.root, c.old, c.repl)
		if err := b.check(t); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		root := mustRoot(t, "openpgp", b.root)
		keys := root.Keys()
		old, ok := root.Replaced()
		if len(keys) != 2 || keys[0].Label != "D" || keys[0].Replaces != "B" || keys[1].Label != "E" || !ok || old.Label != "B" || old.Card != "root-a" {
			t.Errorf("%s: keys %+v, replaced %+v %t", name, keys, old, ok)
		}
		if c.day != "" && (old.RetireOn.String() != c.day || old.RetireReason != "the card is worn") {
			t.Errorf("%s: the day %s, %q", name, old.RetireOn, old.RetireReason)
		}
	}
	b := pairBorn()
	b.root = swap0(b.root, pairOld, "")
	if err := b.check(t); err != nil {
		t.Errorf("a file without the old key: %v", err)
	}
	if old, ok := mustRoot(t, "openpgp", b.root).Replaced(); ok || old.Label != "" {
		t.Errorf("a file without the old key has one: %+v", old)
	}
	if old, ok := mustRoot(t, "openpgp", bornRoot).Replaced(); ok {
		t.Errorf("a file with an adopted key has a published key that is replaced: %+v", old)
	}
}

func TestTheKeysOfANewPairAreRefused(t *testing.T) {
	for _, c := range []struct{ name, old, repl, words string }{
		{"neither names the other", "replaces: B", "replaces: X", "role published is used twice"},
		{"each names the other", "replaces: none", `replaces: D, overlap_until: "2027-05-26"`, "role published is used twice"},
		{"three published", pairTwo, swap0(pairTwo, "role: standby", `role: published, replaces: D, overlap_until: "2029-05-26"`), "role published is used twice"},
		{"an adopted key beside the pair", "keys:\n", "keys:\n" + bornAdopted, "A new pair of main keys replaces the key that is published now"},
		{"a day for the new key", "replaces: B", `replaces: B, retire_on: "2028-03-01", retire_reason: why`, "the member retire_on is for the adopted key only, or for a published key that another published key of this file replaces"},
		{"a day for the standby", "role: standby", `role: standby, retire_on: "2028-03-01", retire_reason: why`, "the member retire_on is for the adopted key only, or"},
		{"a day with no reason", "replaces: none", `replaces: none, retire_on: "2028-03-01"`, "retire_on needs retire_reason"},
		{"the card of the old key", "card: root-c", "card: root-a", "a new main key is on the card of the key B"},
		{"the standby on the card of the old key", "card: root-d", "card: root-a", "a new main key is on the card of the key B"},
	} {
		b := pairBorn()
		b.root = swap(t, b.root, c.old, c.repl)
		if err := b.check(t); err == nil || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestCardBornKeysAreRefused(t *testing.T) {
	const nine = "[a@example.org, b@example.org, c@example.org, d@example.org, e@example.org, f@example.org, g@example.org, h@example.org, i@example.org]"
	root := func(old, repl string) func(*testing.T, *bornBundle) {
		return func(t *testing.T, b *bornBundle) { b.root = swap(t, b.root, old, repl) }
	}
	card := func(name, old, repl string) func(*testing.T, *bornBundle) {
		return func(t *testing.T, b *bornBundle) { b.cards[name] = swap(t, b.cards[name], old, repl) }
	}
	ids := func(old, repl string) func(*testing.T, *bornBundle) {
		return func(t *testing.T, b *bornBundle) { b.ids = swap(t, b.ids, old, repl) }
	}
	list := "[person@example.org, work@example.org]"
	cases := []struct {
		name  string
		test  bool
		edit  func(*testing.T, *bornBundle)
		words string
	}{
		{"two published", false, root("label: C, role: standby,", `label: C, role: published, replaces: A, overlap_until: "2027-05-26",`), "keys[3].role published is used twice: at most one key is published"},
		{"two standbys", false, root(bornStandby, bornStandby+"  - {label: D, role: standby, card: root-c, user_ids: [work@example.org]}\n"), "role standby is used twice"},
		{"another role", false, root("role: standby", "role: primary"), "keys[3].role must be adopted, published or standby"},
		{"standby alone", false, root(bornPublished, ""), "stands only beside a key of the role published"},
		{"replaces no key", false, root("replaces: A", "replaces: C"), "replaces of the published key must be the label of the adopted key"},
		{"replaces itself", false, func(t *testing.T, b *bornBundle) {
			b.root = swap(t, swap(t, b.root, bornAdopted, ""), "replaces: A", "replaces: B")
		}, "the published key names itself in replaces"},
		{"one card for both", false, root("card: root-b", "card: root-a"), "are on one card"},
		{"retirement with no successor", false, root(bornPublished+bornStandby, ""), "retire_on stands only beside a published key"},
		{"date with no reason", false, root(", retire_reason: replaced by B", ""), "retire_on needs retire_reason"},
		{"reason with no date", false, root(` retire_on: "2027-06-01",`, ""), "retire_reason stands only with retire_on"},
		{"retire_on form", false, root("2027-06-01", "2027-02-30"), "retire_on is not a day of the calendar"},
		{"reason empty", false, root("replaced by B", `""`), "retire_reason is 1 to 128"},
		{"reason long", false, root("replaced by B", strings.Repeat("x", 129)), "retire_reason is 1 to 128"},
		{"reason not ASCII", false, root("replaced by B", "vervanging é"), "retire_reason is 1 to 128"},
		{"overlap form", false, root("2027-05-26", "soon"), "overlap_until is a date"},
		{"card on the adopted key", false, root("role: adopted,", "role: adopted, card: root-a,"), "the member card is for a key that is born on a card"},
		{"user_ids on the adopted key", false, root("role: adopted,", "role: adopted, user_ids: [person@example.org],"), "the member user_ids is for a key"},
		{"replaces on the adopted key", false, root("role: adopted,", "role: adopted, replaces: A,"), "the member replaces is for the published key only"},
		{"overlap on the standby", false, root("card: root-b,", `card: root-b, overlap_until: "2027-05-26",`), "the member overlap_until is for the published key only"},
		{"fingerprint on a born key", false, root("card: root-b,", "card: root-b, fingerprint: "+adoptedFP+","), "the member fingerprint is for the adopted key only"},
		{"valid_until on a born key", false, root("card: root-b,", `card: root-b, valid_until: "2029-01-01",`), "the member valid_until is for the adopted key only"},
		{"retire_on on a born key", false, root("card: root-b,", `card: root-b, retire_on: "2029-01-01",`), "the member retire_on is for the adopted key only"},
		{"no card", false, root(" card: root-b,", ""), "keys[3].card is required for the role standby"},
		{"no user_ids", false, root(", user_ids: [work@example.org]}", "}"), "keys[3].user_ids is required"},
		{"no replaces", false, root(" replaces: A,", ""), "keys[2].replaces is required for the role published"},
		{"no overlap", false, root(` overlap_until: "2027-05-26",`, ""), "keys[2].overlap_until is required"},
		{"card name", false, root("card: root-b", "card: Root.B"), "card is the name of a card file"},
		{"user_ids empty", false, root(list, "[]"), "is a list of 1 to 8 addresses"},
		{"user_ids nine", false, root(list, nine), "is a list of 1 to 8 addresses"},
		{"user_ids no list", false, root(list, "person@example.org"), "is a list of 1 to 8 addresses"},
		{"user_ids not an address", false, root(list, "[person]"), "user_ids entry 1 is one bare address"},
		{"user_ids not a string", false, root(list, "[1]"), "user_ids entry 1 must be a string"},
		{"user_ids by case", false, root(list, "[person@example.org, Person@Example.org]"), "entry 2 is an address that an earlier entry has"},
		{"unknown address", false, root(list, "[other@example.org]"), "entry 1 is not the address of person"},
		{"retired address", false, ids("work@example.org}", "work@example.org, retire: true}"), "is not the address of person"},
		{"two user IDs of one address", false, ids("work@example.org}", "work@example.org}\n  - {name: Second Name, address: work@example.org}"), "more than one user ID"},
		{"test words on a real key", false, ids("name: Example Person", "name: Example Test Only"), "and this is not a test key"},
		{"test key with no mark", true, ids(" (TEST ONLY)", ""), "without (TEST ONLY)"},
		{"no card file", false, func(_ *testing.T, b *bornBundle) { delete(b.cards, "root-b") }, "keys[3].card: the card root-b has no card file"},
		{"day-to-day card", false, card("root-a", "kind: root", "kind: day-to-day"), "born on a card of the kind root"},
		{"rehearsal card for a real key", false, card("root-a", "kind: root", "kind: rehearsal"), "born on a card of the kind root"},
		{"root card for a test key", true, card("root-a", "kind: rehearsal", "kind: root"), "born on a rehearsal card only"},
		{"card without piv", false, card("root-a", "[piv]", "[openpgp]"), "does not list the application piv"},
		{"no row free", false, card("root-a", "[piv]\n", "[piv]\nother_rows: [2, 3, 4, 5, 6]\n"), "no row is free"},
		{"one serial twice", false, card("root-b", "00000002", "1"), "one card is listed once"},
		{"serial in a third file", false, func(_ *testing.T, b *bornBundle) {
			b.cards["daily"] = swap0(bornCardA, "kind: root", "kind: day-to-day")
		}, "has the serial of the card daily"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodBorn()
			if c.test {
				b = testBorn()
			}
			c.edit(t, &b)
			_ = wantFault(t, b.check(t), "", -1, c.words)
		})
	}
}
