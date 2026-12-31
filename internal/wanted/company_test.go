package wanted_test

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// The keys of a company root that is born on root cards.

const (
	companyKeyLines = "  - {label: A, card: root-a}\n  - {label: B, card: root-b}\n"
	companyX509     = "version: 1\nkind: x509\n"
	companyOpenPGP  = "version: 1\nkind: openpgp\nrevocation_reasons: [retired]\n"
)

// companyBundle is what a case changes: ritueel.yaml, the root files and the card files.
type companyBundle struct {
	settings     string
	roots, cards map[string]string
}

func goodCompany() companyBundle {
	return companyBundle{
		settings: goodSettings + "root_keys:\n" + companyKeyLines + "backup_recovery: true\n",
		roots:    map[string]string{"x509": companyX509, "openpgp": companyOpenPGP},
		cards:    map[string]string{"root-a": bornCardA + "other_rows: [2]\n", "root-b": bornCardB},
	}
}

// testCompany is the good bundle of a test root: rehearsal cards.
func testCompany() companyBundle {
	b := goodCompany()
	for n, r := range b.roots {
		b.roots[n] = r + "test: true\n"
	}
	for n, c := range b.cards {
		b.cards[n] = swap0(c, "kind: root", "kind: rehearsal")
	}
	return b
}

func (b companyBundle) check(t *testing.T) error {
	t.Helper()
	return b.checkWith(t, wanted.CheckCompanyBirth)
}

func (b companyBundle) checkWith(t *testing.T, check func(*wanted.Settings, []*wanted.Root, []*wanted.Card) error) error {
	t.Helper()
	s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(b.settings))
	if err != nil {
		return err
	}
	var roots []*wanted.Root
	for _, n := range sortedNames(b.roots) {
		r, err := wanted.ParseRoot(n, []byte(b.roots[n]))
		if err != nil {
			return err
		}
		roots = append(roots, r)
	}
	var cards []*wanted.Card
	for _, n := range sortedNames(b.cards) {
		cards = append(cards, mustCard(t, n, b.cards[n]))
	}
	return check(s, roots, cards)
}

// Once the root is made a third key may stand beside the first two, and replace one of them.
func TestTheKeysOfAMadeRootMayBeThree(t *testing.T) {
	const third = `  - {label: C, card: root-c, replaces: B, overlap_until: "2027-05-26"}` + "\n"
	three := goodCompany()
	three.settings = swap(t, three.settings, companyKeyLines, companyKeyLines+third)
	three.cards["root-c"] = swap0(bornCardB, "00000002", "3")
	if err := three.checkWith(t, wanted.CheckCompanyKeys); err != nil {
		t.Fatal(err)
	}
	if k := mustSettings(t, three.settings).RootKeys()[2]; k.Label != "C" || k.Replaces != "B" || k.OverlapUntil.String() != "2027-05-26" {
		t.Errorf("%+v", k)
	}
	_ = wantFault(t, three.check(t), "ritueel.yaml", -1, "root_keys holds 3 entries, and a company root is born as two keys")
	if err := goodCompany().checkWith(t, wanted.CheckCompanyKeys); err != nil {
		t.Error(err)
	}

	four := three
	four.settings = swap(t, three.settings, third, third+"  - {label: D, card: root-d}\n")
	_ = wantFault(t, four.checkWith(t, wanted.CheckCompanyKeys), "ritueel.yaml", -1, "root_keys holds 4 entries, and a company root has two keys, and three while one replaces another: remove an entry, first that of a key that was revoked or has ended")
	left := goodCompany()
	delete(left.cards, "root-b")
	_ = wantFault(t, left.checkWith(t, wanted.CheckCompanyKeys), "ritueel.yaml", -1, "the card root-b has no card file in want/cards", "When this key was revoked or has ended, remove its entry")
	if err := left.check(t); err == nil || strings.Contains(err.Error(), "was revoked") {
		t.Errorf("before the birth no key was revoked: %v", err)
	}
	// The entry of a key that ended may go, and its card file with it. How many keys still sign is for the history to say.
	one := goodCompany()
	one.settings = swap(t, one.settings, "  - {label: B, card: root-b}\n", "")
	delete(one.cards, "root-b")
	if err := one.checkWith(t, wanted.CheckCompanyKeys); err != nil {
		t.Errorf("a made root with one entry: %v", err)
	}
	_ = wantFault(t, one.check(t), "ritueel.yaml", -1, "root_keys holds 1 entries, and a company root is born as two keys")
	gone := three
	gone.settings = swap(t, three.settings, "  - {label: B, card: root-b}\n", "")
	if err := gone.checkWith(t, wanted.CheckCompanyKeys); err != nil {
		t.Errorf("replaces names a key whose entry is gone: %v", err)
	}
	same := three
	same.settings = swap(t, three.settings, "card: root-c", "card: root-a")
	_ = wantFault(t, same.checkWith(t, wanted.CheckCompanyKeys), "ritueel.yaml", -1, "are on one card, root-a")
}

// A key that is made may be given the day of its end, for one more reason than the day of the key that replaces it.
func TestAKeyOfAMadeRootMayHaveTheDayOfItsEnd(t *testing.T) {
	b := goodCompany()
	b.settings = swap(t, b.settings, "card: root-b", `card: root-b, retire_on: "2027-05-26", retire_reason: the card is old`)
	if err := b.checkWith(t, wanted.CheckCompanyKeys); err != nil {
		t.Fatal(err)
	}
	k := mustSettings(t, b.settings).RootKeys()
	if !k[0].RetireOn.IsZero() || k[0].RetireReason != "" || k[1].RetireOn.String() != "2027-05-26" || k[1].RetireReason != "the card is old" {
		t.Errorf("%+v", k)
	}
	_ = wantFault(t, b.check(t), "ritueel.yaml", -1, "a key of the birth does not end yet")
}

func sortedNames(m map[string]string) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func TestTheKeysOfACompanyRootAreReadWithTheSwitchOn(t *testing.T) {
	for name, b := range map[string]companyBundle{"a real root": goodCompany(), "a test root": testCompany()} {
		if err := b.check(t); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, without := range []string{"", "backup_recovery: false\n"} {
			c := b
			c.settings = swap(t, b.settings, "backup_recovery: true\n", without)
			if err := c.check(t); err != nil {
				t.Errorf("%s with %q: %v", name, without, err)
			}
			if s := mustSettings(t, c.settings); s.BackupRecovery() {
				t.Errorf("%s with %q: a backup-recovery key is asked for", name, without)
			}
		}
	}
	s := mustSettings(t, goodCompany().settings)
	keys := s.RootKeys()
	if !s.BackupRecovery() || len(keys) != 2 || keys[0].Label != "A" || keys[0].Card != "root-a" || keys[1].Label != "B" || keys[1].Card != "root-b" {
		t.Fatalf("keys %+v", keys)
	}
	keys[0].Card = "changed"
	if s.RootKeys()[0].Card != "root-a" {
		t.Error("RootKeys gives the list of the settings, not a copy")
	}
	var none *wanted.Settings
	if none.RootKeys() != nil || none.BackupRecovery() {
		t.Error("a nil Settings holds keys")
	}
	if err := wanted.CheckCompanyBirth(mustSettings(t, goodSettings), []*wanted.Root{mustRoot(t, "x509", goodRoot)}, nil); err != nil {
		t.Errorf("a bundle that asks for no key on a card: %v", err)
	}
}

func TestTheKeysOfACompanyRootAreRefused(t *testing.T) {
	const settings, x509, openpgp = "ritueel.yaml", "want/roots/x509.yaml", "want/roots/openpgp.yaml"
	set := func(old, repl string) func(*testing.T, *companyBundle) {
		return func(t *testing.T, b *companyBundle) { b.settings = swap(t, b.settings, old, repl) }
	}
	root := func(name, text string) func(*testing.T, *companyBundle) {
		return func(_ *testing.T, b *companyBundle) { b.roots[name] = text }
	}
	card := func(name, old, repl string) func(*testing.T, *companyBundle) {
		return func(t *testing.T, b *companyBundle) { b.cards[name] = swap(t, b.cards[name], old, repl) }
	}
	second := "{label: B, card: root-b}"
	type refusal struct {
		name        string
		test        bool
		edit        func(*testing.T, *companyBundle)
		path, words string
	}
	cases := []refusal{
		{"one key", false, set("  - "+second+"\n", ""), settings, "root_keys holds 1 entries, and a company root is born as two keys, each on a root card of its own: write two entries"},
		{"three keys", false, set(second, second+"\n  - {label: C, card: root-c}"), settings, "root_keys holds 3 entries"},
		{"one card", false, set("card: root-b", "card: root-a"), settings, "are on one card, root-a: each needs a root card of its own, so name a second card"},
		{"one label", false, set("label: B", "label: A"), settings, "root_keys[2].label is used twice: give each key its own label"},
		{"a small letter", false, set("label: B", "label: b"), settings, "root_keys[2].label is one letter from A to Z"},
		{"two letters", false, set("label: B", "label: AB"), settings, "root_keys[2].label is one letter from A to Z"},
		{"no label", false, set("label: B, ", ""), settings, "the member root_keys[2].label is required"},
		{"no card", false, set(", card: root-b", ""), settings, "the member root_keys[2].card is required"},
		{"a card that is no name", false, set("card: root-b", "card: Root.B"), settings, "root_keys[2].card is the name of a card file"},
		{"an unknown member", false, set("card: root-b", "card: root-b, row: 3"), settings, `the member "row" is not known`},
		{"no list", false, set("root_keys:\n"+companyKeyLines, "root_keys: A\n"), settings, "root_keys is a list of 1 to 8 entries"},
		{"an empty list", false, set("root_keys:\n"+companyKeyLines, "root_keys: []\n"), settings, "root_keys is a list of 1 to 8 entries"},
		{"recovery as a word", false, set("backup_recovery: true", "backup_recovery: yes"), settings, "backup_recovery must be true or false"},
		{"recovery with no keys", false, set("root_keys:\n"+companyKeyLines, ""), settings, "backup_recovery needs root_keys"},
		{"no X.509 root", false, func(_ *testing.T, b *companyBundle) { delete(b.roots, "x509") }, "want/roots", "there is no root file of the kind x509"},
		{"no OpenPGP root", false, func(_ *testing.T, b *companyBundle) { delete(b.roots, "openpgp") }, "want/roots", "there is no root file of the kind openpgp"},
		{"two X.509 roots", false, root("zzz", companyX509), "want/roots/zzz.yaml", "the second root file of the kind x509, and a company has one root of each kind: delete one"},
		{"an SSH root", false, root("ssh", "version: 1\nkind: ssh\n"), "want/roots/ssh.yaml", "a root of the kind ssh is not born on a root card yet, and ritueel.yaml asks for root_keys: delete this file"},
		{"a test and a real root", false, root("x509", companyX509+"test: true\n"), openpgp, "one of this file and " + x509 + " is a test root (test: true) and the other is not: write test: true in both or in neither"},
		{"a real and a test root", true, root("x509", companyX509), openpgp, "write test: true in both or in neither"},
		{"keys in a root file", false, root("openpgp", companyOpenPGP+"keys:\n  - {label: A, role: adopted, fingerprint: "+adoptedFP+`, valid_until: "2029-11-26"}`+"\n"), openpgp, "personal bundle (kind: personal in ritueel.yaml) only; remove them: a company writes its keys once, in ritueel.yaml, member root_keys"},
		{"encryption in a root file", false, root("openpgp", companyOpenPGP+"encryption: true\n"), openpgp, "remove them"},
		{"no card file", false, func(_ *testing.T, b *companyBundle) { delete(b.cards, "root-b") }, settings, "root_keys[2].card: the card root-b has no card file in want/cards; add want/cards/root-b.yaml or name another card"},
		{"a day-to-day card", false, card("root-b", "kind: root", "kind: day-to-day"), settings, "a root key of a company is born on a card of the kind root; name a root card"},
		{"a rehearsal card for a real root", false, card("root-b", "kind: root", "kind: rehearsal"), settings, "born on a card of the kind root"},
		{"a root card for a test root", true, card("root-b", "kind: rehearsal", "kind: root"), settings, "born on a rehearsal card only; name a rehearsal card"},
		{"a card without piv", false, card("root-b", "[piv]", "[openpgp]"), settings, "does not list the application piv; add piv to applications in want/cards/root-b.yaml"},
		{"no free row", false, card("root-b", "[piv]\n", "[piv]\nother_rows: [2, 3, 4, 5, 6]\n"), settings, "no row is free for this bundle; correct want/cards/root-b.yaml or name another card"},
		{"one serial twice", false, card("root-b", "00000002", "1"), settings, "has the serial of the card root-b: one card is listed once; keep one of want/cards/root-a.yaml and want/cards/root-b.yaml"},
		{"the serial of a third file", false, func(_ *testing.T, b *companyBundle) {
			b.cards["daily"] = swap0(bornCardA, "kind: root", "kind: day-to-day")
		}, settings, "has the serial of the card daily"},
	}
	with := func(members string) func(*testing.T, *companyBundle) {
		return set("card: root-b", "card: root-b, "+members)
	}
	cases = append(cases,
		refusal{"a birth that replaces", false, with(`replaces: A, overlap_until: "2027-05-26"`), settings, "root_keys[2] replaces another key, and a key of the birth replaces none: remove replaces and overlap_until"},
		refusal{"replaces alone", false, with("replaces: A"), settings, "root_keys[2].replaces needs overlap_until: write the day the overlap ends"},
		refusal{"overlap_until alone", false, with(`overlap_until: "2027-05-26"`), settings, "root_keys[2].overlap_until stands only with replaces"},
		refusal{"a day of another form", false, with(`replaces: A, overlap_until: "May 2027"`), settings, "root_keys[2].overlap_until is a date written"},
		refusal{"a birth that ends", false, with(`retire_on: "2027-05-26", retire_reason: old`), settings, "root_keys[2] has retire_on, and a key of the birth does not end yet: remove retire_on and retire_reason"},
		refusal{"retire_on alone", false, with(`retire_on: "2027-05-26"`), settings, "root_keys[2].retire_on needs retire_reason: say why the key retires"},
		refusal{"retire_reason alone", false, with("retire_reason: old"), settings, "root_keys[2].retire_reason stands only with retire_on"},
		refusal{"an end of another form", false, with(`retire_on: "2027-02-30", retire_reason: old`), settings, "root_keys[2].retire_on is not a day of the calendar"},
		refusal{"an empty reason", false, with(`retire_on: "2027-05-26", retire_reason: ""`), settings, "root_keys[2].retire_reason is 1 to"},
		refusal{"itself", false, with(`replaces: B, overlap_until: "2027-05-26"`), settings, "root_keys[2].replaces names the key itself: write the label of the key that this one replaces, or remove replaces and overlap_until"},
		refusal{"no label", false, with(`replaces: old, overlap_until: "2027-05-26"`), settings, "root_keys[2].replaces is one letter from A to Z"},
		refusal{"a birth that replaces a key with no entry", false, with(`replaces: C, overlap_until: "2027-05-26"`), settings, "root_keys[2] replaces another key, and a key of the birth replaces none"},
		refusal{"two that replace", false, set(companyKeyLines, `  - {label: A, card: root-a, replaces: B, overlap_until: "2027-05-26"}`+"\n"+
			`  - {label: B, card: root-b, replaces: A, overlap_until: "2027-05-26"}`+"\n"), settings, "root_keys[2].replaces: entry 1 replaces a key too, and one key is replaced at a time"},
	)
	for _, m := range []string{"role: standby", "user_ids: [a@example.org]", "fingerprint: " + adoptedFP, `valid_until: "2029-11-26"`} {
		name, _, _ := strings.Cut(m, ":")
		cases = append(cases, refusal{"the member " + name, false, set("card: root-b", "card: root-b, "+m), settings, "root_keys[2]: the member " + name + " is a member of a person's key, and a key of a company has a label and a card, replaces and overlap_until when it replaces another key, and retire_on and retire_reason when it is to end; remove it"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := goodCompany()
			if c.test {
				b = testCompany()
			}
			c.edit(t, &b)
			_ = wantFault(t, b.check(t), c.path, -1, c.words)
		})
	}
}

func TestCheckCompanyBirthRefusesWhatNoReaderMade(t *testing.T) {
	s := mustSettings(t, goodCompany().settings)
	roots := []*wanted.Root{mustRoot(t, "x509", companyX509), mustRoot(t, "openpgp", companyOpenPGP)}
	for _, bad := range []*wanted.Settings{nil, {}, mustSettings(t, goodPersonal)} {
		_ = wantFault(t, wanted.CheckCompanyBirth(bad, roots, nil), "ritueel.yaml", 0, "not made by the reader for one")
	}
	_ = wantFault(t, wanted.CheckCompanyBirth(s, []*wanted.Root{nil}, nil), "want/roots", 0, "not made by the reader")
	_ = wantFault(t, wanted.CheckCompanyBirth(s, roots, []*wanted.Card{nil}), "want/cards", 0, "not made by the reader")
}

func TestAPersonalBundleHasNoMembersOfACompanyRoot(t *testing.T) {
	for name, text := range map[string]string{"root_keys": "root_keys:\n" + companyKeyLines, "backup_recovery": "backup_recovery: true\n"} {
		_ = refuseSettings(t, goodPersonal+text, -1, name+" is not allowed in a personal bundle: it is a setting of a company bundle")
	}
}

func TestTheKeysOfACompanyRootStayOutOfAPersonalBundle(t *testing.T) {
	_ = refuseSettings(t, goodPersonal+"root_keys: []\n", -1, "root_keys")
	err := wanted.CheckCompanyRoots([]*wanted.Root{mustRoot(t, "openpgp", "version: 1\nkind: openpgp\nencryption: true\n")})
	_ = wantFault(t, err, "want/roots/openpgp.yaml", 0, "personal bundle")
}

func TestTheFirstFreeRowIsTheLowestThatNoOtherBundleHolds(t *testing.T) {
	card := func(rows string) *wanted.Card { return mustCard(t, "root-a", bornCardA+rows) }
	for rows, want := range map[string]int{
		"": 2, "other_rows: []\n": 2, "other_rows: [2]\n": 3, "other_rows: [3]\n": 2, "other_rows: [4, 2, 3]\n": 5, "other_rows: [5, 4, 3, 2]\n": 6,
	} {
		if got, ok := card(rows).FirstFreeRow(); !ok || got != want {
			t.Errorf("%q: row %d %v, want %d", rows, got, ok, want)
		}
	}
	var none *wanted.Card
	for _, c := range []*wanted.Card{none, {}, card("other_rows: [2, 3, 4, 5, 6]\n")} {
		if got, ok := c.FirstFreeRow(); ok || got != 0 {
			t.Errorf("a card with no free row or no reader: row %d %v", got, ok)
		}
	}
}

// FuzzParseCompanyKeys reads ritueel.yaml: a value or an error, and what a value promises.
func FuzzParseCompanyKeys(f *testing.F) {
	for _, s := range []string{goodCompany().settings, goodSettings, goodPersonal, goodSettings + "root_keys: [{label: A, card: root-a}]\n", goodSettings + "root_keys: [1]\nbackup_recovery: false\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := wanted.ParseSettings(settingsPath, data)
		var file wanted.File
		if s != nil {
			file = s.File
			keys := s.RootKeys()
			if len(keys) > wanted.MaxKeys || (s.Personal && len(keys) > 0) || (s.BackupRecovery() && len(keys) == 0) {
				t.Fatalf("a value that breaks what the reader promises: %+v", s)
			}
			seen := map[string]bool{}
			for _, k := range keys {
				if len(k.Label) != 1 || k.Label[0] < 'A' || k.Label[0] > 'Z' || (k.Store == "" && wanted.ValidName(k.Card) != nil) || (k.Store != "" && (k.Store != wanted.StoreAWSKMS || k.Card != "" || len(keys) != 1)) || seen[k.Label] {
					t.Fatalf("a key that breaks its rules: %+v", k)
				}
				seen[k.Label] = true
			}
		}
		checkResult(t, "settings", data, s != nil, file, err)
	})
}
