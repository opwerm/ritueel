package files_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func TestAnAttemptOfAMainKeyBirthNamesNoRoot(t *testing.T) {
	birth := &files.Plan{MainKeyBirth: &files.MainKeyBirthPlan{}}
	root := &files.Attempt{Root: "B"}
	if err := files.CheckBirthAttempt(root, birth); err == nil {
		t.Error("an attempt of a birth that names a root was taken")
	}
	if err := files.CheckBirthAttempt(&files.Attempt{}, birth); err != nil {
		t.Errorf("an attempt with no root: %v", err)
	}
	if err := files.CheckBirthAttempt(root, &files.Plan{}); err != nil {
		t.Errorf("an attempt of another plan: %v", err)
	}
}

func TestTheOverlapDayIsOnlyInARecordOfAMainKeyBirth(t *testing.T) {
	made := func(object string) any { return map[string]any{"change": "make-main-key", "object": object} }
	birth := func(day string) []byte {
		m := applyDoc()
		m["applied"] = []any{made("openpgp/B"), made("openpgp/C")}
		m["artifacts"] = []any{ref("roots/B/root.json", '5'), ref("roots/C/root.json", '6'), ref("trust/2-3fa9c1d2/vouches/openpgp-B-by-A.pgp", '7')}
		m["trust_sequence"] = 2
		return encode(t, m, set("overlap_until", day))
	}
	if r, err := files.ReadRecord(birth("2027-05-26")); err != nil || r.OverlapUntil != "2027-05-26" {
		t.Fatalf("the record of a birth: %v", err)
	}
	for name, b := range map[string][]byte{
		"not a day":      birth("2027-5-26"),
		"an empty day":   birth(""),
		"another record": encode(t, applyDoc(), set("overlap_until", "2027-05-26")),
	} {
		if _, err := files.ReadRecord(b); err == nil {
			t.Errorf("%s: the record was taken", name)
		}
	}
}

// A birth of one standby key records one change, and it starts no overlap.
func TestARecordOfAOneKeyBirth(t *testing.T) {
	record := func(edit func(map[string]any)) []byte {
		m := applyDoc()
		m["applied"] = []any{map[string]any{"change": "make-main-key", "object": "openpgp/D"}}
		m["artifacts"] = []any{ref("roots/D/root.json", '5'), ref("trust/2-3fa9c1d2/vouches/openpgp-D-by-B.pgp", '7')}
		m["trust_sequence"] = 2
		return encode(t, m, edit)
	}
	if _, err := files.ReadRecord(record(nil)); err != nil {
		t.Errorf("the record of a birth of one key: %v", err)
	}
	if _, err := files.ReadRecord(record(set("overlap_until", "2027-05-26"))); err == nil {
		t.Error("a birth of one key with an overlap was taken")
	}
}

// The outline of a plan holds the number of keys to the adopted key and the certifier.
func TestTheOutlineOfAMainKeyPlan(t *testing.T) {
	plan := func(labels []string, members string) error {
		applies, keys := []string{}, []string{}
		for _, l := range labels {
			applies = append(applies, `{"change":"make-main-key","object":"openpgp/`+l+`"}`)
			keys = append(keys, `{"label":"`+l+`"}`)
		}
		_, err := files.ReadPlan([]byte(`{"applies":[` + strings.Join(applies, ",") + `],"ceremony":"20261127T150000Z-apply",` +
			`"ceremony_time":"2026-11-27T15:00:00Z","command":"apply","main_key_birth":{` + members + `"keys":[` + strings.Join(keys, ",") + `]},` +
			`"made_at":"2026-11-27T15:00:00Z","trust_sequence":2,"version":1}`))
		return err
	}
	const adopted, certifier, first = `"adopted":{"label":"A"},`, `"certifier":{"label":"B"},`, `"no_earlier_key":true,`
	one, two := []string{"D"}, []string{"B", "C"}
	for name, err := range map[string]error{
		"two keys with none before":   plan(two, first),
		"two keys":                    plan(two, adopted),
		"one key":                     plan(one, adopted+certifier),
		"one key with no adopted key": plan(one, certifier),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"two keys and a certifier":     plan(two, adopted+`"certifier":{"label":"D"},`),
		"two keys and no adopted key":  plan(two, ""),
		"none before, said false":      plan(two, `"no_earlier_key":false,`),
		"none before and an adopted":   plan(two, first+adopted),
		"none before and a certifier":  plan(two, first+`"certifier":{"label":"D"},`),
		"none before and an overlap":   plan(two, first+`"overlap_until":"2027-05-26",`),
		"one key with none before":     plan(one, first+certifier),
		"one key and nothing else":     plan(one, first),
		"one key and no certifier":     plan(one, adopted),
		"the label of the certifier":   plan([]string{"B"}, certifier),
		"the label of the adopted key": plan([]string{"A"}, adopted+certifier),
		"three keys":                   plan([]string{"B", "C", "D"}, adopted),
	} {
		if err == nil {
			t.Errorf("%s: the plan was taken", name)
		}
	}
}

// The birth of the first two keys of a person who had none writes one vouch file, that of the standby by the published key.
func TestTheVouchesOfABirthWithNoEarlierKey(t *testing.T) {
	b := &files.MainKeyBirthPlan{Keys: []files.MainKeyPlan{{Label: "A"}, {Label: "B"}}}
	if len(b.VouchPairs()) != 0 || b.SetFile("vouches/openpgp-B-by-A.pgp") {
		t.Error("a birth of two keys that names no adopted key and does not say that there was none has a set")
	}
	b.NoEarlierKey = true
	if got := b.VouchPairs(); len(got) != 1 || got[0] != [2]string{"B", "A"} {
		t.Errorf("the vouches: %v", got)
	}
	if !b.SetFile("vouches/openpgp-B-by-A.pgp") || b.SetFile("vouches/openpgp-A-by-B.pgp") || !b.SetFile(strings.Repeat("ab", 20)+".pgp") {
		t.Error("the files of the set")
	}
}

func TestARecordThatSaysThatThereWasNoEarlierKey(t *testing.T) {
	made := func(object string) any { return map[string]any{"change": "make-main-key", "object": object} }
	birth := func(edit func(map[string]any)) []byte {
		m := applyDoc()
		m["applied"] = []any{made("openpgp/A"), made("openpgp/B")}
		m["artifacts"] = []any{ref("roots/A/root.json", '5'), ref("roots/B/root.json", '6'), ref("trust/1-3fa9c1d2/vouches/openpgp-B-by-A.pgp", '7')}
		m["trust_sequence"], m["no_earlier_key"] = 1, true
		return encode(t, m, edit)
	}
	if r, err := files.ReadRecord(birth(nil)); err != nil || !r.NoEarlierKey {
		t.Fatalf("the record of such a birth: %v", err)
	}
	for name, b := range map[string][]byte{
		"it says false":  birth(set("no_earlier_key", false)),
		"an overlap":     birth(set("overlap_until", "2027-05-26")),
		"another record": encode(t, applyDoc(), set("no_earlier_key", true)),
		"a birth of one key": birth(func(m map[string]any) {
			m["applied"] = []any{made("openpgp/B")}
			m["artifacts"] = []any{ref("roots/B/root.json", '6'), ref("trust/1-3fa9c1d2/vouches/openpgp-B-by-A.pgp", '7')}
		}),
	} {
		if _, err := files.ReadRecord(b); err == nil {
			t.Errorf("%s: the record was taken", name)
		}
	}
}

func TestARecordOfAMainKeyBirthHasItsChangeWordAndItsFiles(t *testing.T) {
	made := func(object string) any { return map[string]any{"change": "make-main-key", "object": object} }
	rootB, rootC := ref("roots/B/root.json", '5'), ref("roots/C/root.json", '6')
	vouch := ref("trust/2-3fa9c1d2/vouches/openpgp-B-by-A.pgp", '7')
	birth := func(edit func(map[string]any)) []byte {
		m := applyDoc()
		m["applied"] = []any{made("openpgp/B"), made("openpgp/C")}
		m["artifacts"] = []any{rootB, rootC, vouch}
		m["trust_sequence"] = 2
		return encode(t, m, edit)
	}
	if _, err := files.ReadRecord(birth(nil)); err != nil {
		t.Fatalf("the record of a birth: %v", err)
	}
	for name, edit := range map[string]func(map[string]any){
		"the files without the word": without("applied"),
		"one change":                 set("applied", []any{made("openpgp/B")}),
		"one key twice":              set("applied", []any{made("openpgp/B"), made("openpgp/B")}),
		"keys of two roots":          set("applied", []any{made("openpgp/B"), made("x509/C")}),
		"no vouch file":              set("artifacts", []any{rootB, rootC}),
		"one root.json":              set("artifacts", []any{rootB, vouch}),
		"another root.json":          set("artifacts", []any{ref("roots/A/root.json", '4'), rootB, rootC, vouch}),
		"no trust_sequence":          without("trust_sequence"),
		"a root":                     set("root", map[string]any{"label": "B", "store": "piv"}),
		"a declined one":             set("outcome", "declined"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := files.ReadRecord(birth(edit)); err == nil {
				t.Error("the record was taken")
			}
		})
	}
}
