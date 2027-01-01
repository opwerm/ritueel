package files_test

import (
	"encoding/json"
	"strconv"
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
	const adopted, certifier, first = `"adopted":{"label":"A"},`, `"certifier":{"label":"B"},`, `"no_earlier_key":true,`
	text := func(version int, labels []string, members string) []byte {
		applies, keys := []string{}, []string{}
		for _, l := range labels {
			applies = append(applies, `{"change":"make-main-key","object":"openpgp/`+l+`"}`)
			keys = append(keys, `{"label":"`+l+`"}`)
		}
		return []byte(`{"applies":[` + strings.Join(applies, ",") + `],"ceremony":"20261127T150000Z-apply",` +
			`"ceremony_time":"2026-11-27T15:00:00Z","command":"apply","main_key_birth":{` + members + `"keys":[` + strings.Join(keys, ",") + `]},` +
			`"made_at":"2026-11-27T15:00:00Z","trust_sequence":2,"version":` + strconv.Itoa(version) + `}`)
	}
	// written is the text with every member that ritueel writes: the one form of version 2
	written := func(b []byte) []byte {
		var p files.Plan
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		m := p.MainKeyBirth
		m.Reasons, m.Writes, m.RevocationFiles = []string{}, []string{}, []string{}
		for i := range m.Keys {
			m.Keys[i].UserIDs, m.Keys[i].CardSteps = []string{}, []string{}
		}
		out, err := p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	plan := func(labels []string, members string) error {
		b := text(1, labels, members)
		if strings.Contains(members, first) || len(labels) == 2 && strings.Contains(members, "certifier") {
			b = written(text(2, labels, members))
		}
		_, err := files.ReadPlan(b)
		return err
	}
	const overlap = `"overlap_until":"2027-05-26",`
	one, two, pair := []string{"D"}, []string{"B", "C"}, []string{"D", "E"}
	for name, err := range map[string]error{
		"a new pair":                  plan(pair, certifier+overlap),
		"two keys with none before":   plan(two, first),
		"two keys":                    plan(two, adopted),
		"one key":                     plan(one, adopted+certifier),
		"one key with no adopted key": plan(one, certifier),
		"one key with none before":    plan(one, first+certifier),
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
		"one key, none before, one":    plan(one, first+adopted+certifier),
		"one key and nothing else":     plan(one, first),
		"one key and no certifier":     plan(one, adopted),
		"the label of the certifier":   plan([]string{"B"}, certifier),
		"the label of the adopted key": plan([]string{"A"}, adopted+certifier),
		"three keys":                   plan([]string{"B", "C", "D"}, adopted),
		"a new pair and no overlap":    plan(pair, certifier),
		"a new pair and an adopted":    plan(pair, adopted+certifier+overlap),
		"a new pair of the certifier":  plan([]string{"B", "E"}, certifier+overlap),
	} {
		if err == nil || strings.Contains(err.Error(), "version") || strings.Contains(err.Error(), "canonical") {
			t.Errorf("%s: err = %v, want a fault of the outline", name, err)
		}
	}
	// A plan has one version, the lowest that can hold it, and version 2 has one form (record 0033).
	for name, c := range map[string]struct {
		b     []byte
		words string
	}{
		"no_earlier_key in version 1":          {written(text(1, two, first)), "holds a member of version 2"},
		"one key, no_earlier_key in version 1": {written(text(1, one, first+certifier)), "holds a member of version 2"},
		"version 2 and no such member":         {written(text(2, two, adopted)), "version 1 can hold this file"},
		"no_earlier_key false in version 1":    {text(1, two, `"no_earlier_key":false,`+adopted), "no_earlier_key"},
		"no_earlier_key false in version 2":    {text(2, two, `"no_earlier_key":false,`+adopted), "no_earlier_key"},
		"version 2 with a member left out":     {[]byte(strings.Replace(string(written(text(2, two, first))), `"card":"",`, "", 1)), "canonical form"},
		"version 2 with a list left out":       {text(2, two, first), "$.main_key_birth"},
		"version 3":                            {written(text(3, two, first)), "version 3 is not known"},
		"a new pair in version 1":              {written(text(1, pair, certifier+overlap)), "holds a member of version 2"},
	} {
		if _, err := files.ReadPlan(c.b); err == nil || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: err = %v, want %q", name, err, c.words)
		}
	}
}

// The birth of a new pair writes three vouch files and copies those of older keys, and its record is one of version 2 that
// says the day of the overlap: an older version says that a newer one wrote it.
func TestTheBirthOfANewPair(t *testing.T) {
	b := &files.MainKeyBirthPlan{Certifier: &files.MainKeyCertifier{Label: "B"}, Keys: []files.MainKeyPlan{{Label: "D"}, {Label: "E"}}}
	if got := b.VouchPairs(); len(got) != 3 || got[0] != [2]string{"D", "B"} || got[1] != [2]string{"E", "B"} || got[2] != [2]string{"E", "D"} {
		t.Errorf("the vouches: %v", got)
	}
	for name, want := range map[string]bool{
		"vouches/openpgp-E-by-B.pgp": true, "vouches/openpgp-D-by-B.pgp": true, "vouches/openpgp-E-by-D.pgp": true,
		"vouches/openpgp-C-by-B.pgp": true, "vouches/openpgp-D-by-E.pgp": false, "vouches/openpgp-D-by-C.pgp": false,
		"vouches/openpgp-C-by-D.pgp": false, "vouches/openpgp-C-by-BB.pgp": false, "vouches/other.pgp": false,
	} {
		if got := b.SetFile(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}

	made := func(object string) any { return map[string]any{"change": "make-main-key", "object": object} }
	record := func(version int, vouch string, edit func(map[string]any)) []byte {
		m := applyDoc()
		m["applied"] = []any{made("openpgp/D"), made("openpgp/E")}
		m["artifacts"] = []any{ref("roots/D/root.json", '5'), ref("roots/E/root.json", '6'), ref("trust/3-3fa9c1d2/vouches/"+vouch, '7'),
			ref("trust/3-3fa9c1d2/vouches/openpgp-D-by-B.pgp", '8')}
		m["trust_sequence"], m["version"] = 3, version
		m["confirmation"] = map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"}
		return encode(t, m, edit)
	}
	day := set("overlap_until", "2027-05-26")
	if r, err := files.ReadRecord(record(2, "openpgp-C-by-B.pgp", day)); err != nil || !r.BearsNewPair() {
		t.Errorf("the record: %v", err)
	}
	for name, c := range map[string]struct {
		b     []byte
		words string
	}{
		"in version 1":                {record(1, "openpgp-C-by-B.pgp", day), "holds a member of version 2"},
		"no day of the overlap":       {record(2, "openpgp-C-by-B.pgp", nil), "overlap_until"},
		"version 2 with no older key": {record(2, "openpgp-D-by-A.pgp", day), "confirmation.by"},
	} {
		if _, err := files.ReadRecord(c.b); err == nil || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: %v", name, err)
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
		m["version"], m["confirmation"] = 2, map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"}
		return encode(t, m, edit)
	}
	// version 0.2.0 does not know the member, so the version says so, however the yes was given
	for _, by := range []string{"typed", "flag", "name", "email"} {
		r, err := files.ReadRecord(birth(set("confirmation", map[string]any{"by": by})))
		if err != nil || !r.NoEarlierKey || r.LowestVersion() != 2 {
			t.Fatalf("the record of such a birth, confirmed with %s: %v", by, err)
		}
	}
	for name, b := range map[string][]byte{
		"version 1":       birth(set("version", 1)),
		"no confirmation": birth(without("confirmation")),
		"another word":    birth(set("confirmation", map[string]any{"by": "click"})),
		"a button with a key that signs for nobody": birth(func(m map[string]any) {
			m["confirmation"] = map[string]any{"by": "button"}
			m["root"] = map[string]any{"label": "ca", "store": "software"}
			m["signatures"] = []any{map[string]any{"kind": "x"}}
		}),
		"version 2 with a word of the command line and no such member": birth(without("no_earlier_key")),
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
