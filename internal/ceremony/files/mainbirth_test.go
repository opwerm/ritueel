package files_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

// With the switch off the change word is a word like any other that this version does not know: no rule of it is held.
func TestTheMainKeyWordIsNotJudgedWithTheSwitchOff(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(false))
	for name, edit := range map[string]func(map[string]any){
		"one change":         set("applied", []any{map[string]any{"change": "make-main-key", "object": "openpgp/B"}}),
		"the files, no word": set("artifacts", []any{ref("roots/B/root.json", '5'), ref("trust/2-3fa9c1d2/vouches/openpgp-B-by-A.pgp", '7')}),
	} {
		if _, err := files.ReadRecord(encode(t, applyDoc(), edit)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestARecordOfAMainKeyBirthHasItsChangeWordAndItsFiles(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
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
