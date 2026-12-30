package files_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The member for_software of a plan, a record and a root.json says that a main key is a key for software. Only true
// exists, and it is a member of version 2.

func TestTheOutlineOfAPlanOfAKeyForSoftware(t *testing.T) {
	read := func(version int, members string) error {
		text := `{"applies":[{"change":"make-main-key","object":"openpgp/B"},{"change":"make-main-key","object":"openpgp/C"}],` +
			`"ceremony":"20261127T150000Z-apply","ceremony_time":"2026-11-27T15:00:00Z","command":"apply","main_key_birth":{` + members +
			`"keys":[{"card":"","card_steps":[],"label":"B","user_ids":[]},{"card":"","card_steps":[],"label":"C","user_ids":[]}],` +
			`"reasons":[],"revocation_files":[],"writes":[]},"made_at":"2026-11-27T15:00:00Z","trust_sequence":1,"version":` +
			map[int]string{1: "1", 2: "2"}[version] + `}`
		_, err := files.ReadPlan([]byte(text))
		return err
	}
	// words is what a plan of these members is refused with: the outline is judged before the form
	refused := func(name string, version int, members, words string) {
		if err := read(version, members); err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%s: err = %v, want %q", name, err, words)
		}
	}
	const none, soft = `"no_earlier_key":true,`, `"for_software":true,`
	refused("without no_earlier_key", 2, soft+`"adopted":{"label":"A"},`, "for_software")
	refused("false in version 1", 1, `"for_software":false,"adopted":{"label":"A"},`, "for_software")
	refused("false in version 2", 2, `"for_software":false,`+none, "canonical form")
	refused("true in version 1", 1, soft+none, "version")

	p := &files.Plan{Version: 1, MainKeyBirth: &files.MainKeyBirthPlan{ForSoftware: true}}
	if p.LowestVersion() != 2 {
		t.Error("a plan with for_software is not of version 2")
	}
}

func TestARecordThatSaysThatTheKeyIsForSoftware(t *testing.T) {
	made := func(object string) any { return map[string]any{"change": "make-main-key", "object": object} }
	birth := func(edit func(map[string]any)) []byte {
		m := applyDoc()
		m["applied"] = []any{made("openpgp/B"), made("openpgp/C")}
		m["artifacts"] = []any{ref("roots/B/root.json", '5'), ref("roots/C/root.json", '6'), ref("trust/1-3fa9c1d2/vouches/openpgp-C-by-B.pgp", '7')}
		m["trust_sequence"], m["no_earlier_key"], m["for_software"] = 1, true, true
		m["version"], m["confirmation"] = 2, map[string]any{"by": "typed"}
		return encode(t, m, edit)
	}
	r, err := files.ReadRecord(birth(nil))
	if err != nil || !r.ForSoftware || r.LowestVersion() != 2 {
		t.Fatalf("the record of such a birth: %v", err)
	}
	for name, b := range map[string][]byte{
		"it says false":          birth(set("for_software", false)),
		"without no_earlier_key": birth(without("no_earlier_key")),
		"version 1":              birth(set("version", 1)),
		"another record":         encode(t, applyDoc(), set("for_software", true)),
	} {
		if _, err := files.ReadRecord(b); err == nil {
			t.Errorf("%s: the record was taken", name)
		}
	}
	if (&files.Record{ForSoftware: true}).LowestVersion() != 2 {
		t.Error("a record with for_software is not of version 2")
	}
}

// The root.json of the published key says for_software beside no_earlier_key, and that of its standby beside the key
// that certified it, which is the published one.
func TestTheRootFileOfAKeyForSoftware(t *testing.T) {
	published := func() *files.RootJSON {
		r := bornValue()
		r.VouchedBy, r.Vouches, r.NoEarlierKey, r.ForSoftware = "", nil, true, true
		r.Version = r.LowestVersion()
		return r
	}
	standby := func() *files.RootJSON {
		r := bornValue()
		r.ForSoftware = true
		r.Version = r.LowestVersion()
		return r
	}
	for name, r := range map[string]*files.RootJSON{"published": published(), "standby": standby()} {
		b, err := r.Canonical()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(string(b), `"for_software":true`) || !strings.Contains(string(b), `"version":2`) {
			t.Errorf("%s does not say it: %s", name, b)
		}
		if back, err := files.ReadRootJSON(b); err != nil || !back.ForSoftware {
			t.Errorf("%s: read back %v", name, err)
		}
		for what, text := range map[string]string{
			"false":     strings.Replace(string(b), `"for_software":true`, `"for_software":false`, 1),
			"version 1": strings.Replace(string(b), `"version":2`, `"version":1`, 1),
		} {
			if _, err := files.ReadRootJSON([]byte(text)); err == nil {
				t.Errorf("%s, %s: the file was read", name, what)
			}
		}
	}
	neither := bornValue()
	neither.VouchedBy, neither.Vouches, neither.ForSoftware = "", nil, true
	neither.Version = neither.LowestVersion()
	if _, err := neither.Canonical(); err == nil || !strings.Contains(err.Error(), "for_software") {
		t.Errorf("for_software with no key that certified it and no no_earlier_key: %v", err)
	}
}
