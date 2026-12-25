package ceremony

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

func mkRoot(t *testing.T, more string) *wanted.Root {
	t.Helper()
	r, err := wanted.ParseRoot("openpgp", []byte("version: 1\nkind: openpgp\n"+more+"keys:\n  - {label: A, role: adopted, fingerprint: \""+strings.Repeat("a", 40)+"\", valid_until: \"2029-11-26\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEncryptionKeyIsDueAgainstTheKeysOfTheHistory(t *testing.T) {
	k := func(gen int64, ceremony string) *personalstate.EncryptionKey {
		return &personalstate.EncryptionKey{Generation: gen, Ceremony: ceremony}
	}
	two, three := "encryption: true\nencryption_generation: 2\n", "encryption: true\nencryption_generation: 3\n"
	for name, c := range map[string]struct {
		root     string
		keys     personalstate.Encryption
		due      int64 // 0: not due
		finishes string
		lower    bool
	}{
		"not asked for":            {root: "encryption: false\n", keys: personalstate.Encryption{Current: k(1, "a")}},
		"no key":                   {root: "encryption: true\n", due: 1},
		"made":                     {root: two, keys: personalstate.Encryption{Current: k(2, "a")}},
		"a higher generation":      {root: three, keys: personalstate.Encryption{Current: k(2, "a")}, due: 3},
		"a candidate":              {root: two, keys: personalstate.Encryption{Current: k(1, "a"), Candidates: []*personalstate.EncryptionKey{k(2, "b")}}, due: 2, finishes: "b"},
		"two candidates":           {root: two, keys: personalstate.Encryption{Candidates: []*personalstate.EncryptionKey{k(2, "b"), k(2, "c")}}, due: 2, finishes: "c"},
		"a candidate of an older":  {root: three, keys: personalstate.Encryption{Candidates: []*personalstate.EncryptionKey{k(2, "b")}}, due: 3},
		"below the current":        {root: "encryption: true\n", keys: personalstate.Encryption{Current: k(2, "a")}, lower: true},
		"below a replaced one":     {root: two, keys: personalstate.Encryption{Current: k(2, "a"), Replaced: []*personalstate.EncryptionKey{k(3, "b")}}, lower: true},
		"below a candidate":        {root: two, keys: personalstate.Encryption{Candidates: []*personalstate.EncryptionKey{k(2, "b"), k(3, "c")}}, lower: true},
		"equal to the current one": {root: "encryption: true\n", keys: personalstate.Encryption{Current: k(1, "a")}},
	} {
		due, err := encryptionDue(mkRoot(t, c.root), c.keys)
		var bad *wanted.Error
		switch {
		case c.lower:
			if due != nil || !errors.As(err, &bad) || bad.Path != "want/roots/openpgp.yaml" || !strings.Contains(bad.Msg, "encryption_generation") {
				t.Errorf("%s: %+v, %v, want a fault of the root file", name, due, err)
			}
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case c.due == 0:
			if due != nil {
				t.Errorf("%s: due %+v", name, due)
			}
		case due == nil || due.generation != c.due:
			t.Errorf("%s: %+v, want generation %d", name, due, c.due)
		case c.finishes == "" && due.finishes != nil || c.finishes != "" && (due.finishes == nil || due.finishes.Ceremony != c.finishes):
			t.Errorf("%s: finishes %+v, want %q", name, due.finishes, c.finishes)
		}
	}
}

func TestEncryptionKeyIsNotMadeWhenTheHistoryIsFull(t *testing.T) {
	root := mkRoot(t, "encryption: true\n")
	found := func(held int) *Found {
		return &Found{Root: root, Facts: &personalstate.Facts{Encryption: personalstate.Encryption{Held: held}}}
	}
	f := found(personalstate.MaxEncryptionKeys)
	err := planMakeEncryption(f, &dueEncryption{generation: 1})
	var no *RefusedError
	if !errors.As(err, &no) || no.Reasons[0] != ReasonEncryptionKeysFull || f.MakesEncryptionKey() || len(f.Applies) != 0 {
		t.Errorf("full: %v, applies %v", err, f.Applies)
	}
	// finishing a candidate adds no key
	if f := found(personalstate.MaxEncryptionKeys); planMakeEncryption(f, &dueEncryption{generation: 1, finishes: &personalstate.EncryptionKey{}}) != nil || !f.MakesEncryptionKey() {
		t.Error("a candidate is not finished in a full history")
	}
	if f := found(personalstate.MaxEncryptionKeys - 1); planMakeEncryption(f, &dueEncryption{generation: 1}) != nil || !f.MakesEncryptionKey() {
		t.Error("the last key is not made")
	}
}
