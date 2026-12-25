package files_test

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// A plan and a record have one of two forms: a root and no signature that names its key by a label, or no root
// and a label as the key of every signature.

// sig is one signature of a list; key is left out when it is "".
func sig(key string) any {
	m := map[string]any{"n": 1, "kind": "openpgp-vouch"}
	if key != "" {
		m["key"] = key
	}
	return m
}

func TestThePlanAndTheRecordHaveOneFormOfSigner(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	root := map[string]any{"label": "A"}
	cases := map[string]struct {
		root  any
		sigs  []any
		on    bool
		at    string // the member at fault, "" when the file is read
		words string
	}{
		"a root and no key":                 {root: root, sigs: []any{sig(""), sig("")}},
		"a root and a fingerprint":          {root: root, sigs: []any{sig(fp), sig("")}},
		"a root and a pin":                  {root: root, sigs: []any{sig(dg('a'))}},
		"no root and no signature":          {},
		"no root and an empty list":         {sigs: []any{}},
		"no root and a label on each":       {sigs: []any{sig("A"), sig("B")}, on: true},
		"the switch off":                    {sigs: []any{sig("A"), sig("B")}, at: "signatures[0].key", words: "not written by this version"},
		"the switch off, a root and labels": {root: root, sigs: []any{sig(""), sig("B")}, at: "signatures[1].key", words: "not written by this version"},
		"a root and a label":                {root: root, sigs: []any{sig(""), sig("B")}, on: true, at: "signatures[1].key", words: "one of the two"},
		"no root and no key":                {sigs: []any{sig("")}, at: "signatures[0].key", words: "has no root"},
		"no root and no key, switch on":     {sigs: []any{sig("")}, on: true, at: "signatures[0].key", words: "has no root"},
		"no root and a key on one only":     {sigs: []any{sig("A"), sig("")}, on: true, at: "signatures[1].key", words: "has no root"},
		"no root and a fingerprint":         {sigs: []any{sig(fp)}, on: true, at: "signatures[0].key", words: "has no root"},
		"no root and two letters":           {sigs: []any{sig("AB")}, on: true, at: "signatures[0].key", words: "has no root"},
		"no root and a small letter":        {sigs: []any{sig("a")}, on: true, at: "signatures[0].key", words: "has no root"},
		"no root and a number as the key":   {sigs: []any{map[string]any{"key": 1}}, on: true, at: "signatures[0].key", words: "has no root"},
		"a signature that is no object":     {sigs: []any{"A"}, on: true, at: "signatures[0].key", words: "has no root"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.on {
				files.BornCardKeysForTest(t)
			}
			edit := func(m map[string]any) {
				delete(m, "root")
				if c.root != nil {
					m["root"] = c.root
				}
				if c.sigs != nil {
					m["signatures"] = c.sigs
				}
			}
			_, perr := files.ReadPlan(encode(t, planDoc(), edit))
			_, rerr := files.ReadRecord(encode(t, applyDoc(), edit))
			for what, err := range map[string]error{"plan": perr, "ceremony record": rerr} {
				if c.at == "" {
					if err != nil {
						t.Errorf("%s: %v", what, err)
					}
					continue
				}
				var fe *files.FormatError
				if !errors.As(err, &fe) || fe.Member != c.at || fe.What != what || !strings.Contains(fe.Reason, c.words) {
					t.Errorf("%s: err = %v, want %s with %q", what, err, c.at, c.words)
				}
			}
		})
	}
}

func TestAClosingRecordHasNoSignatures(t *testing.T) {
	for name, sigs := range map[string][]any{"one": {sig("")}, "an empty list": {}} {
		_, err := files.ReadRecord(encode(t, closeDoc(), set("signatures", sigs)))
		var fe *files.FormatError
		if !errors.As(err, &fe) || fe.Member != "signatures" {
			t.Errorf("%s: err = %v, want a fault of signatures", name, err)
		}
	}
}

func TestSignerLabelReadsALabelOnly(t *testing.T) {
	if l, ok := files.SignerLabel(sig("B")); !ok || l != "B" {
		t.Errorf("B: %q, %v", l, ok)
	}
	for _, e := range []any{sig(""), sig("BB"), sig(dg('a')), "B", nil} {
		if l, ok := files.SignerLabel(e); ok || l != "" {
			t.Errorf("%v: %q, %v", e, l, ok)
		}
	}
}
