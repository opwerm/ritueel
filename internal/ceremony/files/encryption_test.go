package files_test

import (
	"fmt"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func fpr(c byte) string { return strings.Repeat(string(c), 40) }

func backupRef(key, c byte) map[string]any {
	return ref(files.EncryptionKeyPath(fpr(key), dg(c)), c)
}

func makeChange() []any {
	return []any{map[string]any{"change": "make-encryption-key", "object": "openpgp/encryption"}}
}

func loadChange() []any {
	return []any{map[string]any{"change": "load-encryption-key", "object": "cards/daily"}}
}

func binding() map[string]any {
	return map[string]any{"n": 1, "kind": "subkey-binding", "derived": true}
}

func makePlanDoc() map[string]any {
	return map[string]any{
		"version": 1, "ceremony": "20261114T100000Z-apply", "command": "apply", "applies": makeChange(),
		"root":          map[string]any{"label": "A", "openpgp": fpr('a')},
		"base_sequence": 1, "trust_sequence": 2,
		"signatures": []any{binding()},
		"encryption_key": map[string]any{
			"label": "A", "fingerprint": fpr('a'), "certificate_sha256": dg('c'), "generation": 1,
			"algorithm": "ECDH Curve25519", "kdf": "SHA-256 AES-128",
			"created": "2026-11-14T10:00:00Z", "ends": "2027-12-14T10:00:00Z",
			"writes": []any{"trust/2-*/a.asc", "trust/2-*/a.pgp"},
		},
	}
}

func loadKey(key byte) map[string]any {
	return map[string]any{"fingerprint": fpr(key), "generation": 1, "sealed": backupRef(key, key)}
}

func withGeneration(key map[string]any, generation int) map[string]any {
	key["generation"] = generation
	return key
}

// manyLoadKeys are n keys, each another one.
func manyLoadKeys(n int) []any {
	var out []any
	for i := range n {
		fingerprint, digest := fmt.Sprintf("%040x", i+1), dg('e')
		out = append(out, map[string]any{
			"fingerprint": fingerprint, "generation": 1, "sealed": ref(files.EncryptionKeyPath(fingerprint, digest), 'e'),
		})
	}
	return out
}

func loadPlanDoc() map[string]any {
	return map[string]any{
		"version": 1, "ceremony": "20261114T100000Z-apply", "command": "apply", "applies": loadChange(),
		"card_load": map[string]any{"card": "daily", "serial": "123", "generation": 1, "touch": "on", "key": loadKey('b')},
	}
}

func makeRecordDoc() map[string]any {
	m := applyDoc()
	m["applied"] = makeChange()
	m["root"] = map[string]any{"label": "A", "openpgp": fpr('a')}
	m["trust_sequence"] = 2
	m["artifacts"] = []any{backupRef('b', 'd')}
	return m
}

func loadRecordDoc() map[string]any {
	m := applyDoc()
	m["applied"] = loadChange()
	m["artifacts"] = []any{}
	return m
}

// without the root and the sequence that applyDoc has, when it has them.
func bareLoadRecord(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	m := loadRecordDoc()
	for _, name := range []string{"root", "root_reason", "trust_sequence", "births_sha256", "signatures_sha256", "signatures", "requests", "revocations"} {
		delete(m, name)
	}
	return encode(t, m, edit)
}

func bareMakeRecord(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	m := makeRecordDoc()
	for _, name := range []string{"root_reason", "requests", "revocations"} {
		delete(m, name)
	}
	return encode(t, m, edit)
}

func readBack(t *testing.T, name string, data []byte) {
	t.Helper()
	p, err := files.ReadPlan(data)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	b, err := p.Canonical()
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if _, err := files.ReadPlan(b); err != nil {
		t.Errorf("%s: the written plan is refused: %v\n%s", name, err, b)
	}
}

func TestThePlanOfAMakeIsReadAndWritten(t *testing.T) {
	self := map[string]any{"n": 1, "kind": "primary-self-signature", "tbs_sha256": dg('e')}
	for name, edit := range map[string]func(map[string]any){
		"a new key":       nil,
		"a finishing run": setIn("encryption_key", "finishes", backupRef('b', 'd')),
		"an extension": func(m map[string]any) {
			setIn("encryption_key", "extension", map[string]any{"end": "2028-01-01T00:00:00Z"})(m)
			set("signatures", []any{self, binding()})(m)
		},
	} {
		readBack(t, name, encode(t, makePlanDoc(), edit))
	}
}

func TestThePlanOfAMakeRefuses(t *testing.T) {
	cases := map[string]func(map[string]any){
		"births": set("births", []any{}), "touches": set("touches", 0), "requests": set("requests", []any{}),
		"adoption": set("adoption", map[string]any{}), "bindings": set("bindings", map[string]any{}),
		"card_setup": set("card_setup", setupPlanDoc()["card_setup"]), "card_load": set("card_load", loadPlanDoc()["card_load"]),
		"no encryption_key": without("encryption_key"), "no applies": without("applies"), "a load": set("applies", loadChange()),
		"two changes":       set("applies", []any{makeChange()[0], loadChange()[0]}),
		"not an encryption": set("applies", []any{map[string]any{"change": "make-encryption-key", "object": "openpgp/A"}}),
		"no root":           without("root"), "no trust_sequence": without("trust_sequence"), "no base_sequence": without("base_sequence"),
		"a sequence that does not rise": set("trust_sequence", 1),
		"another label":                 setIn("encryption_key", "label", "B"),
		"another primary":               setIn("encryption_key", "fingerprint", fpr('b')),
		"no certificate":                setIn("encryption_key", "certificate_sha256", ""),
		"generation 0":                  setIn("encryption_key", "generation", 0),
		"generation too big":            setIn("encryption_key", "generation", files.MaxGeneration+1),
		"another algorithm":             setIn("encryption_key", "algorithm", "ECDH P-384"),
		"another kdf":                   setIn("encryption_key", "kdf", "SHA-512 AES-256"),
		"no created":                    setIn("encryption_key", "created", ""),
		"ends is not a time":            setIn("encryption_key", "ends", "never"),
		"ends before created":           setIn("encryption_key", "ends", "2026-11-14T10:00:00Z"),
		"no writes":                     setIn("encryption_key", "writes", []any{}),
		"a write twice":                 setIn("encryption_key", "writes", []any{"a", "a"}),
		"an empty write":                setIn("encryption_key", "writes", []any{""}),
		"too many writes":               setIn("encryption_key", "writes", []any{"1", "2", "3", "4", "5", "6", "7", "8", "9"}),
		"an unknown member":             setIn("encryption_key", "secret", "x"),
		"finishes unfit":                setIn("encryption_key", "finishes", ref(files.EncryptionKeyPath(fpr('b'), dg('a')), 'd')),
		"finishes a card file":          setIn("encryption_key", "finishes", sealedRef("daily", 'a')),
		"no signatures":                 set("signatures", []any{}),
		"two bindings":                  set("signatures", []any{binding(), binding()}),

		"an extension with no self-signature": setIn("encryption_key", "extension", map[string]any{}),
		"not derived":                         set("signatures", []any{map[string]any{"kind": "subkey-binding"}}),
		"with tbs_sha256":                     set("signatures", []any{map[string]any{"kind": "subkey-binding", "derived": true, "tbs_sha256": dg('a')}}),
		"another kind":                        set("signatures", []any{map[string]any{"kind": "subkey-back-signature", "derived": true}}),
	}
	for name, edit := range cases {
		if _, err := files.ReadPlan(encode(t, makePlanDoc(), edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	many := []any{}
	for range files.MaxMakeSignatures {
		many = append(many, map[string]any{"kind": "primary-self-signature"})
	}
	edit := func(m map[string]any) {
		setIn("encryption_key", "extension", map[string]any{})(m)
		set("signatures", append(many, binding()))(m)
	}
	if _, err := files.ReadPlan(encode(t, makePlanDoc(), edit)); err == nil {
		t.Error("more signatures than the limit are accepted")
	}
}

func TestThePlanOfALoad(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"a load":       nil,
		"cached":       setIn("card_load", "touch", "cached"),
		"over another": setIn("card_load", "replaces", []any{loadKey('a')}),
		"over two":     setIn("card_load", "replaces", []any{loadKey('c'), loadKey('a')}),
	} {
		readBack(t, name, encode(t, loadPlanDoc(), edit))
	}
	p, err := files.ReadPlan(encode(t, loadPlanDoc(), nil))
	if err != nil || p.TrustSequence != nil || p.Root != nil {
		t.Fatalf("%v %+v", err, p)
	}
	inKey := func(member string, v any) func(map[string]any) {
		return func(m map[string]any) { m["card_load"].(map[string]any)["key"].(map[string]any)[member] = v }
	}
	cases := map[string]func(map[string]any){
		"trust_sequence": set("trust_sequence", 1), "trust_sequence 0": set("trust_sequence", 0), "base_sequence": set("base_sequence", 1),
		"root": set("root", map[string]any{"label": "A"}), "root_reason": set("root_reason", "x"), "signatures": set("signatures", []any{}),
		"births": set("births", []any{}), "touches": set("touches", 0), "requests": set("requests", []any{}),
		"adoption": set("adoption", map[string]any{}), "bindings": set("bindings", map[string]any{}),
		"card_setup": set("card_setup", setupPlanDoc()["card_setup"]), "encryption_key": set("encryption_key", makePlanDoc()["encryption_key"]),
		"no card_load": without("card_load"), "no applies": without("applies"),
		"another card": set("applies", []any{map[string]any{"change": "load-encryption-key", "object": "cards/other"}}),
		"two changes":  set("applies", []any{loadChange()[0], loadChange()[0]}),
		"a bad serial": setIn("card_load", "serial", "12a"), "generation 0": setIn("card_load", "generation", 0),
		"generation too big": setIn("card_load", "generation", files.MaxGeneration+1),
		"touch off":          setIn("card_load", "touch", "off"), "touch fixed": setIn("card_load", "touch", "fixed"), "no touch": setIn("card_load", "touch", ""),
		"no key":                      func(m map[string]any) { delete(m["card_load"].(map[string]any), "key") },
		"a short fingerprint":         inKey("fingerprint", "ab"),
		"another fingerprint":         inKey("fingerprint", fpr('c')),
		"a key generation 0":          inKey("generation", 0),
		"a key generation too big":    inKey("generation", files.MaxGeneration+1),
		"no key generation":           func(m map[string]any) { delete(m["card_load"].(map[string]any)["key"].(map[string]any), "generation") },
		"an unfit backup":             inKey("sealed", ref(files.EncryptionKeyPath(fpr('b'), dg('a')), 'b')),
		"an unknown member":           setIn("card_load", "pin", "x"),
		"replaces itself":             setIn("card_load", "replaces", []any{loadKey('b')}),
		"replaces one twice":          setIn("card_load", "replaces", []any{loadKey('a'), loadKey('a')}),
		"replaces empty":              setIn("card_load", "replaces", []any{}),
		"replaces one, not a list":    setIn("card_load", "replaces", loadKey('a')),
		"replaces too many":           setIn("card_load", "replaces", manyLoadKeys(files.MaxReplacedKeys+1)),
		"replaces a newer generation": setIn("card_load", "replaces", []any{withGeneration(loadKey('a'), 9)}),
		"replaces out of order": func(m map[string]any) {
			inKey("generation", 3)(m)
			setIn("card_load", "replaces", []any{loadKey('c'), withGeneration(loadKey('a'), 2)})(m)
		},
		"replaces with no generation": setIn("card_load", "replaces", []any{map[string]any{"fingerprint": fpr('a'), "sealed": backupRef('a', 'a')}}),
	}
	for name, edit := range cases {
		if _, err := files.ReadPlan(encode(t, loadPlanDoc(), edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheRecordsOfTheEncryptionKey(t *testing.T) {
	r, err := files.ReadRecord(bareMakeRecord(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.LoadCard(); !r.MakesEncryptionKey() || ok {
		t.Error("a make is not read as one")
	}
	r, err = files.ReadRecord(bareLoadRecord(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := r.LoadCard(); !ok || name != "daily" || r.MakesEncryptionKey() {
		t.Errorf("LoadCard = %q, %v", name, ok)
	}
	for name, edit := range map[string]func(map[string]any){
		"no root": without("root"), "no trust_sequence": without("trust_sequence"), "root_reason": set("root_reason", "x"),
		"requests": set("requests", []any{}), "revocations": set("revocations", []any{}),
		"two changes":     set("applied", []any{makeChange()[0], loadChange()[0]}),
		"not the object":  set("applied", []any{map[string]any{"change": "make-encryption-key", "object": "openpgp"}}),
		"an extra member": set("applied", []any{map[string]any{"change": "make-encryption-key", "object": "openpgp/encryption", "x": 1}}),
	} {
		if _, err := files.ReadRecord(bareMakeRecord(t, edit)); err == nil {
			t.Errorf("make, %s: accepted", name)
		}
	}
	for name, edit := range map[string]func(map[string]any){
		"an artifact": set("artifacts", []any{backupRef('b', 'd')}),
		"root":        set("root", map[string]any{"label": "A"}), "root_reason": set("root_reason", "x"),
		"trust_sequence": set("trust_sequence", 1), "signatures": set("signatures", []any{}), "requests": set("requests", []any{}),
		"revocations": set("revocations", []any{}), "births_sha256": set("births_sha256", dg('b')), "signatures_sha256": set("signatures_sha256", dg('b')),
		"two changes": set("applied", []any{loadChange()[0], loadChange()[0]}),
		"not a card":  set("applied", []any{map[string]any{"change": "load-encryption-key", "object": "daily"}}),
	} {
		if _, err := files.ReadRecord(bareLoadRecord(t, edit)); err == nil {
			t.Errorf("load, %s: accepted", name)
		}
	}
}

func TestTheAttemptsOfTheEncryptionKey(t *testing.T) {
	p := &files.Plan{Root: &files.PlanRoot{Label: "A"}}
	if files.CheckMakeAttempt(&files.Attempt{Root: "A"}, p) != nil {
		t.Error("the attempt of a make names the root of its plan")
	}
	for _, c := range []struct {
		a *files.Attempt
		p *files.Plan
	}{{&files.Attempt{}, p}, {&files.Attempt{Root: "B"}, p}, {&files.Attempt{Root: "A"}, &files.Plan{}}} {
		if files.CheckMakeAttempt(c.a, c.p) == nil {
			t.Errorf("%+v is accepted", c.a)
		}
	}
	if files.CheckLoadAttempt(&files.Attempt{}) != nil || files.CheckLoadAttempt(&files.Attempt{Root: "A"}) == nil {
		t.Error("an attempt of a load names no root")
	}
}

func TestEncryptionKeyPaths(t *testing.T) {
	path := files.EncryptionKeyPath(fpr('b'), dg('a'))
	if path != "sealed/encryption/"+fpr('b')+"-aaaaaaaa.age" {
		t.Fatal(path)
	}
	if f, eight, ok := files.ParseEncryptionKeyPath(path); !ok || f != fpr('b') || eight != "aaaaaaaa" {
		t.Errorf("%q %q %v", f, eight, ok)
	}
	if !files.EncryptionKeyFits(files.FileRef{Path: path, SHA256: dg('a')}) || files.EncryptionKeyFits(files.FileRef{Path: path, SHA256: dg('b')}) {
		t.Error("a backup fits its digest and no other")
	}
	if files.EncryptionKeyPath("ab", dg('a')) != "" || files.EncryptionKeyPath(fpr('b'), "aa") != "" {
		t.Error("a path of a short fingerprint or digest")
	}
	for _, p := range []string{
		"", "sealed/encryption/" + fpr('b') + ".age", "sealed/encryption/" + fpr('b') + "-aaaaaaa.age",
		"sealed/encryption/" + strings.ToUpper(fpr('b')) + "-aaaaaaaa.age", "sealed/encryption/" + fpr('b') + "-aaaaaaaa",
		"sealed/cards/" + fpr('b') + "-aaaaaaaa.age", "sealed/encryption/d/" + fpr('b') + "-aaaaaaaa.age",
		"sealed/encryption/" + fpr('b') + "-aaaaaaaa-aaaaaaaa.age",
	} {
		if _, _, ok := files.ParseEncryptionKeyPath(p); ok {
			t.Errorf("%q is read", p)
		}
	}
}
