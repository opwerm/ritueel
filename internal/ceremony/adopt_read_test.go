package ceremony_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The reader of a saved plan of an adoption reads it strictly: a member that this version does not make, a member of
// the wrong form, or anything that the shape of an adoption does not allow is refused, and a plan that is read is
// written again to the same bytes.

// aoRichPlan is a plan with every kind of thing in it: a kept user ID with the primary mark, one that is
// kept and weak, a retired one, an added one, and a delegation and the encryption left out.
func aoRichPlan(t testing.TB) *ceremony.PlanOut {
	t.Helper()
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	weak := exporttest.Identity{Name: "Weak One", Email: "weak@example.org", Weak: true}
	old := exporttest.Identity{Name: "Old Name", Email: "old@example.org"}
	k := exporttest.Make(t, aoSpec(person, weak, old))
	files := aoWithUsers(k.Fingerprint, "  - {name: Newer Name, address: newer@example.org}\n  - {name: Old Name, address: old@example.org, retire: true}\n")
	files["want/roots/openpgp.yaml"] = strings.Replace(files["want/roots/openpgp.yaml"], "encryption: false", "encryption: true", 1)
	files["want/cards/day-ana.yaml"] = pnCard
	files["want/delegations/daily.yaml"] = pnSign
	return aoPlan(t, files, k.File)
}

// aoEncode writes a generic value in the canonical form, which for these values is json.Marshal's with no escape
// of the characters that HTML cares about.
func aoEncode(t testing.TB, m any) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// aoPlainEdit sets the text of a user ID of a plan and the digest that goes with it.
func aoPlainEdit(u map[string]any, text string) {
	u["text"] = text
	u["sha256"] = ceremonyDigest(text)
}

// aoEscapeEdit puts an escaped user ID in the place of the text of a user ID of a plan, with the digest of the bytes
// that the user ID really has.
func aoEscapeEdit(u map[string]any, escaped, bytes string) {
	delete(u, "text")
	u["escaped"] = escaped
	u["sha256"] = ceremonyDigest(bytes)
}

func aoObject(m map[string]any, key string) map[string]any { return m[key].(map[string]any) }

func aoSigs(m map[string]any) []any { return m["signatures"].([]any) }

func TestThePlanOfAnAdoptionRoundTripsAndEveryMemberIsRead(t *testing.T) {
	p := aoRichPlan(t)
	m := pfDecode(t, p.JSON)
	if got := aoEncode(t, m); !bytes.Equal(got, p.JSON) {
		t.Fatalf("the test encoder does not write the canonical form:\n%s\n%s", got, p.JSON)
	}
	again, err := ceremony.ReadPlanOut(aoEncode(t, m))
	if err != nil || !bytes.Equal(again.JSON, p.JSON) || again.SHA256 != p.SHA256 {
		t.Fatalf("ReadPlanOut: %v", err)
	}
	for _, k := range []string{"adoption", "signatures", "applies", "leaves_out", "root", "wanted", "ritueel"} {
		if _, ok := m[k]; !ok {
			t.Errorf("the plan has no member %q", k)
		}
	}
	for _, k := range []string{"births", "touches", "inputs", "requests", "base_sequence", "last_record_sha256"} {
		if _, ok := m[k]; ok {
			t.Errorf("the plan has the member %q", k)
		}
	}
	// Every member of the adoption is one that the page of the plan names, and nothing of the export is in it but its digest.
	a := aoObject(m, "adoption")
	for _, k := range []string{"label", "fingerprint", "created", "algorithm", "secret_protected", "export_sha256", "certificate_sha256", "valid_until", "end_before", "end_sources_agree", "direct_key", "reasons", "writes", "user_ids", "subkeys", "counts"} {
		if _, ok := a[k]; !ok {
			t.Errorf("the adoption has no member %q", k)
		}
	}
}

func TestThePlanOfAnAdoptionIsRefusedWhenItsMembersAreNotWhatAnAdoptionHas(t *testing.T) {
	user := func(m map[string]any, i int) map[string]any {
		return aoObject(m, "adoption")["user_ids"].([]any)[i].(map[string]any)
	}
	sig := func(m map[string]any, i int) map[string]any { return aoSigs(m)[i].(map[string]any) }
	// The rich plan has the user IDs: 1 Old (retire), 2 Quokka (keep, primary), 3 Weak (keep, weak), 4 Newer (add).
	cases := map[string]func(m map[string]any){
		"a member of the plan that is not known":     func(m map[string]any) { m["extra"] = "x" },
		"a member of the adoption that is not known": func(m map[string]any) { aoObject(m, "adoption")["export_path"] = "/x" },
		"a member of a user ID that is not known":    func(m map[string]any) { user(m, 0)["note"] = "x" },
		"a member of a signature that is not known":  func(m map[string]any) { sig(m, 0)["extra"] = 1 },
		"a member of a content that is not known":    func(m map[string]any) { sig(m, 0)["content"].(map[string]any)["x"] = 1 },
		"a birth":                                  func(m map[string]any) { m["births"] = []any{} },
		"a trust sequence that is not 1":           func(m map[string]any) { m["trust_sequence"] = json.Number("2") },
		"a command that is not apply":              func(m map[string]any) { m["command"] = "close" },
		"a made_at that is not the ceremony time":  func(m map[string]any) { m["made_at"] = "2026-11-26T11:59:59Z" },
		"a ceremony that is not named by its time": func(m map[string]any) { m["ceremony"] = "20261126T120001Z-apply" },
		"a change that is not adopt": func(m map[string]any) {
			m["applies"] = []any{map[string]any{"change": "create", "object": "openpgp/A"}}
		},
		"an object of another label":      func(m map[string]any) { m["applies"] = []any{map[string]any{"change": "adopt", "object": "openpgp/B"}} },
		"two changes":                     func(m map[string]any) { m["applies"] = append(m["applies"].([]any), m["applies"].([]any)[0]) },
		"a root with another fingerprint": func(m map[string]any) { aoObject(m, "root")["openpgp"] = strings.Repeat("1", 40) },
		"a root that is not copyable":     func(m map[string]any) { delete(aoObject(m, "root"), "copyable") },
		"wanted files out of order":       func(m map[string]any) { w := m["wanted"].([]any); w[0], w[1] = w[1], w[0] },
		"a wanted file that is not used":  func(m map[string]any) { m["wanted"] = m["wanted"].([]any)[:2] },
		"a label that is not a capital":   func(m map[string]any) { aoObject(m, "adoption")["label"] = "a" },
		"a fingerprint in capitals": func(m map[string]any) {
			a := aoObject(m, "adoption")
			a["fingerprint"] = strings.ToUpper(a["fingerprint"].(string))
		},
		"an export digest that is short":   func(m map[string]any) { aoObject(m, "adoption")["export_sha256"] = "abcd" },
		"an end that is not midnight":      func(m map[string]any) { aoObject(m, "adoption")["valid_until"] = "2029-11-26T01:00:00Z" },
		"an end more than 36 months away":  func(m map[string]any) { aoObject(m, "adoption")["valid_until"] = "2029-11-27T00:00:00Z" },
		"an end before the ceremony":       func(m map[string]any) { aoObject(m, "adoption")["valid_until"] = "2026-11-26T00:00:00Z" },
		"an end before that is not a time": func(m map[string]any) { aoObject(m, "adoption")["end_before"] = "soon" },
		"reasons in the wrong order":       func(m map[string]any) { aoObject(m, "adoption")["reasons"] = []any{"superseded", "compromised"} },
		"a reason twice": func(m map[string]any) {
			aoObject(m, "adoption")["reasons"] = []any{"compromised", "superseded", "retired", "retired"}
		},
		"a reason that is not one": func(m map[string]any) {
			aoObject(m, "adoption")["reasons"] = []any{"compromised", "superseded", "lost"}
		},
		"a list of files to write that is another": func(m map[string]any) {
			w := aoObject(m, "adoption")["writes"].([]any)
			aoObject(m, "adoption")["writes"] = w[1:]
		},
		"a user ID with text and escape":   func(m map[string]any) { user(m, 0)["escaped"] = `a\x20bë` },
		"a user ID with neither":           func(m map[string]any) { delete(user(m, 0), "text") },
		"a text that is not the digest":    func(m map[string]any) { user(m, 0)["text"] = "Other <o@example.org>" },
		"a text with a double quote":       func(m map[string]any) { aoPlainEdit(user(m, 1), `Quo"te <q@example.org>`) },
		"a text with a backslash":          func(m map[string]any) { aoPlainEdit(user(m, 1), `Back\slash <b@example.org>`) },
		"a text with a space at the end":   func(m map[string]any) { aoPlainEdit(user(m, 1), "Trailing ") },
		"a text with a space at the start": func(m map[string]any) { aoPlainEdit(user(m, 1), " Leading <l@example.org>") },
		"a text with two spaces in a row":  func(m map[string]any) { aoPlainEdit(user(m, 1), "Two  Spaces <t@example.org>") },
		"an escape of a text that is plain": func(m map[string]any) {
			u := user(m, 0)
			delete(u, "text")
			u["escaped"] = "Old Name <old@example.org>"
		},
		"a kept user ID with no end":                func(m map[string]any) { delete(user(m, 1), "end") },
		"an added user ID with an end":              func(m map[string]any) { user(m, 3)["end"] = "never" },
		"an end that is not a time":                 func(m map[string]any) { user(m, 1)["end"] = "soon" },
		"an added user ID that was primary":         func(m map[string]any) { user(m, 3)["was_primary"] = true },
		"an end before that is not the earliest":    func(m map[string]any) { aoObject(m, "adoption")["end_before"] = "2027-01-01T00:00:00Z" },
		"sources that agree and are said not to":    func(m map[string]any) { aoObject(m, "adoption")["end_sources_agree"] = false },
		"a direct end with no direct-key signature": func(m map[string]any) { aoObject(m, "adoption")["direct_end"] = "never" },
		"an escape with no escape in it":            func(m map[string]any) { u := user(m, 0); delete(u, "text"); u["escaped"] = "plain" },
		"an action that is not one":                 func(m map[string]any) { user(m, 0)["action"] = "drop" },
		"a retired user ID that is not named":       func(m map[string]any) { delete(user(m, 0), "named") },
		"a retired user ID that is the primary":     func(m map[string]any) { user(m, 0)["primary"] = true },
		"two primary user IDs":                      func(m map[string]any) { user(m, 2)["primary"] = true },
		"no primary user ID":                        func(m map[string]any) { delete(user(m, 1), "primary") },
		"an added user ID that is not last":         func(m map[string]any) { u := aoObject(m, "adoption")["user_ids"].([]any); u[0], u[3] = u[3], u[0] },
		"an added user ID that is weak":             func(m map[string]any) { user(m, 3)["weak"] = true },
		"a user ID listed twice":                    func(m map[string]any) { user(m, 2)["sha256"] = user(m, 1)["sha256"] },
		"a subkey with a form that is not one": func(m map[string]any) {
			aoObject(m, "adoption")["subkeys"].([]any)[0].(map[string]any)["form"] = "secret"
		},
		"a count that is negative": func(m map[string]any) {
			aoObject(aoObject(m, "adoption"), "counts")["uncounted_claims"] = json.Number("-1")
		},
		"signatures in the wrong order":                   func(m map[string]any) { s := aoSigs(m); s[0], s[1] = s[1], s[0] },
		"a signature missing":                             func(m map[string]any) { m["signatures"] = aoSigs(m)[1:] },
		"a signature of another subject":                  func(m map[string]any) { sig(m, 0)["subject"] = "A/user-id-3" },
		"a signature by another key":                      func(m map[string]any) { sig(m, 0)["key"] = strings.Repeat("2", 40) },
		"a signature of another type":                     func(m map[string]any) { sig(m, 0)["sig_type"] = json.Number("16") },
		"a digest of the bytes that is short":             func(m map[string]any) { sig(m, 0)["tbs_sha256"] = "ab" },
		"a self-signature with no content":                func(m map[string]any) { delete(sig(m, 0), "content") },
		"a revocation with a content":                     func(m map[string]any) { sig(m, len(aoSigs(m))-1)["content"] = map[string]any{"end": "x"} },
		"a content that sets another end":                 func(m map[string]any) { sig(m, 0)["content"].(map[string]any)["end"] = "2028-11-26T00:00:00Z" },
		"a primary mark on a user ID that is not primary": func(m map[string]any) { sig(m, 1)["content"].(map[string]any)["primary"] = true },
		"a weak source that is not weak":                  func(m map[string]any) { sig(m, 1)["content"].(map[string]any)["source_weak"] = false },
		"a new user ID with no template":                  func(m map[string]any) { sig(m, 2)["content"].(map[string]any)["template"] = json.Number("0") },
		"a template that is a new user ID":                func(m map[string]any) { sig(m, 2)["content"].(map[string]any)["template"] = json.Number("4") },
		"a template that is not a place":                  func(m map[string]any) { sig(m, 2)["content"].(map[string]any)["template"] = json.Number("9") },
		"a template on a user ID that is kept":            func(m map[string]any) { sig(m, 0)["content"].(map[string]any)["template"] = json.Number("2") },
		"key flags of two octets":                         func(m map[string]any) { sig(m, 0)["content"].(map[string]any)["key_flags"] = json.Number("256") },
		"a preference of a type that is not carried": func(m map[string]any) {
			sig(m, 0)["content"].(map[string]any)["prefs"] = []any{map[string]any{"type": json.Number("7"), "data": "01"}}
		},
		"preference data in capitals": func(m map[string]any) {
			sig(m, 0)["content"].(map[string]any)["prefs"] = []any{map[string]any{"type": json.Number("11"), "data": "0A"}}
		},
		"dropped types out of order": func(m map[string]any) {
			sig(m, 0)["content"].(map[string]any)["dropped"] = []any{json.Number("20"), json.Number("10")}
		},
		"a reason on a revocation that is not first": func(m map[string]any) { sig(m, len(aoSigs(m))-1)["reason"] = "retired" },
		"leaves out that is not in order":            func(m map[string]any) { l := m["leaves_out"].([]any); l[0], l[1] = l[1], l[0] },
		"leaves out with another reason":             func(m map[string]any) { m["leaves_out"].([]any)[0].(map[string]any)["reason"] = "later" },
		"leaves out of an object that is not known":  func(m map[string]any) { m["leaves_out"].([]any)[0].(map[string]any)["object"] = "cards/day-ana" },
	}
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			m := pfDecode(t, aoRichPlan(t).JSON)
			cases[name](m)
			p, err := ceremony.ReadPlanOut(aoEncode(t, m))
			if err == nil {
				t.Fatalf("a plan that is not the plan of an adoption was read: %s", p.SHA256)
			}
			if !pfPrintable(err.Error()) {
				t.Errorf("the refusal is not printable ASCII: %+q", err)
			}
		})
	}
}

func TestAPlanOfAnAdoptionThatIsNotCanonicalOrHasANullIsRefused(t *testing.T) {
	p := aoRichPlan(t)
	spaced := bytes.Replace(p.JSON, []byte(`"version":1`), []byte(`"version": 1`), 1)
	if _, err := ceremony.ReadPlanOut(spaced); err == nil {
		t.Error("a plan with white space was read")
	}
	m := pfDecode(t, p.JSON)
	aoObject(m, "adoption")["subkeys"] = nil
	if _, err := ceremony.ReadPlanOut(aoEncode(t, m)); err == nil {
		t.Error("a plan with a null was read")
	}
	// A plan of the first apply of a test root is not an adoption, and an adoption is not one of those.
	if _, err := ceremony.ReadPlanOut([]byte(pfGolden)); err != nil {
		t.Errorf("the golden plan of the first apply: %v", err)
	}
	m = pfDecode(t, []byte(pfGolden))
	m["adoption"] = pfDecode(t, p.JSON)["adoption"]
	if _, err := ceremony.ReadPlanOut(aoEncode(t, m)); err == nil {
		t.Error("a plan of a test root with the member adoption was read")
	}
}

// FuzzReadPlanOutOfAnAdoption: whatever the bytes are, the reader returns a plan or an error and never panics, and a
// plan that it returns is written again to the bytes that it was given.
func FuzzReadPlanOutOfAnAdoption(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"adoption":{}}`))
	f.Add([]byte(`{"adoption":{"label":"A"},"version":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ceremony.ReadPlanOut(b)
		if err == nil && (!bytes.Equal(p.JSON, b) || p.Words() == nil) {
			t.Fatalf("a plan was read that is not the bytes it was made from")
		}
	})
}

func TestAnEscapeThatIsTheWritersFormAndOfTheDigestOfItsBytesIsRead(t *testing.T) {
	m := pfDecode(t, aoRichPlan(t).JSON)
	aoEscapeEdit(aoObject(m, "adoption")["user_ids"].([]any)[0].(map[string]any), `Zo\u00eb\x20Name`, "Zo\u00eb Name")
	if _, err := ceremony.ReadPlanOut(aoEncode(t, m)); err != nil {
		t.Errorf("the escape of the writer: %v", err)
	}
}

func TestAnEscapeOfMoreThanTheMostBytesOfAUserIDIsRefusedByTheReader(t *testing.T) {
	long := "Zo\u00eb" + strings.Repeat("x", 2048)
	m := pfDecode(t, aoRichPlan(t).JSON)
	aoEscapeEdit(aoObject(m, "adoption")["user_ids"].([]any)[0].(map[string]any), `Zo\u00eb`+strings.Repeat("x", 2048), long)
	if _, err := ceremony.ReadPlanOut(aoEncode(t, m)); err == nil {
		t.Error("an escape of a user ID of more than 2048 bytes was read")
	}
}
