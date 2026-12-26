package ceremony_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the finding and the plan of the birth of main keys on two root cards. The names have MainKey.

// mkyNew is [rcNew] with two user IDs on each new key and both root cards adopted: the birth is due. It returns the sealed files of root-a and
// root-b.
func mkyNew(t *testing.T) (w *cgW, a, b files.FileRef) {
	t.Helper()
	return mkyNewWith(t, func(w *cgW, card, serial string, _ []byte) files.FileRef { return w.rcRecord(card, serial, 1, false) })
}

// mkyNewWith is [mkyNew] with the adoption of each card done by adopt, which gets the management key of the card in
// the tests of the run.
func mkyNewWith(t *testing.T, adopt func(w *cgW, card, serial string, key []byte) files.FileRef) (w *cgW, a, b files.FileRef) {
	t.Helper()
	history.SeveralMainKeysForTest(t)
	w = rcNew(t)
	for range 2 {
		w.mkyRoot("user_ids: [quokka@example.org]}", "user_ids: [quokka@example.org, newer@example.org]}")
	}
	a = adopt(w, "root-a", "101", mmkKeys[0])
	b = adopt(w, "root-b", "202", mmkKeys[1])
	w.now = w.now.Add(time.Hour)
	return w, a, b
}

func (w *cgW) mkyPlan() (*ceremony.PlanOut, *ceremony.Found) {
	w.t.Helper()
	found := w.suFind()
	p, err := ceremony.MakeMainKeyPlan(found, w.env(""))
	if err != nil {
		w.t.Fatalf("the plan: %v (applies %v, notes %v)", err, found.Applies, found.Notes)
	}
	return p, found
}

func (w *cgW) mkyRoot(old, to string) {
	w.t.Helper()
	text := string(w.read("want/roots/openpgp.yaml"))
	if !strings.Contains(text, old) {
		w.t.Fatalf("the root file has no %q", old)
	}
	w.write("want/roots/openpgp.yaml", strings.Replace(text, old, to, 1))
}

// mkyNote fails the test unless Find plans no birth and a note says every text.
func (w *cgW) mkyNote(what string, says ...string) {
	w.t.Helper()
	found := w.suFind()
	notes := strings.Join(found.Notes, "\n")
	if found.BearsMainKeys() {
		w.t.Errorf("%s: a birth is planned", what)
	}
	for _, s := range says {
		if !strings.Contains(notes, s) {
			w.t.Errorf("%s: the notes miss %q: %q", what, s, notes)
		}
	}
}

func TestTheMainKeyPlanOfTwoRootCards(t *testing.T) {
	w, sealedA, sealedB := mkyNew(t)
	p, found := w.mkyPlan()
	if !slices.Equal(found.Applies, []ceremony.Change{{Change: "make-main-key", Object: "openpgp/B"}, {Change: "make-main-key", Object: "openpgp/C"}}) {
		t.Fatalf("applies %v", found.Applies)
	}
	b := p.MainKeyBirth
	if b.Keys[0].SealedFile != sealedA || b.Keys[1].SealedFile != sealedB || b.Keys[0].Created != w.now.UTC().Format(time.RFC3339) {
		t.Errorf("%+v", b.Keys)
	}
	// the count of the touches against the list, counted here again
	signatures := map[string]int64{}
	for _, s := range p.MainKeySignatures {
		signatures[s.Key]++
	}
	n := int64(len(p.MainKeySignatures[0].Subject)) * 0
	ids := int64(len(b.Keys[0].UserIDs))
	if signatures["B"] != ids+2+ids || signatures["C"] != ids+2 || signatures["A"] != 2*ids {
		t.Errorf("signatures by key: %v, %d user IDs", signatures, ids)
	}
	n += 2*3 + signatures["B"] + signatures["C"]
	if p.Touches != n {
		t.Errorf("%d touches, the list has %d", p.Touches, n)
	}
	mkyGolden(t, w, p)
	words := strings.Join(p.Words(), "\n")
	for _, line := range []string{
		"two new main keys on two root cards: B to publish and C as its standby", "apply runs it at a terminal, with --key-dir and --revocation-dir",
		"the root card root-a, serial 101", "the root card root-b, serial 202", "the passphrase of the key file of A",
		"the PIN of each root card, once", "a birth that stopped is never resumed: close it, and the next plan of a birth deletes its keys first",
		"primary-self-signature of B/user-id-1 by key B, ends 2029-11-27T15:00:00Z", "openpgp-vouch of C/user-id-1 by key A, ends 2027-12-27T15:00:00Z",
		"the certifications (openpgp-vouch) end after 13 months", "a card blinks while it waits for your touch",
		"the overlap ends on 2027-05-26, 180 days after this ceremony",
		"the key A is retired only after that day, and only when signing, sign-in and encryption work under the new key",
		"the key A itself ends at 2029-11-26T00:00:00Z",
		"a new encryption key and new daily keys", "of them 3 to set up the key", "<fingerprint of C>.superseded.asc", "plan digest " + p.SHA256,
	} {
		if !strings.Contains(words, line) {
			t.Errorf("the words miss %q:\n%s", line, words)
		}
	}
	if strings.Contains(words, "ends BEFORE") || strings.Contains(words, "of B (compromised) by key B, ends") {
		t.Errorf("an end that is not there:\n%s", words)
	}
	// an overlap that the adopted key does not live to see
	w.mkyRoot("2027-05-26", "2090-01-01")
	long, _ := w.mkyPlan()
	if words := strings.Join(long.Words(), "\n"); !strings.Contains(words, "the key A ends BEFORE the overlap ends on 2090-01-01") {
		t.Errorf("the words of a long overlap:\n%s", words)
	}
}

// mkyGolden holds the plan to mkyGoldenPlan, with the values that differ from run to run written as names.
func mkyGolden(t *testing.T, w *cgW, p *ceremony.PlanOut) {
	t.Helper()
	b := p.MainKeyBirth
	replace := []string{
		b.Adopted.Fingerprint, "ADOPTED-FINGERPRINT", p.Plan.LastRecordSHA256, "LAST-RECORD",
		b.Keys[0].SealedFile.SHA256, "SEALED-A", b.Keys[1].SealedFile.SHA256, "SEALED-B",
		b.Keys[0].SealedFile.Path, "SEALED-A-PATH", b.Keys[1].SealedFile.Path, "SEALED-B-PATH",
	}
	for _, f := range p.Wanted {
		replace = append(replace, f.SHA256, "DIGEST-OF "+f.Path)
	}
	if got := strings.NewReplacer(replace...).Replace(string(p.JSON)); got != mkyGoldenPlan {
		t.Errorf("the plan is, in one line: %s", got)
	}
}

const mkyGoldenPlan = `{"applies":[{"change":"make-main-key","object":"openpgp/B"},{"change":"make-main-key","object":"openpgp/C"}],` +
	`"base_sequence":1,"ceremony":"20261127T150000Z-apply","ceremony_time":"2026-11-27T15:00:00Z","command":"apply",` +
	`"last_record_sha256":"LAST-RECORD","made_at":"2026-11-27T15:00:00Z",` +
	`"main_key_birth":{"adopted":{"ends":"2029-11-26T00:00:00Z","fingerprint":"ADOPTED-FINGERPRINT","label":"A"},"keys":[` +
	`{"algorithm":"ECDSA P-384","card":"root-a","card_steps":["check-management-key","write-placeholder","make-key"],` +
	`"created":"2026-11-27T15:00:00Z","expires":"2029-11-27T15:00:00Z","label":"B",` +
	`"needs":{"firmware":"5.7.4","management_key":"sealed","pin":"not-factory","pin_tries":3,"slot":"empty"},` +
	`"pin_policy":"always","role":"published","row":2,"sealed_file":{"path":"SEALED-A-PATH","sha256":"SEALED-A"},` +
	`"serial":"101","slot":"83","touch_policy":"always",` +
	`"user_ids":["Quokka Tester <quokka@example.org>","Newer Name <newer@example.org>"]},` +
	`{"algorithm":"ECDSA P-384","card":"root-b","card_steps":["check-management-key","write-placeholder","make-key"],` +
	`"created":"2026-11-27T15:00:00Z","expires":"2029-11-27T15:00:00Z","label":"C",` +
	`"needs":{"firmware":"5.7.4","management_key":"sealed","pin":"not-factory","pin_tries":3,"slot":"empty"},` +
	`"pin_policy":"always","role":"standby","row":2,"sealed_file":{"path":"SEALED-B-PATH","sha256":"SEALED-B"},` +
	`"serial":"202","slot":"83","touch_policy":"always",` +
	`"user_ids":["Quokka Tester <quokka@example.org>","Newer Name <newer@example.org>"]}],` +
	`"overlap_until":"2027-05-26","reasons":["compromised","superseded"],` +
	`"revocation_files":["<fingerprint of B>.compromised.asc","<fingerprint of B>.superseded.asc",` +
	`"<fingerprint of C>.compromised.asc","<fingerprint of C>.superseded.asc"],` +
	`"writes":["roots/B/root.json","roots/B/attestation/slot-83.pem","roots/B/attestation/card.pem","roots/B/attestation/result.json",` +
	`"roots/C/root.json","roots/C/attestation/slot-83.pem","roots/C/attestation/card.pem","roots/C/attestation/result.json",` +
	`"trust/2-*/<fingerprint of A>.pgp","trust/2-*/<fingerprint of A>.asc","trust/2-*/<fingerprint of B>.pgp",` +
	`"trust/2-*/<fingerprint of B>.asc","trust/2-*/<fingerprint of C>.pgp","trust/2-*/<fingerprint of C>.asc",` +
	`"trust/2-*/vouches/openpgp-B-by-A.pgp","trust/2-*/vouches/openpgp-C-by-A.pgp","trust/2-*/vouches/openpgp-C-by-B.pgp"]},` +
	`"ritueel":{"os_arch":"linux/amd64","sha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","version":"v0.0.0-test"},` +
	`"signatures":[` +
	mkySelf + `"n":1,` + mkyEnds + `"sig_type":19,"subject":"B/user-id-1"},` +
	mkySelf + `"n":2,` + mkyEnds + `"sig_type":19,"subject":"B/user-id-2"},` +
	mkyRevokes + `"n":3,` + mkyFrom + `"reason":"compromised","sig_type":32,"subject":"B"},` +
	mkyRevokes + `"n":4,` + mkyFrom + `"reason":"superseded","sig_type":32,"subject":"B"},` +
	mkySelfC + `"n":5,` + mkyEnds + `"sig_type":19,"subject":"C/user-id-1"},` +
	mkySelfC + `"n":6,` + mkyEnds + `"sig_type":19,"subject":"C/user-id-2"},` +
	mkyRevokesC + `"n":7,` + mkyFrom + `"reason":"compromised","sig_type":32,"subject":"C"},` +
	mkyRevokesC + `"n":8,` + mkyFrom + `"reason":"superseded","sig_type":32,"subject":"C"},` +
	`{"derived":true,"key":"B","kind":"openpgp-vouch","n":9,` + mkyVouch + `"subject":"C/user-id-1"},` +
	`{"derived":true,"key":"B","kind":"openpgp-vouch","n":10,` + mkyVouch + `"subject":"C/user-id-2"},` +
	`{"derived":true,"key":"A","kind":"openpgp-vouch","n":11,` + mkyVouch + `"subject":"B/user-id-1"},` +
	`{"derived":true,"key":"A","kind":"openpgp-vouch","n":12,` + mkyVouch + `"subject":"B/user-id-2"},` +
	`{"derived":true,"key":"A","kind":"openpgp-vouch","n":13,` + mkyVouch + `"subject":"C/user-id-1"},` +
	`{"derived":true,"key":"A","kind":"openpgp-vouch","n":14,` + mkyVouch + `"subject":"C/user-id-2"}],` +
	`"touches":16,"trust_sequence":2,"version":1,"wanted":[{"path":"ritueel.yaml","sha256":"DIGEST-OF ritueel.yaml"},` +
	`{"path":"want/cards/root-a.yaml","sha256":"DIGEST-OF want/cards/root-a.yaml"},` +
	`{"path":"want/cards/root-b.yaml","sha256":"DIGEST-OF want/cards/root-b.yaml"},` +
	`{"path":"want/openpgp.yaml","sha256":"DIGEST-OF want/openpgp.yaml"},` +
	`{"path":"want/roots/openpgp.yaml","sha256":"DIGEST-OF want/roots/openpgp.yaml"}]}`

// The parts that the signatures of the golden plan share.
const (
	mkySelf     = `{"derived":true,"key":"B","kind":"primary-self-signature",`
	mkySelfC    = `{"derived":true,"key":"C","kind":"primary-self-signature",`
	mkyRevokes  = `{"derived":true,"key":"B","kind":"primary-revocation",`
	mkyRevokesC = `{"derived":true,"key":"C","kind":"primary-revocation",`
	mkyEnds     = `"not_after":"2029-11-27T15:00:00Z","not_before":"2026-11-27T15:00:00Z",`
	mkyFrom     = `"not_before":"2026-11-27T15:00:00Z",`
	mkyVouch    = `"not_after":"2027-12-27T15:00:00Z","not_before":"2026-11-27T15:00:00Z","sig_type":16,`
)

func TestTheMainKeyPlanWithTheNamesTheOtherWayRound(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	w, _, _ := mkyNew(t)
	w.mkyRoot("{label: B, role: published, card: root-a,", "{label: C, role: published, card: root-b,")
	w.mkyRoot("{label: C, role: standby, card: root-b,", "{label: B, role: standby, card: root-a,")
	p, _ := w.mkyPlan()
	k := p.MainKeyBirth.Keys
	if k[0].Label != "C" || k[0].Card != "root-b" || k[0].Serial != "202" || k[1].Label != "B" || k[1].Card != "root-a" || k[1].Role != "standby" {
		t.Errorf("%+v", k)
	}
	last := p.MainKeySignatures[len(p.MainKeySignatures)-1]
	if p.MainKeySignatures[0].Subject != "C/user-id-1" || last.Key != "A" || !strings.HasPrefix(last.Subject, "B/") {
		t.Errorf("%+v", p.MainKeySignatures)
	}
}

func TestAMainKeyBirthThatIsNotDue(t *testing.T) {
	t.Run("no standby", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		w.mkyRoot("  - {label: C, role: standby, card: root-b, user_ids: [quokka@example.org, newer@example.org]}\n", "")
		w.mkyNote("no standby", "lists no key of the role standby")
	})
	t.Run("one card not adopted", func(t *testing.T) {
		w := rcNew(t)
		w.mkyNote("no card adopted", "the root card root-a is not adopted", "the root card root-b is not adopted")
		w.rcRecord("root-a", "101", 1, false)
		w.mkyNote("root-a adopted", "waits: the root card root-b is not adopted")
		if notes := strings.Join(w.suFind().Notes, "\n"); strings.Contains(notes, "root-a is not") {
			t.Errorf("notes %q", notes)
		}
	})
	t.Run("other work", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		w.request("laptop", "sign")
		w.mkyNote("a subkey is due", "waits: run apply again after this ceremony")
		if found := w.suFind(); !found.Binds() {
			t.Errorf("applies %v", found.Applies)
		}
	})
	// both are refused by the reader of the wanted files, before the finding of the birth judges anything
	t.Run("one card for both keys, as the wanted reader refuses it", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		kept := string(w.read("want/roots/openpgp.yaml"))
		w.mkyRoot("card: root-b", "card: root-a")
		w.rcRefused("both keys on one card", nil, "want/roots/openpgp.yaml", "are on one card")
		w.write("want/roots/openpgp.yaml", kept)
		w.rcCard("root-b", "101", "")
		w.rcRefused("one card under two names", nil, "the same card as")
	})
	t.Run("the row of the adoption is another bundle's", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		w.rcCard("root-b", "202", "other_rows: [2]\n")
		w.rcRefused("other_rows", nil, "other_rows holds row 2")
	})
	t.Run("no overlap_until", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		w.mkyRoot("overlap_until: \"2027-05-26\", ", "")
		w.rcRefused("no end of the overlap", nil, "overlap_until is required", "write the day the overlap ends, as YYYY-MM-DD")
	})
	t.Run("an overlap that is over, or an adopted key that has ended", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		kept := w.now
		w.mkyRoot("2027-05-26", "2026-01-01")
		if _, err := ceremony.MakeMainKeyPlan(w.suFind(), w.env("")); err == nil || !strings.Contains(err.Error(), "not after this ceremony") {
			t.Errorf("a past overlap: %v", err)
		}
		w.mkyRoot("2026-01-01", "2090-01-01")
		found := w.suFind()
		w.now = w.now.AddDate(30, 0, 0)
		if _, err := ceremony.MakeMainKeyPlan(found, w.env("")); err == nil || !strings.Contains(err.Error(), "the adopted key has ended") {
			t.Errorf("an ended key: %v", err)
		}
		w.now = kept
	})
}

// mkyInts writes the numbers of a decoded document as the integers that ritueel's JSON holds.
func mkyInts(v any) any {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case []any:
		for i := range x {
			x[i] = mkyInts(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = mkyInts(x[k])
		}
	}
	return v
}

func TestAMainKeyPlanIsReadStrictly(t *testing.T) {
	w, _, _ := mkyNew(t)
	p, _ := w.mkyPlan()
	obj := func(m map[string]any, path ...any) map[string]any {
		var v any = m
		for _, step := range path {
			if i, ok := step.(int); ok {
				v = v.([]any)[i]
			} else {
				v = v.(map[string]any)[step.(string)]
			}
		}
		return v.(map[string]any)
	}
	set := func(member string, value any, path ...any) func(map[string]any) {
		return func(m map[string]any) { obj(m, path...)[member] = value }
	}
	birth := []any{"main_key_birth"}
	key := []any{"main_key_birth", "keys", 1}
	needs := []any{"main_key_birth", "keys", 1, "needs"}
	both := func(edits ...func(map[string]any)) func(map[string]any) {
		return func(m map[string]any) {
			for _, e := range edits {
				e(m)
			}
		}
	}
	ids := func(list ...any) func(map[string]any) { return set("user_ids", list, key...) }
	many := []any{}
	for i := range wanted.MaxKeyUserIDs + 1 {
		many = append(many, "user "+string(rune('a'+i)))
	}
	// Each case names what the refusal says, so that it fails when the check of its member is gone.
	cases := map[string]struct {
		says string
		edit func(map[string]any)
	}{
		"an unknown member":     {"folder", set("folder", "/tmp/x", birth...)},
		"an unknown key member": {"colour", set("colour", "x", key...)},
		"version":               {"version", set("version", 2)},
		"made_at":               {"made_at and ceremony_time", set("made_at", "2030-01-01T00:00:00Z")},
		"ceremony":              {"ceremony is not the time", set("ceremony", "20300101T000000Z-apply")},
		"last_record_sha256":    {"a birth follows a record", func(m map[string]any) { delete(m, "last_record_sha256") }},
		"base_sequence":         {"base_sequence or trust_sequence", set("base_sequence", 0)},
		"trust_sequence":        {"base_sequence or trust_sequence", set("trust_sequence", 1)},
		"touches":               {"touches is not", set("touches", 15)},
		"root":                  {"is absent in the plan of a birth", set("root", map[string]any{"label": "B", "store": "piv"})},
		"card_adoption":         {"is absent in the plan of a birth", set("card_adoption", map[string]any{})},
		"adopted":               {"adopted is not", set("fingerprint", "ab", "main_key_birth", "adopted")},
		"adopted.ends":          {"adopted.ends", set("ends", "2020-01-01T00:00:00Z", "main_key_birth", "adopted")},
		"overlap_until":         {"overlap_until is not", set("overlap_until", "2020-01-01", birth...)},
		"reasons":               {"reasons are not", set("reasons", []any{"compromised"}, birth...)},
		"writes":                {"writes or revocation_files", set("writes", []any{}, birth...)},
		"revocation_files":      {"writes or revocation_files", set("revocation_files", []any{"/a/b.asc"}, birth...)},
		"a signature":           {"signatures are not", set("key", "A", "signatures", 0)},
		"applies":               {"applies the change make-main-key", set("object", "openpgp/D", "applies", 1)},
		"applies of another root": {"applies is not",
			both(set("object", "x509/B", "applies", 0), set("object", "x509/C", "applies", 1))},
		"wanted":     {"wanted is not", set("path", "want/cards/other.yaml", "wanted", 1)},
		"leaves_out": {"leaves_out", set("leaves_out", []any{map[string]any{"object": "openpgp/key", "reason": "x"}})},
		"label":      {"a new key has the label of the adopted key", both(set("label", "A", key...), set("object", "openpgp/A", "applies", 1))},
		"role":       {"keys[2].role", set("role", "published", key...)},
		"card":       {"keys[2].card", set("card", "root-a", key...)},
		"serial":     {"keys[2].serial", set("serial", "101", key...)},
		"row":        {"keys[2].row", set("row", 99, key...)},
		"slot":       {"keys[2].slot", set("slot", "87", key...)},
		"algorithm":  {"keys[2].algorithm", set("algorithm", "RSA", key...)},
		"pin_policy": {"keys[2].pin_policy", set("pin_policy", "once", key...)},
		"touch_policy": {"keys[2].touch_policy",
			set("touch_policy", "cached", key...)},
		"created":              {"keys[2].created", set("created", "2020-01-01T00:00:00Z", key...)},
		"expires":              {"keys[2].expires", set("expires", "2090-01-01T00:00:00Z", key...)},
		"no user ID":           {"keys[2].user_ids", set("user_ids", []any{}, key...)},
		"too many user IDs":    {"keys[2].user_ids", ids(many...)},
		"a control character":  {"keys[2].user_ids", ids("Quokka\u0001", "other")},
		"a user ID twice":      {"keys[2].user_ids", ids("same", "same")},
		"sealed_file":          {"keys[2].sealed_file", set("sha256", strings.Repeat("0", 64), "main_key_birth", "keys", 1, "sealed_file")},
		"card_steps":           {"keys[2].card_steps", set("card_steps", []any{"make-key"}, key...)},
		"needs.pin_tries":      {"keys[2].needs", set("pin_tries", 2, needs...)},
		"needs.pin":            {"keys[2].needs", set("pin", "factory", needs...)},
		"needs.firmware":       {"keys[2].needs", set("firmware", "5.0.0", needs...)},
		"needs.slot":           {"keys[2].needs", set("slot", "any", needs...)},
		"needs.management_key": {"keys[2].needs", set("management_key", "factory", needs...)},
	}
	for name, c := range cases {
		edit := c.edit
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(p.JSON, &m); err != nil {
				t.Fatal(err)
			}
			edit(m)
			b, err := canonjson.Marshal(mkyInts(m))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ceremony.ReadPlanOut(b); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("the refusal does not say %q: %v", c.says, err)
			}
		})
	}
}

// mkyRefuse is apply of a plan by the run, on a bundle that it may only read.
func (w *cgW) mkyRefuse(p *ceremony.PlanOut) error {
	w.t.Helper()
	before := w.console.Len()
	_, err := ceremony.Run(context.Background(), ceremony.RunIn{Writer: &fsx.Writer{FS: w.fs()}, Env: w.env(""), Plan: p, Saved: true})
	if w.console.Len() != before {
		w.t.Errorf("the run printed: %s", w.console.String()[before:])
	}
	return err
}

func TestAMainKeyPlanIsNotRunAndAStaleOneIsRefused(t *testing.T) {
	w, _, _ := mkyNew(t)
	p, _ := w.mkyPlan()
	w.now = w.now.Add(time.Hour)
	if err := w.mkyRefuse(p); !errors.Is(err, ceremony.ErrNotBuilt) || !strings.Contains(err.Error(), "does not run it") {
		t.Errorf("the run: %v", err)
	}
	stale := func(what string) {
		t.Helper()
		var r *ceremony.RefusedError
		if err := w.mkyRefuse(p); !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonPlanStale}) {
			t.Errorf("%s: %v", what, err)
		}
	}
	root := string(w.read("want/roots/openpgp.yaml"))
	w.mkyRoot("2027-05-26", "2027-05-27")
	stale("another end of the overlap")
	w.write("want/roots/openpgp.yaml", root)
	card := string(w.read("want/cards/root-b.yaml"))
	w.rcCard("root-b", "202", "other_rows: [3]\n")
	stale("another card file")
	w.write("want/cards/root-b.yaml", card)
	w.rcCard("root-b", "303", "")
	stale("a card that is not adopted")
	w.write("want/cards/root-b.yaml", card)
	w.rcRecord("root-b", "303", 1, false)
	stale("another history")
}

func TestAMainKeyBirthIsNotPlannedWithTheSwitchOff(t *testing.T) {
	w, _, _ := mkyNew(t)
	p, _ := w.mkyPlan()
	t.Cleanup(wanted.SetCardBornKeys(false))
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "reserved for stage two") {
		t.Errorf("Find: %v", err)
	}
	if _, err := ceremony.ReadPlanOut(p.JSON); err == nil || !strings.Contains(err.Error(), "main_key_birth: unknown member") {
		t.Errorf("the plan: %v", err)
	}
}

// mkyClosed writes the history of a birth that was started and closed. The attempt names root when it is not "".
func (w *cgW) mkyClosed(root string) *ceremony.PlanOut {
	t := w.t
	t.Helper()
	p, _ := w.mkyPlan()
	attempt, err := (&files.Attempt{Version: 1, Ceremony: p.Name, PlanSHA256: p.SHA256, Root: root}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	w.write("history/"+p.Name+"/plan.json", string(p.JSON))
	w.write("history/"+p.Name+"/attempt.json", string(attempt))
	closing := w.now.Add(time.Minute).UTC().Format("20060102T150405Z") + "-close"
	transcript := "closed\n"
	record, err := (&files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed,
		PrevRecordSHA256: p.Plan.LastRecordSHA256, TranscriptSHA256: files.Digest([]byte(transcript)),
		Closes: &files.Closes{Ceremony: p.Name, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"}}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	w.write("history/"+closing+"/transcript.txt", transcript)
	w.write("history/"+closing+"/record.json", string(record))
	w.clean("a closed attempt of a birth")
	return p
}

func TestAMainKeyBirthAfterAClosedOneDeletesFirst(t *testing.T) {
	w, _, _ := mkyNew(t)
	p := w.mkyClosed("")
	next, _ := w.mkyPlan()
	for _, k := range next.MainKeyBirth.Keys {
		if h := k.HalfBorn; h == nil || h.Ceremony != p.Name || h.Label != k.Label || h.PublicKeySHA256 != "" {
			t.Errorf("the key %s: %+v", k.Label, k.HalfBorn)
		}
	}
}

// A closed attempt of a birth and one of a day-to-day card name no root, so only the plan says which it was. With a plan that cannot be read, Find
// refuses and says so: it does not forget the attempt, and it does not call it a birth.
func TestAClosedMainKeyAttemptWithAPlanThatCannotBeReadIsNotForgotten(t *testing.T) {
	for name, damage := range map[string]func(w *cgW, plan string, p *ceremony.PlanOut){
		"removed": func(w *cgW, plan string, _ *ceremony.PlanOut) {
			if err := os.Remove(filepath.Join(w.dir(), plan)); err != nil {
				w.t.Fatal(err)
			}
		},
		"damaged": func(w *cgW, plan string, _ *ceremony.PlanOut) { w.write(plan, "{") },
		"of another ceremony": func(w *cgW, plan string, p *ceremony.PlanOut) {
			w.write(plan, strings.ReplaceAll(string(p.JSON), p.Name, "20300101T000000Z-apply"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, _, _ := mkyNew(t)
			p := w.mkyClosed("")
			damage(w, "history/"+p.Name+"/plan.json", p)
			_, err := w.find()
			if err == nil || !strings.Contains(err.Error(), "cannot be known that it was not a birth of main keys") || !strings.Contains(err.Error(), p.Name) {
				t.Fatalf("Find: %v", err)
			}
			if strings.Contains(err.Error(), "was started and closed") {
				t.Errorf("the attempt is called a birth: %v", err)
			}
			t.Cleanup(wanted.SetCardBornKeys(false))
			if _, err := w.find(); err != nil && strings.Contains(err.Error(), "birth of main keys") {
				t.Errorf("with the switch off: %v", err)
			}
		})
	}
	t.Run("an attempt that names a root", func(t *testing.T) {
		w, _, _ := mkyNew(t)
		p := w.mkyClosed("A")
		w.write("history/"+p.Name+"/plan.json", "{")
		if _, err := w.find(); err != nil && strings.Contains(err.Error(), "birth of main keys") {
			t.Errorf("Find: %v", err)
		}
	})
}
