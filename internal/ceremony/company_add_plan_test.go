//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The tests of the finding and the plan of a root key that a company adds. The names start with ap.

// apKeys is ritueel.yaml with these entries in root_keys.
func apKeys(entries ...string) []byte {
	head, rest, _ := strings.Cut(saSettings, "  - {label: A")
	_, tail, _ := strings.Cut(rest, "root-2}\n")
	for _, e := range entries {
		head += "  - {" + e + "}\n"
	}
	return []byte(head + tail)
}

const (
	apA = "label: A, card: root-1"
	apB = "label: B, card: root-2"
	apC = "label: C, card: added-c"
	// apAnswer is the path of the answer with the secrets of the card added-c.
	apAnswer = "requests/card-secrets-added-c/card-secrets-added-c.card-secrets.age"
)

// apCard gives the bundle a card file, and the request for its secrets with an answer.
func apCard(t *testing.T, b *companytest.Bundle, card, serial string) {
	t.Helper()
	b.Files["want/cards/"+card+".yaml"] = bytes.Replace(b.Files["want/cards/root-1.yaml"], []byte("1234567"), []byte(serial), 1)
	name := "card-secrets-" + card
	request, answer, err := files.CardSecretsRequestPaths(name)
	if err != nil {
		t.Fatal(err)
	}
	if b.Files[request], err = (files.CardSecretsRequest{Name: name, Card: card, Serial: serial, Generation: 1}).Marshal(); err != nil {
		t.Fatal(err)
	}
	b.Files[answer] = []byte("sealed secrets of " + card)
}

// apNew is a company with the root keys A and B whose root_keys asks for the key C too.
func apNew(t *testing.T) *companytest.Bundle {
	t.Helper()
	b := saBundle(t)
	b.Files["ritueel.yaml"] = apKeys(apA, apB, apC)
	apCard(t, b, "added-c", "8800002")
	return b
}

func apFind(t *testing.T, b *companytest.Bundle, now time.Time, with, reason string) (*ceremony.Found, func(ceremony.Env) (*ceremony.PlanOut, error), error) {
	t.Helper()
	b.Write()
	return ceremony.FindCompanyAdd(ceremony.FindInput{FS: pfOpen(t, b.Dir), Now: cwEnv(now).Now, With: with, Reason: reason})
}

// apPlan is the plan of what the bundle asks for.
func apPlan(t *testing.T, b *companytest.Bundle, now time.Time, with, reason string) *ceremony.PlanOut {
	t.Helper()
	found, plan, err := apFind(t, b, now, with, reason)
	if err != nil {
		t.Fatal(err)
	}
	if plan == nil {
		t.Fatalf("nothing is planned: %+v", found)
	}
	out, err := plan(cwEnv(now))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestApThePlanOfAnAddedRootKey(t *testing.T) {
	b := apNew(t)
	p := apPlan(t, b, saAt, "", "")
	a := p.Plan.CompanyAdd
	if p.Plan.Version != files.ExtendedVersion || a.Key.Label != "C" || a.Key.Card != "added-c" || a.Key.Serial != "8800002" || a.Key.Row != companytest.Row ||
		a.VouchedBy != "A" || a.Replaces != "" || a.OverlapUntil != "" || p.Plan.RootReason != "" || *p.Plan.TrustSequence != 2 {
		t.Errorf("the plan: %+v", a)
	}
	if want := []ceremony.Change{{Change: files.ChangeAddCompanyKey, Object: "C"}}; !slices.Equal(p.Applies, want) {
		t.Errorf("applies %v", p.Applies)
	}
	var signers []string
	for _, s := range a.Signers {
		signers = append(signers, s.Label+" "+s.Card+" "+s.CardSerial)
		if r := b.Root(s.Label); r.X509SPKISHA256 != s.X509 || r.OpenPGPFingerprint != s.OpenPGP {
			t.Errorf("the plan names another key %s", s.Label)
		}
	}
	if want := []string{"A root-1 1234567", "B root-2 7654321"}; !slices.Equal(signers, want) {
		t.Errorf("signers %q", signers)
	}
	signatures := ceremony.PlanCompanyAddSignatures(false, []string{"A", "B"}, "C", "A", 2)
	if len(p.CompanySignatures) != len(signatures) || p.Touches != int64(len(signatures)+len(a.Key.CardSteps)) {
		t.Fatalf("%d signatures and %d touches", len(p.CompanySignatures), p.Touches)
	}
	for i, s := range signatures {
		subject := s.Label
		switch s.Kind {
		case files.KindOpenPGPVouch, files.KindCrossCertificate:
			subject = "C"
		case files.KindRootList:
			subject = "root-list" // as in the birth and in a renewal
		}
		if got := p.CompanySignatures[i]; got.N != int64(s.N) || got.Kind != s.Kind || got.Key != s.Label || got.Reason != s.Reason || got.Subject != subject || !got.Derived {
			t.Errorf("signature %d: %+v", s.N, got)
		}
	}
	for _, w := range []string{"roots/C/root.json", "sealed/cards/added-c-*.age", "trust/2-*/root-list.json", "trust/2-*/vouches/openpgp-C-by-A.pgp"} {
		if !slices.ContainsFunc(a.Writes, func(got string) bool { return strings.HasPrefix(got, strings.Split(w, "*")[0]) }) {
			t.Errorf("not written: %s in %q", w, a.Writes)
		}
	}
	var refs []string
	for _, w := range p.Wanted {
		refs = append(refs, w.Path)
	}
	if want := []string{"ritueel.yaml", "want/cards/added-c.yaml", "want/cards/root-1.yaml", "want/cards/root-2.yaml", "want/roots/openpgp.yaml", "want/roots/x509.yaml"}; !slices.Equal(refs, want) {
		t.Errorf("wanted %q", refs)
	}

	words := p.CompanyAddWords()
	if want := "needs 3 root cards, one after the other: root-1 (key A), root-2 (key B) and the new card added-c"; words[0] != want {
		t.Errorf("the first line: %s", words[0])
	}
	saSays(t, strings.Join(words, "\n"), "adds the root key C", "every key that is there stays as it is", "THIS IS A TEST ROOT",
		"the key A, on the card root-1, vouches for the new key until "+a.VouchEnds, "the SHA-256 of its X.509 public key is "+a.Signers[0].X509,
		"the fingerprint of its OpenPGP primary is "+a.Signers[1].OpenPGP, "  1. put in root-1: its PIN is checked, and nothing is changed",
		"  2. swap to root-2: its PIN is checked", "  3. swap to added-c: it is proven", "  4. swap to root-1: it vouches for the new key",
		"touches: ", "never resumed")
	saNotSaid(t, strings.Join(words, "\n"), "at most", "replace", "card of the year", "recovery-software")
}

// The words name the order in which the cards take turns: the same as the order of the signatures.
func TestApTheTurnsOfTheCards(t *testing.T) {
	for name, c := range map[string]struct {
		with, reason string
		turns        []string
	}{
		"by A": {turns: []string{"root-1: its PIN", "root-2: its PIN", "added-c: it is proven", "root-1: it vouches", "root-2: it signs the root list", "added-c: it signs the root list"}},
		"by B": {with: "root-2", reason: "the other card is far away", turns: []string{"root-1: its PIN", "root-2: its PIN", "added-c: it is proven",
			"root-2: it vouches", "root-1: it signs the root list", "root-2: it signs the root list", "added-c: it signs the root list"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := apPlan(t, apNew(t), saAt, c.with, c.reason)
			var turns []string
			for _, w := range p.CompanyAddWords() {
				var n int
				if _, err := fmt.Sscanf(w, "  %d. ", &n); err == nil {
					turns = append(turns, w)
				}
			}
			if len(turns) != len(c.turns) {
				t.Fatalf("turns: %s", strings.Join(turns, "\n"))
			}
			for i, want := range c.turns {
				if !strings.HasPrefix(strings.TrimPrefix(strings.TrimPrefix(turns[i], fmt.Sprintf("  %d. put in ", i+1)), fmt.Sprintf("  %d. swap to ", i+1)), want) {
					t.Errorf("turn %d: %s, want %s", i+1, turns[i], want)
				}
			}
			if p.Plan.RootReason != c.reason {
				t.Errorf("the reason %q", p.Plan.RootReason)
			}
			if c.reason != "" {
				saSays(t, strings.Join(p.CompanyAddWords(), "\n"), "not the card of the year; the reason, which is recorded: "+c.reason)
			}
		})
	}
}

func TestApAKeyThatReplacesAnother(t *testing.T) {
	b := apNew(t)
	b.Files["ritueel.yaml"] = apKeys(apA, apB, apC+`, replaces: A, overlap_until: "2027-06-30"`)
	p := apPlan(t, b, saAt, "", "")
	if a := p.Plan.CompanyAdd; a.Replaces != "A" || a.OverlapUntil != "2027-06-30" {
		t.Errorf("the overlap: %q until %q", a.Replaces, a.OverlapUntil)
	}
	saSays(t, strings.Join(p.CompanyAddWords(), "\n"), "to replace the key A", "by 2027-06-30", "this ceremony ends no key: both sign after it")

	// the day itself is too late: the overlap would end before it starts
	for day, late := range map[string]bool{"2027-06-30": false, "2027-07-01": true, "2027-07-02": true} {
		now := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
		if late {
			now, _ = time.Parse(time.DateOnly, day)
		} else {
			now = now.AddDate(0, 0, -2)
		}
		b.Files["ritueel.yaml"] = apKeys(apA, apB, apC+`, replaces: A, overlap_until: "2027-07-01"`)
		_, _, err := apFind(t, b, now, "", "")
		if (err != nil) != late || late && !strings.Contains(err.Error(), "write a later day") {
			t.Errorf("on %s: %v", now.Format(time.DateOnly), err)
		}
	}
}

// After the ceremony the wanted files ask for nothing more, and a renewal that is due comes first.
func TestApWhenNothingIsAdded(t *testing.T) {
	made := apNew(t)
	made.Add("C", "A", companytest.Addition{})
	other := apNew(t)
	other.Files["ritueel.yaml"] = bytes.Replace(other.Files["ritueel.yaml"], []byte("Example Co"), []byte("Other Co"), 1)
	for name, c := range map[string]struct {
		b      *companytest.Bundle
		at     time.Time
		renews bool
		says   string
	}{
		"nothing is asked for": {b: saBundle(t), at: saAt},
		"it is made":           {b: made, at: saAt},
		"a renewal is due":     {b: apNew(t), at: companytest.Born.AddDate(0, 12, 0), renews: true},
		"another company":      {b: other, at: saAt, says: "the wanted files ask for another"},
	} {
		t.Run(name, func(t *testing.T) {
			found, plan, err := apFind(t, c.b, c.at, "", "")
			if c.says != "" {
				if err == nil || !strings.Contains(err.Error(), c.says) {
					t.Errorf("found %+v, %v", found, err)
				}
				return
			}
			if err != nil || plan != nil || found.RenewsCompany() != c.renews {
				t.Errorf("found %+v, %v", found, err)
			}
		})
	}
}

// The request for the secrets of the new card comes before the plan.
func TestApTheNewCardNeedsItsSecrets(t *testing.T) {
	b := apNew(t)
	delete(b.Files, apAnswer)
	b.Write()
	found, plan, err := apFind(t, b, saAt, "", "")
	if err != nil || plan != nil || found == nil {
		t.Fatalf("found %v, %v", found, err)
	}
	if asks := found.CardSecretsAsks(); len(asks) != 1 || asks[0].Card != "added-c" || !asks[0].Stands || asks[0].AnswerPath != apAnswer {
		t.Errorf("asked: %+v", asks)
	}
	if !found.CompanyRootMade() || len(found.Applies) != 0 {
		t.Errorf("found %+v", found)
	}
}

func TestApRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		change       func(t *testing.T, b *companytest.Bundle)
		with, reason string
		code         string
		words        []string
	}{
		"a label that a revoked key had": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Revoke("B", files.ReasonCompromised)
			b.Files["ritueel.yaml"] = apKeys(apA, "label: B, card: added-c")
		}, code: ceremony.ReasonRootReturns, words: []string{"the label B", "never returns", "new label"}},
		"the label of a stopped ceremony": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Close(b.Add("C", "A", companytest.Addition{}), func(string) bool { return false })
		}, code: ceremony.ReasonBirthStopped, words: []string{"the root key C", "another label"}},
		"two new keys": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Revoke("B", files.ReasonCompromised)
			apCard(t, b, "added-d", "8800003")
			b.Files["ritueel.yaml"] = apKeys(apA, apC, "label: D, card: added-d")
		}, words: []string{"C and D", "made alone"}},
		"a key to replace that is revoked": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Revoke("B", files.ReasonCompromised)
			b.Files["ritueel.yaml"] = apKeys(apA, apB, apC+`, replaces: B, overlap_until: "2027-12-30"`)
		}, words: []string{"replaces B", "signs no more"}},
		"a card that holds a root key": {change: func(t *testing.T, b *companytest.Bundle) {
			apCard(t, b, "added-c", "1234567")
		}, words: []string{"root-1.yaml", "the same card as want/cards/added-c.yaml"}},
		"the card of a revoked key": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Revoke("A", files.ReasonCompromised)
			b.Files["ritueel.yaml"] = apKeys(apB, "label: D, card: root-1")
		}, code: ceremony.ReasonCardUnknown, words: []string{"held the root key A, which is revoked", "also when it was found again", "take a new card"}},
		"the row of a key that ended": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Retire("A", companytest.Retirement{})
			b.Files["ritueel.yaml"] = apKeys(apB, "label: D, card: root-1")
		}, code: ceremony.ReasonCardUnknown, words: []string{"held the root key A, which has ended", "row 3", "take another card"}},
		"another card without a reason": {with: "root-2", words: []string{"root-2 is not the card of the year", "--reason"}},
		"a card that signs nothing":     {with: "added-c", reason: "x", words: []string{"root-1 or root-2"}},
		"a folder of the label": {change: func(t *testing.T, b *companytest.Bundle) {
			b.Files["roots/C/note.txt"] = []byte("a note")
		}, code: ceremony.ReasonSetStands, words: []string{"the label C", "replaces nothing"}},
	} {
		t.Run(name, func(t *testing.T) {
			b := apNew(t)
			if c.change != nil {
				c.change(t, b)
			}
			found, plan, err := apFind(t, b, saAt, c.with, c.reason)
			if err == nil {
				t.Fatalf("no refusal: %+v, %v", found, plan != nil)
			}
			for _, w := range c.words {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("not said: %q in %v", w, err)
				}
			}
			var refusal *ceremony.RefusedError
			if has := errors.As(err, &refusal); has != (c.code != "") || has && !slices.Equal(refusal.Reasons, []string{c.code}) {
				t.Errorf("the reason, want %q: %v", c.code, err)
			}
		})
	}
}

// A closed adding may have left keys on the new card. The next plan, with another label, deletes them there.
func TestApTheCardOfAStoppedAdding(t *testing.T) {
	b := apNew(t)
	b.Close(b.Add("C", "A", companytest.Addition{}), func(p string) bool { return strings.HasPrefix(p, "sealed/") })
	b.Files["ritueel.yaml"] = apKeys(apA, apB, "label: D, card: added-c")
	p := apPlan(t, b, saAt, "", "")
	k := p.Plan.CompanyAdd.Key
	if k.Label != "D" || k.HalfBorn == nil || len(k.CardSteps) <= len(files.StepsOfCompanySlots(0, k.Slots)) {
		t.Errorf("the plan deletes nothing: %+v", k)
	}
	saSays(t, strings.Join(p.CompanyAddWords(), "\n"), "touches: at most ")

	// on another card it is said, and that card is left alone
	b = apNew(t)
	b.Close(b.Add("C", "A", companytest.Addition{}), func(p string) bool { return strings.HasPrefix(p, "sealed/") })
	apCard(t, b, "added-d", "8800003")
	b.Files["ritueel.yaml"] = apKeys(apA, apB, "label: D, card: added-d")
	p = apPlan(t, b, saAt, "", "")
	if a := p.Plan.CompanyAdd; a.Key.HalfBorn != nil || len(a.LeftBehind) == 0 || a.LeftBehind[0].Serial != "8800002" || a.LeftBehind[0].Label != "C" {
		t.Errorf("left behind: %+v", a.LeftBehind)
	}
	saSays(t, strings.Join(p.CompanyAddWords(), "\n"), "not deleted: the key C", "do not reset that card")
}

// The reader takes only the plan that the maker writes: each changed member is refused.
func TestApTheReaderRefusesAChangedPlan(t *testing.T) {
	b := apNew(t)
	b.Files["ritueel.yaml"] = apKeys(apA, apB, apC+`, replaces: B, overlap_until: "2027-06-30"`)
	p := apPlan(t, b, saAt, "root-2", "the other card is far away")
	add := func(m map[string]any) map[string]any { return m["company_add"].(map[string]any) }
	key := func(m map[string]any) map[string]any { return add(m)["key"].(map[string]any) }
	first := func(m map[string]any, list string) map[string]any { return m[list].([]any)[0].(map[string]any) }
	digest := files.Digest([]byte("another"))
	for name, change := range map[string]func(m map[string]any){
		"version":              func(m map[string]any) { m["version"] = 1 },
		"command":              func(m map[string]any) { m["command"] = "close" },
		"ceremony":             func(m map[string]any) { m["ceremony"] = "20270101T000000Z-apply" },
		"made_at":              func(m map[string]any) { m["made_at"] = "2027-01-01T00:00:00Z" },
		"no ritueel":           func(m map[string]any) { delete(m, "ritueel") },
		"a new member":         func(m map[string]any) { m["note"] = "x" },
		"wanted":               func(m map[string]any) { m["wanted"] = m["wanted"].([]any)[1:] },
		"a wanted digest":      func(m map[string]any) { first(m, "wanted")["sha256"] = "x" },
		"applies":              func(m map[string]any) { first(m, "applies")["object"] = "D" },
		"leaves_out":           func(m map[string]any) { m["leaves_out"] = []any{map[string]any{"object": "other", "reason": "x"}} },
		"last_record_sha256":   func(m map[string]any) { m["last_record_sha256"] = "x" },
		"root_reason":          func(m map[string]any) { m["root_reason"] = "two\nlines" },
		"trust_sequence":       func(m map[string]any) { m["trust_sequence"] = 3 },
		"births":               func(m map[string]any) { m["births"] = m["births"].([]any)[1:] },
		"signatures":           func(m map[string]any) { m["signatures"] = m["signatures"].([]any)[1:] },
		"the key of signature": func(m map[string]any) { first(m, "signatures")["key"] = "A" },
		"touches":              func(m map[string]any) { m["touches"] = 1 },
		"vouched_by":           func(m map[string]any) { add(m)["vouched_by"] = "A" },
		"ends":                 func(m map[string]any) { add(m)["ends"] = "2030-01-01T00:00:00Z" },
		"vouch_ends":           func(m map[string]any) { add(m)["vouch_ends"] = "2030-01-01T00:00:00Z" },
		"crl_ends":             func(m map[string]any) { add(m)["crl_ends"] = "2030-01-01T00:00:00Z" },
		"overlap_until":        func(m map[string]any) { add(m)["overlap_until"] = "2020-01-01" },
		"replaces":             func(m map[string]any) { add(m)["replaces"] = "D" },
		"writes":               func(m map[string]any) { add(m)["writes"] = add(m)["writes"].([]any)[1:] },
		"a write of a stranger": func(m map[string]any) {
			add(m)["writes"] = append(add(m)["writes"].([]any), "trust/2-*/vouches/openpgp-D-by-A.pgp")
		},
		"outside_files":     func(m map[string]any) { add(m)["outside_files"] = []any{"x"} },
		"left_behind":       func(m map[string]any) { add(m)["left_behind"] = []any{map[string]any{"label": "C"}} },
		"a signer's key":    func(m map[string]any) { add(m)["signers"].([]any)[0].(map[string]any)["x509"] = "x" },
		"no signer":         func(m map[string]any) { add(m)["signers"] = []any{} },
		"the certificate":   func(m map[string]any) { key(m)["certificate_name"] = "x" },
		"the card steps":    func(m map[string]any) { key(m)["card_steps"] = []any{"x"} },
		"the user id":       func(m map[string]any) { key(m)["user_id"] = "x" },
		"the answer":        func(m map[string]any) { key(m)["answer"].(map[string]any)["path"] = "x" },
		"a cross serial":    func(m map[string]any) { add(m)["cross_serial"] = "0" },
		"a member of birth": func(m map[string]any) { m["company_birth"] = map[string]any{"name": digest} },
	} {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(p.JSON, &m); err != nil {
				t.Fatal(err)
			}
			change(m)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			data, err := canonjson.Canonicalize(raw)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(data, p.JSON) {
				t.Fatal("the test changed nothing")
			}
			if _, err := ceremony.ReadPlanOut(data); err == nil {
				t.Error("the changed plan was taken")
			}
		})
	}
	if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
		t.Error(err)
	}
}
