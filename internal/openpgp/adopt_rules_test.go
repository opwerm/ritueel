package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// The rules of the plan, each with a neighbour that is accepted, on a key whose user IDs have every kind of
// source: strong, held by SHA-1, newest by SHA-1 over an older strong one, older SHA-1 under a newer strong one,
// and one that is revoked.

const (
	adqD = "Foxtrot Tester <foxtrot@example.org>"
	adqR = "Golf Tester <golf@example.org>"
)

// adqRulesSpec is the key of the rules.
func adqRulesSpec() adqSpec {
	return adqSpec{users: []adqUID{
		{adqA, []adqSig{adqPlain(10)}},
		{adqB, []adqSig{{at: 20, hash: adqSHA1, extra: [][]byte{adqFlags(0x03)}}}},
		{adqC, []adqSig{adqPlain(15), {at: 22, hash: adqSHA1, extra: [][]byte{adqFlags(0x03)}}}},
		{adqD, []adqSig{{at: 12, hash: adqSHA1, extra: [][]byte{adqFlags(0x03)}}, adqPlain(24)}},
		{adqR, []adqSig{adqPlain(11), {typ: 0x30, at: 40, extra: [][]byte{adqReason(32, "no longer valid")}}}},
	}}
}

// adqRulesParams keeps every live user ID of the rules key, names the weak ones, and adds nothing.
func adqRulesParams() openpgp.AdoptionParams {
	p := adqBase(adqA)
	p.ResignWeak = []string{adqB, adqC}
	return p
}

// adqAccepts holds parameters to be accepted: planned, extended with the same plan, and merged.
func adqAccepts(t *testing.T, what string, ak *adKey, p openpgp.AdoptionParams) *openpgp.AdoptionPlan {
	t.Helper()
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil {
		t.Errorf("%s: refused: %v", what, err)
		return nil
	}
	ext, err := openpgp.ExtendAdopted(rand.Reader, ak.a, p)
	if err != nil {
		t.Errorf("%s: planned and not signed: %v", what, err)
		return nil
	}
	if !reflect.DeepEqual(ext.Plan().Signatures, plan.Signatures) {
		t.Errorf("%s: the extension is of another plan", what)
	}
	if _, err := openpgp.MergeAdoptionExport(ak.k, ext); err != nil {
		t.Errorf("%s: planned and signed and not merged: %v", what, err)
	}
	return plan
}

func TestAdoptionRulesOfTheSources(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "p384"), adqRulesSpec())
	all := []string{adqA, adqB, adqC, adqD, adqR}
	basis := ak.k.SigningBasis()
	wantWeak := map[string]bool{adqA: false, adqB: true, adqC: true, adqD: false, adqR: false}
	for _, u := range basis.UserIDs {
		if u.Weak != wantWeak[u.Text] || u.Revoked != (u.Text == adqR) {
			t.Fatalf("the basis says weak %v revoked %v for a user ID of the kit", u.Weak, u.Revoked)
		}
	}
	plan := adqAccepts(t, "the base", ak, adqRulesParams())
	if plan != nil {
		for _, s := range plan.Signatures {
			if s.SourceWeak != wantWeak[s.Subject] {
				t.Errorf("the plan shows weak %v for a source that is weak %v", s.SourceWeak, wantWeak[s.Subject])
			}
		}
		if len(plan.Signatures) != 4 {
			t.Errorf("%d signatures: the revoked user ID is signed, or one is skipped", len(plan.Signatures))
		}
	}
	for _, c := range []struct {
		what string
		edit func(p *openpgp.AdoptionParams)
		ok   bool
	}{
		{"a weak user ID that is not listed", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqB} }, false},
		{"no weak user ID is listed", func(p *openpgp.AdoptionParams) { p.ResignWeak = nil }, false},
		{"a listed user ID that is not weak", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqB, adqC, adqA} }, false},
		{"a listed user ID that is held by SHA-1 under a newer strong signature", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqB, adqC, adqD} }, false},
		{"a listed user ID that is revoked", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqB, adqC, adqR} }, false},
		{"a listed user ID that the key does not have", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqB, adqC, adqN} }, false},
		{"a user ID listed twice", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqB, adqC, adqB} }, false},
		{"the weak ones listed in the other order", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{adqC, adqB} }, true},
		{"a weak user ID that is retired, and not listed", func(p *openpgp.AdoptionParams) { p.Retiring, p.ResignWeak = []string{adqB}, []string{adqC} }, true},
		{"a weak user ID that is retired, and listed as well", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqB} }, true},
		{"a weak user ID that is kept and not listed, the other retired", func(p *openpgp.AdoptionParams) { p.Retiring, p.ResignWeak = []string{adqC}, nil }, false},
		{"a user ID that is revoked, retired", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqR} }, false},
		{"ResignWeakDirect for a key with no direct-key signature", func(p *openpgp.AdoptionParams) { p.ResignWeakDirect = true }, false},
	} {
		t.Run(c.what, func(t *testing.T) {
			p := adqRulesParams()
			c.edit(&p)
			if c.ok {
				adqAccepts(t, c.what, ak, p)
			} else {
				adqRefusedParams(t, c.what, ak, p, all...)
			}
		})
	}
}

// A live user ID whose text cannot be signed again must be named in Retiring, and is refused by its place.
func TestAdoptionNoSilentSkipOfAUserIDThatCannotBeSigned(t *testing.T) {
	bad := "Hotel \x01 Tester <hotel@example.org>"
	ak := adqKey(t, fkNamed(t, "p384"), adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}, {bad, []adqSig{adqPlain(12)}}}})
	p := adqBase(adqA)
	adqRefusedParams(t, "a live user ID of a text that cannot be signed again, left out", ak, p, adqA, "Hotel")
	p.Retiring = []string{bad}
	if plan := adqAccepts(t, "the same, retired", ak, p); plan != nil && len(plan.Signatures) != 2 {
		t.Errorf("%d signatures planned", len(plan.Signatures))
	}
	// every other live user ID is signed again: nothing is skipped by a person's silence
	k := adqKey(t, fkNamed(t, "ed25519"), adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(12)}}, {adqC, []adqSig{adqPlain(13)}}}})
	plan, err := openpgp.PlanAdoption(k.k, adqBase(adqB))
	if err != nil || len(plan.Signatures) != 3 {
		t.Fatalf("a plan with no Retiring skips a user ID: %v", err)
	}
}

func TestAdoptionRulesOfTheDirectKeySource(t *testing.T) {
	b := fkNamed(t, "p384")
	weakDirect := adqSig{at: 40, hash: adqSHA1, extra: [][]byte{adqFlags(0x01), adqKeyLife(900)}}
	weak := adqKey(t, b, adqSpec{direct: []adqSig{weakDirect}, users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	strong := adqKey(t, b, adqSpec{direct: []adqSig{{at: 40, extra: [][]byte{adqFlags(0x01)}}}, users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	older := adqKey(t, b, adqSpec{direct: []adqSig{weakDirect, {at: 50, extra: [][]byte{adqFlags(0x01)}}}, users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	p := adqBase(adqA)
	adqRefusedParams(t, "a weak direct-key source that is not confirmed", weak, p, adqA)
	p.ResignWeakDirect = true
	plan := adqAccepts(t, "a weak direct-key source that is confirmed", weak, p)
	if plan != nil {
		d := plan.Signatures[1]
		if d.Kind != openpgp.PlannedDirectKey || !d.SourceWeak || !d.FlagsWritten || d.KeyFlags != 0x01 {
			t.Errorf("the direct-key entry is %+v", d)
		}
	}
	adqRefusedParams(t, "a confirmed direct-key source that is strong", strong, p, adqA)
	p.ResignWeakDirect = false
	adqAccepts(t, "a strong direct-key source", strong, p)
	adqAccepts(t, "a strong direct-key signature over a weak older one", older, p)
	p.ResignWeakDirect = true
	adqRefusedParams(t, "the confirmation of a weak older direct-key signature under a strong one", older, p, adqA)
}

func TestAdoptionRulesOfTheCeremonyTime(t *testing.T) {
	b := fkNamed(t, "p384")
	// a signature of the key that is dated far after the others: the next signature must follow it
	ak := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(400 * 24 * 3600)}}}})
	newest := ak.k.SigningBasis().Newest
	if !newest.Equal(adqSeconds(400 * 24 * 3600)) {
		t.Fatalf("the newest signature is at %v", newest)
	}
	at := func(ct time.Time) openpgp.AdoptionParams {
		p := adqBase(adqA)
		p.CeremonyTime, p.ExpiresAt = ct, ct.AddDate(1, 0, 0)
		return p
	}
	adqRefusedParams(t, "the ceremony before the newest signature, after the others", ak, at(adqTime), adqA, adqB)
	adqRefusedParams(t, "the ceremony one second before the newest signature", ak, at(newest.Add(-time.Second)), adqA)
	adqRefusedParams(t, "the ceremony at the second of the newest signature", ak, at(newest), adqA)
	adqAccepts(t, "the ceremony one second after the newest signature", ak, at(newest.Add(time.Second)))
	adqRefusedParams(t, "a fraction of a second", ak, at(newest.Add(time.Second+time.Millisecond)), adqA)
	adqRefusedParams(t, "a fraction of a second in the end", ak, func() openpgp.AdoptionParams {
		p := at(newest.Add(time.Second))
		p.ExpiresAt = p.ExpiresAt.Add(time.Nanosecond)
		return p
	}(), adqA)
	adqRefusedParams(t, "the ceremony before the key was made", ak, at(fkEpoch.Add(-time.Second)), adqA)
	adqRefusedParams(t, "no time at all", ak, openpgp.AdoptionParams{PrimaryUserID: adqA}, adqA)
	// the same instant given in another zone is the same ceremony
	p := at(newest.Add(time.Second))
	p.CeremonyTime, p.ExpiresAt = p.CeremonyTime.In(time.FixedZone("x", 5*3600)), p.ExpiresAt.In(time.FixedZone("y", -3*3600))
	plan := adqAccepts(t, "another zone", ak, p)
	same, err := openpgp.PlanAdoption(ak.k, at(newest.Add(time.Second)))
	if plan != nil && err != nil {
		t.Fatal(err)
	}
	if plan != nil {
		for i, s := range plan.Signatures {
			o := same.Signatures[i]
			if s.TBSSHA256 != o.TBSSHA256 || !s.Created.Equal(o.Created) || !s.End.Equal(o.End) {
				t.Errorf("another zone gives another entry %d", i)
			}
		}
	}
}

func TestAdoptionRulesOfTheEnd(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "p384"), adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	at := func(ct, end time.Time) openpgp.AdoptionParams {
		p := adqBase(adqA)
		p.CeremonyTime, p.ExpiresAt = ct, end
		return p
	}
	ct := adqTime
	adqRefusedParams(t, "an end equal to the ceremony", ak, at(ct, ct))
	adqRefusedParams(t, "an end one second before the ceremony", ak, at(ct, ct.Add(-time.Second)))
	adqAccepts(t, "an end one second after the ceremony", ak, at(ct, ct.Add(time.Second)))
	adqRefusedParams(t, "no end", ak, at(ct, time.Time{}))
	for _, c := range []struct{ start, limit string }{
		{"2025-02-28T12:00:00Z", "2028-02-28T12:00:00Z"},
		{"2025-12-31T12:00:00Z", "2028-12-31T12:00:00Z"},
		{"2026-04-30T12:00:00Z", "2029-04-30T12:00:00Z"},
		{"2027-01-31T23:59:59Z", "2030-01-31T23:59:59Z"},
		{"2028-02-28T00:00:00Z", "2031-02-28T00:00:00Z"},
		{"2028-02-29T12:00:00Z", "2031-02-28T12:00:00Z"},
		{"2026-03-01T12:00:00Z", "2029-03-01T12:00:00Z"},
	} {
		start, _ := time.Parse(time.RFC3339, c.start)
		limit, _ := time.Parse(time.RFC3339, c.limit)
		adqAccepts(t, c.start+" with the limit", ak, at(start, limit))
		adqRefusedParams(t, c.start+" one second after the limit", ak, at(start, limit.Add(time.Second)), adqA)
		// not a day-count rule: one month more is no limit either
		adqRefusedParams(t, c.start+" one month after the limit", ak, at(start, limit.AddDate(0, 1, 0)), adqA)
	}
	// 36 months is the same day three years on, also when that is 1096 days
	s, _ := time.Parse(time.RFC3339, "2027-06-15T12:00:00Z")
	if got := s.AddDate(3, 0, 0).Sub(s) / (24 * time.Hour); got != 1095 && got != 1096 {
		t.Fatalf("three years are %d days", got)
	}
	adqAccepts(t, "the limit when three years are 1096 days", ak, at(s, s.AddDate(3, 0, 0)))
	adqRefusedParams(t, "the end of a key made far in the past by more than 136 years", ak, at(ct, time.Unix(1<<32+10, 0).UTC()), adqA)
}

func TestAdoptionRulesOfANewUserID(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "p384"), adqRulesSpec())
	base := func(n openpgp.NewIdentity) openpgp.AdoptionParams {
		p := adqRulesParams()
		p.Adding = []openpgp.NewIdentity{n}
		p.PrimaryUserID, p.TemplateUserID = adqA, adqA
		return p
	}
	all := []string{adqA, adqB, adqC, adqD, adqR}
	long := func(n int) string { // a name that makes a text of n bytes with the address below
		return strings.Repeat("n", n-len(" <x@example.org>"))
	}
	for _, c := range []struct {
		what string
		n    openpgp.NewIdentity
		ok   bool
	}{
		{"a name and an address", adqNew, true},
		{"a name with a dot and a hyphen and an address with a plus", openpgp.NewIdentity{Name: "D. Tester-Smith", Address: "d+tag@example.org"}, true},
		{"the longest text", openpgp.NewIdentity{Name: long(1024), Address: "x@example.org"}, true},
		{"one byte longer", openpgp.NewIdentity{Name: long(1025), Address: "x@example.org"}, false},
		{"an empty name", openpgp.NewIdentity{Address: "x@example.org"}, false},
		{"an empty address", openpgp.NewIdentity{Name: "Name"}, false},
		{"an angle bracket in the name", openpgp.NewIdentity{Name: "Na<me", Address: "x@example.org"}, false},
		{"a closing angle bracket in the name", openpgp.NewIdentity{Name: "Na>me", Address: "x@example.org"}, false},
		{"an angle bracket in the address", openpgp.NewIdentity{Name: "Name", Address: "x@exa<mple.org"}, false},
		{"no at sign", openpgp.NewIdentity{Name: "Name", Address: "example.org"}, false},
		{"two at signs", openpgp.NewIdentity{Name: "Name", Address: "x@y@example.org"}, false},
		{"an address that starts with the at sign", openpgp.NewIdentity{Name: "Name", Address: "@example.org"}, false},
		{"an address that ends with the at sign", openpgp.NewIdentity{Name: "Name", Address: "x@"}, false},
		{"a space in the address", openpgp.NewIdentity{Name: "Name", Address: "x @example.org"}, false},
		{"a space at the start of the name", openpgp.NewIdentity{Name: " Name", Address: "x@example.org"}, false},
		{"a tab in the name", openpgp.NewIdentity{Name: "Na\tme", Address: "x@example.org"}, false},
		{"a line feed in the name", openpgp.NewIdentity{Name: "Na\nme", Address: "x@example.org"}, false},
		{"a NUL in the address", openpgp.NewIdentity{Name: "Name", Address: "x\x00@example.org"}, false},
		{"a letter outside ASCII", openpgp.NewIdentity{Name: "Namé", Address: "x@example.org"}, true},
		{"a letter of another script", openpgp.NewIdentity{Name: "N\u0430me", Address: "x@example.org"}, false},
		{"an accent of its own", openpgp.NewIdentity{Name: "Name\u0301", Address: "x@example.org"}, false},
		{"an invisible letter", openpgp.NewIdentity{Name: "Na\u200bme", Address: "x@example.org"}, false},
		{"a right to left mark", openpgp.NewIdentity{Name: "Na\u200fme", Address: "x@example.org"}, false},
		{"a delete character", openpgp.NewIdentity{Name: "Na\x7fme", Address: "x@example.org"}, false},
		{"the text of a user ID that the key has", openpgp.NewIdentity{Name: "Alpha Tester", Address: "alpha@example.org"}, false},
		{"the text of a user ID that is revoked", openpgp.NewIdentity{Name: "Golf Tester", Address: "golf@example.org"}, false},
	} {
		t.Run(c.what, func(t *testing.T) {
			p := base(c.n)
			if c.ok {
				adqAccepts(t, c.what, ak, p)
			} else {
				adqRefusedParams(t, c.what, ak, p, all...)
			}
		})
	}
	t.Run("the text of a user ID that is retired", func(t *testing.T) {
		p := base(openpgp.NewIdentity{Name: "Bravo Tester", Address: "bravo@example.org"})
		p.Retiring = []string{adqB}
		adqRefusedParams(t, "a retired text added again", ak, p, all...)
	})
	t.Run("two new user IDs of one text", func(t *testing.T) {
		p := base(adqNew)
		p.Adding = append(p.Adding, adqNew)
		adqRefusedParams(t, "the same new user ID twice", ak, p, all...)
		p.Adding[1] = openpgp.NewIdentity{Name: "Echo Tester", Address: "echo@example.org"}
		adqAccepts(t, "two different new user IDs", ak, p)
	})
	t.Run("a new text that differs from an old one by the case", func(t *testing.T) {
		adqAccepts(t, "another case", ak, base(openpgp.NewIdentity{Name: "alpha tester", Address: "alpha@example.org"}))
	})
}

func TestAdoptionRulesOfRetiring(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "p384"), adqSpec{users: []adqUID{
		{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(11)}},
		{adqR, []adqSig{adqPlain(12), {typ: 0x30, at: 40, extra: [][]byte{adqReason(32, "no longer valid")}}}},
	}})
	all := []string{adqA, adqB, adqR}
	for _, c := range []struct {
		what string
		edit func(p *openpgp.AdoptionParams)
		ok   bool
	}{
		{"one of two retired", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqB} }, true},
		{"a user ID that the key does not have", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqN} }, false},
		{"a user ID that is revoked already", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqR} }, false},
		{"a user ID twice", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqB, adqB} }, false},
		{"a text that is a prefix of a user ID", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqB[:10]} }, false},
		{"a text with a space at its end", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqB + " "} }, false},
		{"an empty text", func(p *openpgp.AdoptionParams) { p.Retiring = []string{""} }, false},
		{"every live user ID with nothing added", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqA, adqB} }, false},
		{"every live user ID and one added, no template", func(p *openpgp.AdoptionParams) {
			p.Retiring, p.Adding, p.PrimaryUserID = []string{adqA, adqB}, []openpgp.NewIdentity{adqNew}, adqN
		}, false},
		{"every live user ID and one added, a retired template", func(p *openpgp.AdoptionParams) {
			p.Retiring, p.Adding, p.PrimaryUserID, p.TemplateUserID = []string{adqA, adqB}, []openpgp.NewIdentity{adqNew}, adqN, adqA
		}, false},
		{"one live user ID is left, with one added", func(p *openpgp.AdoptionParams) {
			p.Retiring, p.Adding, p.PrimaryUserID, p.TemplateUserID = []string{adqB}, []openpgp.NewIdentity{adqNew}, adqN, adqA
		}, true},
		{"the primary retired", func(p *openpgp.AdoptionParams) { p.Retiring, p.PrimaryUserID = []string{adqA}, adqA }, false},
		{"the primary moved from the retired one", func(p *openpgp.AdoptionParams) { p.Retiring, p.PrimaryUserID = []string{adqA}, adqB }, true},
	} {
		t.Run(c.what, func(t *testing.T) {
			p := adqBase(adqA)
			c.edit(&p)
			if c.ok {
				adqAccepts(t, c.what, ak, p)
			} else {
				adqRefusedParams(t, c.what, ak, p, all...)
			}
		})
	}
}

func TestAdoptionRulesOfThePrimaryAndTheTemplate(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "p384"), adqRulesSpec())
	all := []string{adqA, adqB, adqC, adqD, adqR}
	add := func(p *openpgp.AdoptionParams) { p.Adding = []openpgp.NewIdentity{adqNew} }
	for _, c := range []struct {
		what string
		edit func(p *openpgp.AdoptionParams)
		ok   bool
		want string // the primary of the plan
		tpl  string // the template that it shows for the new user ID
	}{
		{"a kept user ID, the default", func(p *openpgp.AdoptionParams) {}, true, adqA, ""},
		{"another kept user ID", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adqD }, true, adqD, ""},
		{"a kept weak user ID that is listed", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adqB }, true, adqB, ""},
		{"a new user ID with a named template", func(p *openpgp.AdoptionParams) { add(p); p.PrimaryUserID, p.TemplateUserID = adqN, adqD }, true, adqN, adqD},
		{"a new user ID that is not the primary, the template being the primary", func(p *openpgp.AdoptionParams) { add(p) }, true, adqA, adqA},
		{"a new user ID that is not the primary, another named template", func(p *openpgp.AdoptionParams) { add(p); p.TemplateUserID = adqD }, true, adqA, adqD},
		{"a primary that is retired", func(p *openpgp.AdoptionParams) { p.Retiring, p.PrimaryUserID = []string{adqD}, adqD }, false, "", ""},
		{"a primary that is revoked", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adqR }, false, "", ""},
		{"a primary that the key does not have", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adqN }, false, "", ""},
		{"no primary", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = "" }, false, "", ""},
		{"a new primary and no template", func(p *openpgp.AdoptionParams) { add(p); p.PrimaryUserID = adqN }, false, "", ""},
		{"a template that is revoked", func(p *openpgp.AdoptionParams) { add(p); p.TemplateUserID = adqR }, false, "", ""},
		{"a template that is retired", func(p *openpgp.AdoptionParams) { add(p); p.Retiring, p.TemplateUserID = []string{adqD}, adqD }, false, "", ""},
		{"a template that the key does not have", func(p *openpgp.AdoptionParams) { add(p); p.TemplateUserID = adqN }, false, "", ""},
		{"a weak template that is not listed", func(p *openpgp.AdoptionParams) {
			add(p)
			p.Retiring, p.ResignWeak, p.TemplateUserID = []string{adqC}, []string{adqB}, adqC
		}, false, "", ""},
		{"a weak template that is listed", func(p *openpgp.AdoptionParams) { add(p); p.TemplateUserID = adqB }, true, adqA, adqB},
		{"a template when nothing is added", func(p *openpgp.AdoptionParams) { p.TemplateUserID = adqA }, false, "", ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			p := adqRulesParams()
			c.edit(&p)
			if !c.ok {
				adqRefusedParams(t, c.what, ak, p, all...)
				return
			}
			plan := adqAccepts(t, c.what, ak, p)
			if plan == nil {
				return
			}
			n := 0
			for _, s := range plan.Signatures {
				if s.Kind != openpgp.PlannedSelfSignature {
					continue
				}
				if s.Primary {
					n++
					if s.Subject != c.want {
						t.Errorf("the primary flag is on %q", s.Subject[:5])
					}
				}
				if s.NewUserID && s.TemplateUserID != c.tpl {
					t.Errorf("the template shown is %q", s.TemplateUserID)
				}
			}
			if n != 1 {
				t.Errorf("%d user IDs carry the primary flag", n)
			}
		})
	}
}

func TestAdoptionLimitOfUserIDs(t *testing.T) {
	b := fkNamed(t, "p384")
	many := func(n int) *adKey {
		var us []adqUID
		for i := 0; i < n; i++ {
			us = append(us, adqUID{"Person " + string(rune('a'+i/26)) + string(rune('a'+i%26)) + " <p@example.org>", []adqSig{adqPlain(10 + i)}})
		}
		return adqKey(t, b, adqSpec{users: us})
	}
	first := "Person aa <p@example.org>"
	at := func(n int) openpgp.AdoptionParams {
		p := adqBase(first)
		for i := 0; i < n; i++ {
			p.Adding = append(p.Adding, openpgp.NewIdentity{Name: "New " + string(rune('a'+i)), Address: "n@example.org"})
		}
		return p
	}
	k31, k32 := many(openpgp.MaxForeignUserIDs-1), many(openpgp.MaxForeignUserIDs)
	if len(k31.k.SigningBasis().UserIDs) != 31 || len(k32.k.SigningBasis().UserIDs) != 32 {
		t.Fatal("the keys of the limit are not read whole")
	}
	adqAccepts(t, "31 user IDs and one added: 32 in all", k31, at(1))
	adqRefusedParams(t, "31 user IDs and two added", k31, at(2))
	adqAccepts(t, "32 user IDs and none added", k32, at(0))
	adqRefusedParams(t, "32 user IDs and one added", k32, at(1))
	// a retired user ID keeps its place in the certificate
	p := at(1)
	p.Retiring = []string{"Person ab <p@example.org>"}
	adqRefusedParams(t, "32 user IDs, one retired and one added", k32, p)
}

// The key flags are written exactly when the source had the subpacket, with the first octet as read; the
// direct-key signature has its own.
func TestAdoptionKeyFlagsAndTheDirectKeySignatureFollowTheirOwnSources(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		type want struct {
			written bool
			octet   byte
			long    bool
		}
		ak := adqKey(t, b, adqSpec{
			direct: []adqSig{{at: 40, extra: [][]byte{adqFlags(0x0C), adqPref(21, 10)}}},
			users: []adqUID{
				{adqA, []adqSig{adqPlain(10)}},
				{adqB, []adqSig{{at: 11, extra: [][]byte{adqFlags(0)}}}},
				{adqC, []adqSig{{at: 12}}},
				{adqD, []adqSig{{at: 13, extra: [][]byte{fkSubpacket(27, false, 0x21, 0x04), adqPref(11, 9)}}}},
			},
		})
		p := adqBase(adqA)
		p.Adding = []openpgp.NewIdentity{adqNew}
		wants := map[string]want{adqA: {true, 0x03, false}, adqB: {true, 0, false}, adqC: {false, 0, false}, adqD: {true, 0x21, true}}
		for _, tpl := range []string{adqA, adqB, adqC, adqD} {
			p.TemplateUserID = tpl
			plan, ext := adqExtend(t, ak, p)
			adds := ext.Additions()
			sawNew, sawDirect := false, false
			for i, s := range plan.Signatures {
				var w want
				switch {
				case s.Kind == openpgp.PlannedDirectKey:
					w, sawDirect = want{true, 0x0C, false}, true
				case s.NewUserID:
					w, sawNew = wants[tpl], true
				case s.Kind == openpgp.PlannedSelfSignature:
					w = wants[s.Subject]
				default:
					continue
				}
				pk := adqParseSig(t, adds[i].Signature())
				f, ok := pk.sub(27)
				if ok != w.written || s.FlagsWritten != w.written || s.KeyFlags != w.octet || s.FlagsTruncated != w.long || (ok && (len(f.data) != 1 || f.data[0] != w.octet)) {
					t.Errorf("template %q, entry %d (%v): written %v/%v octet %#x long %v, want %+v", tpl[:5], i, s.Kind, ok, s.FlagsWritten, s.KeyFlags, s.FlagsTruncated, w)
				}
				// preferences: the direct-key signature has its own, never a user ID's
				var prefs []fkSP
				for _, sp := range pk.hashedSP {
					if sp.typ == 21 || sp.typ == 11 {
						prefs = append(prefs, sp)
					}
				}
				switch {
				case s.Kind == openpgp.PlannedDirectKey:
					if len(prefs) != 1 || prefs[0].typ != 21 || !bytes.Equal(prefs[0].data, []byte{10}) {
						t.Errorf("the direct-key signature takes preferences that are not its own: %v", prefs)
					}
				case s.NewUserID && tpl == adqD, s.Subject == adqD:
					if len(prefs) != 1 || prefs[0].typ != 11 {
						t.Errorf("the preferences of %q are %v", tpl[:5], prefs)
					}
				}
			}
			if !sawNew || !sawDirect {
				t.Errorf("template %q: a new user ID (%v) or the direct-key signature (%v) is missing", tpl[:5], sawNew, sawDirect)
			}
		}
	})
}

// A key with no direct-key signature gets none, whatever its user IDs say; one with a direct-key signature
// that has no flags gets one with none.
func TestAdoptionDirectKeySignatureOnlyFromItsOwnSource(t *testing.T) {
	b := fkNamed(t, "ed25519")
	none := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqRich(10, true)}}}})
	p := adqBase(adqA)
	plan, ext := adqExtend(t, none, p)
	for _, s := range plan.Signatures {
		if s.Kind == openpgp.PlannedDirectKey || s.Type == 0x1F {
			t.Errorf("a key with no direct-key signature gets one")
		}
	}
	cert, err := openpgp.MergeAdoptionExport(none.k, ext)
	if err != nil {
		t.Fatal(err)
	}
	for _, pk := range fkSplit(t, cert) {
		if pk.Tag == 2 && adqParseSig(t, fkJoin(pk)).typ == 0x1F {
			t.Errorf("the merged certificate holds a direct-key signature")
		}
	}
	bare := adqKey(t, b, adqSpec{direct: []adqSig{{at: 40}}, users: []adqUID{{adqA, []adqSig{adqRich(10, true)}}}})
	plan, ext = adqExtend(t, bare, p)
	for i, s := range plan.Signatures {
		if s.Kind != openpgp.PlannedDirectKey {
			continue
		}
		pk := adqParseSig(t, ext.Additions()[i].Signature())
		if s.FlagsWritten || len(s.Prefs) != 0 || len(pk.hashedTypes()) != 3 {
			t.Errorf("a direct-key source with nothing in it gives %v (flags %v)", pk.hashedTypes(), s.FlagsWritten)
		}
	}
}

// A tie between two signatures of the second is decided by the bytes, and the plan says so, whatever the order
// of the file.
func TestAdoptionShowsATieAndItDoesNotDependOnTheOrderOfTheFile(t *testing.T) {
	b := fkNamed(t, "ed25519")
	file := adqFile(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{{at: 10, extra: [][]byte{adqFlags(0x01)}}, {at: 10, extra: [][]byte{adqFlags(0x02)}}}}}})
	ps := fkSplit(t, file)
	var swapped []fkPacket
	for i, p := range ps {
		switch {
		case p.Tag == 2 && ps[i-1].Tag == 13 && ps[i+1].Tag == 2:
			swapped = append(swapped, ps[i+1])
		case p.Tag == 2 && ps[i-1].Tag == 2 && ps[i-2].Tag == 13:
			swapped = append(swapped, ps[i-1])
		default:
			swapped = append(swapped, p)
		}
	}
	var plans []*openpgp.AdoptionPlan
	for _, f := range [][]byte{file, fkJoin(swapped...)} {
		k := fkRead(t, f)
		plan, err := openpgp.PlanAdoption(k, adqBase(adqA))
		if err != nil {
			t.Fatal(err)
		}
		plans = append(plans, plan)
	}
	if !reflect.DeepEqual(plans[0].Signatures, plans[1].Signatures) {
		t.Error("the plan depends on the order of the file")
	}
	if s := plans[0].Signatures[0]; !s.SourceTied || !s.FlagsWritten || (s.KeyFlags != 1 && s.KeyFlags != 2) {
		t.Errorf("the tie is not shown, or the flags are those of neither source: %+v", s)
	}
}

func TestAdoptionRevocationsTakeTheFourReasonsAndNoOther(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
		pc := adqPieces(t, ak.k.Certificate())
		for _, r := range []struct {
			r    openpgp.Reason
			code byte
			text string
		}{{openpgp.Compromised, 2, "compromised"}, {openpgp.Superseded, 1, "superseded"}, {openpgp.Retired, 3, "retired"}, {openpgp.NoReason, 0, "no-reason"}} {
			planned, err := openpgp.PlanKeyRevocation(ak.k, adqTime, r.r)
			if err != nil {
				t.Fatal(err)
			}
			rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, planned)
			if err != nil {
				t.Fatal(err)
			}
			p := adqParseSig(t, rev.Signature())
			sp, ok := p.sub(29)
			if p.typ != 0x20 || !ok || sp.crit || sp.data[0] != r.code || string(sp.data[1:]) != r.text || !bytes.Equal(p.hashedTypes(), []byte{2, 29, 33}) {
				t.Errorf("reason %s: the revocation says type %#x, %v, %q", r.text, p.typ, p.hashedTypes(), sp.data)
			}
			if got, _ := adqDigestOf(t, pc, planned, rev.Signature()); got != planned.TBSSHA256 {
				t.Errorf("reason %s: the digest is not the packet's", r.text)
			}
		}
		for _, bad := range []openpgp.Reason{
			{}, {Code: 2}, {Code: 2, Text: "something else"}, {Code: 2, Text: "Compromised"}, {Code: 1, Text: "compromised"},
			{Code: 32, Text: "no longer valid"}, {Code: 4, Text: "x"}, {Code: 255, Text: "no-reason"}, {Code: 0, Text: ""},
		} {
			if _, err := openpgp.PlanKeyRevocation(ak.k, adqTime, bad); !errors.Is(err, openpgp.ErrParams) {
				t.Errorf("PlanKeyRevocation takes %+v (%v)", bad, err)
			}
			if _, err := openpgp.PlanSubkeyRevocation(ak.k, adqTime, ak.k.SigningBasis().Subkeys[0].Fingerprint, bad); !errors.Is(err, openpgp.ErrParams) {
				t.Errorf("PlanSubkeyRevocation takes %+v (%v)", bad, err)
			}
			p := adqBase(adqA)
			p.Reasons = []openpgp.Reason{bad}
			adqRefusedParams(t, "a reason outside the set in a plan", ak, p, adqA)
			planned, err := openpgp.PlanKeyRevocation(ak.k, adqTime, openpgp.Compromised)
			if err != nil {
				t.Fatal(err)
			}
			planned.Reason = bad
			if rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, planned); !errors.Is(err, openpgp.ErrParams) || rev != nil {
				t.Errorf("RevokeAdoptedKey signs an entry with the reason %+v (%v)", bad, err)
			}
		}
	})
}

// The planned entry that RevokeAdoptedKey takes is compared field by field with what the key and the reason give.
func TestAdoptionRevokeAdoptedKeyComparesThePlannedEntry(t *testing.T) {
	b := fkNamed(t, "p384")
	ak := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	// another key: the keys of the kit of one algorithm are one key, so the other is of another algorithm
	other := adqKey(t, fkNamed(t, "ed25519"), adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	good, err := openpgp.PlanKeyRevocation(ak.k, adqTime, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, good); err != nil || rev == nil {
		t.Fatalf("the unchanged entry is refused: %v", err)
	}
	otherEntry, err := openpgp.PlanKeyRevocation(other.k, adqTime, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := openpgp.PlanAdoption(ak.k, func() openpgp.AdoptionParams {
		p := adqBase(adqA)
		p.Reasons = []openpgp.Reason{openpgp.Superseded}
		return p
	}())
	if err != nil {
		t.Fatal(err)
	}
	fromPlan := plan.Signatures[len(plan.Signatures)-1]
	if fromPlan.TBSSHA256 != good.TBSSHA256 {
		t.Fatal("the entry of a plan and the entry of PlanKeyRevocation differ")
	}
	otherSigs, err := openpgp.PlanAdoption(other.k, func() openpgp.AdoptionParams {
		p := adqBase(adqA)
		p.Reasons = []openpgp.Reason{openpgp.Superseded}
		return p
	}())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		e    openpgp.PlannedSignature
	}{
		{"the entry of another key", otherEntry},
		{"the entry of a plan of another key", otherSigs.Signatures[len(otherSigs.Signatures)-1]},
		{"a time one second later", func() openpgp.PlannedSignature { e := good; e.Created = e.Created.Add(time.Second); return e }()},
		{"another reason", func() openpgp.PlannedSignature { e := good; e.Reason = openpgp.Retired; return e }()},
		{"an edited digest", func() openpgp.PlannedSignature { e := good; e.TBSSHA256[0] ^= 1; return e }()},
		{"an edited last byte of the digest", func() openpgp.PlannedSignature { e := good; e.TBSSHA256[31] ^= 0x80; return e }()},
		{"a subject", func() openpgp.PlannedSignature { e := good; e.Subject = "x"; return e }()},
		{"another type", func() openpgp.PlannedSignature { e := good; e.Type = 0x28; return e }()},
		{"no reason marked", func() openpgp.PlannedSignature { e := good; e.HasReason = false; return e }()},
		{"another kind", func() openpgp.PlannedSignature { e := good; e.Kind = openpgp.PlannedUserIDRevocation; return e }()},
		{"the zero entry", openpgp.PlannedSignature{}},
		{"an entry of a self-signature", func() openpgp.PlannedSignature {
			p, err := openpgp.PlanAdoption(ak.k, adqBase(adqA))
			if err != nil {
				t.Fatal(err)
			}
			return p.Signatures[0]
		}()},
	} {
		if rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, c.e); !errors.Is(err, openpgp.ErrParams) || rev != nil {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	if rev, err := openpgp.RevokeAdoptedKey(rand.Reader, nil, good); !errors.Is(err, openpgp.ErrParams) || rev != nil {
		t.Errorf("a nil issuer: %v", err)
	}
}

func TestAdoptionRevokedKeyAndSubkeys(t *testing.T) {
	b := fkNamed(t, "p384")
	// a key that is revoked: no issuer, no plan and no signature
	revoked := fkRead(t, adqFile(t, b, adqSpec{direct: []adqSig{{typ: 0x20, at: 50, extra: [][]byte{adqReason(2, "x")}}}, users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}}))
	if !revoked.SigningBasis().Revoked {
		t.Fatal("the kit's revoked key is not revoked")
	}
	sec, err := revoked.OpenSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sec.Wipe()
	if a, err := openpgp.NewAdoptedIssuer(revoked, sec.Signer()); !errors.Is(err, openpgp.ErrParams) || a != nil {
		t.Errorf("an issuer for a key that is revoked: %v", err)
	}
	if plan, err := openpgp.PlanAdoption(revoked, adqBase(adqA)); !errors.Is(err, openpgp.ErrParams) || plan != nil {
		t.Errorf("a plan for a key that is revoked: %v", err)
	}
	if _, err := openpgp.PlanKeyRevocation(revoked, adqTime, openpgp.Superseded); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("a revocation of a key that is revoked: %v", err)
	}
	fp := revoked.SigningBasis().Subkeys[0].Fingerprint
	if _, err := openpgp.PlanSubkeyRevocation(revoked, adqTime, fp, openpgp.Superseded); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("a subkey revocation of a key that is revoked: %v", err)
	}
	// a subkey that is revoked already, with its neighbour that is not
	file := adqFile(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	ps := fkSplit(t, file)
	cert := fkSplit(t, fkRead(t, file).Certificate())
	var subBody []byte
	for _, p := range cert {
		if p.Tag == 14 {
			subBody = p.Body
			break
		}
	}
	rev := fkPacket{2, adqSigned(t, b, "sub", 0x28, adqHashedArea(b, 60, [][]byte{adqReason(3, "x")}), fkSubpacket(16, false, b.ent.PrimaryKey.Fingerprint[12:]...), adqSHA256, subBody)}
	var withRev []fkPacket
	done := false
	for _, p := range ps {
		withRev = append(withRev, p)
		if p.Tag == 2 && !done && len(withRev) > 4 && withRev[len(withRev)-2].Tag == 7 {
			withRev = append(withRev, rev)
			done = true
		}
	}
	if !done {
		t.Fatal("the revocation is not placed")
	}
	k := fkRead(t, fkJoin(withRev...))
	subs := k.SigningBasis().Subkeys
	if len(subs) != 2 || !subs[0].Revoked && !subs[1].Revoked {
		t.Fatalf("the subkeys of the kit are %+v", subs)
	}
	for _, s := range subs {
		_, err := openpgp.PlanSubkeyRevocation(k, adqTime, s.Fingerprint, openpgp.Superseded)
		if s.Revoked == (err == nil) {
			t.Errorf("subkey revoked %v: the plan of its revocation gives %v", s.Revoked, err)
		}
	}
	// an entry with the digest of one subkey and the name of the other is refused
	sec2, err := k.OpenSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sec2.Wipe)
	a, err := openpgp.NewAdoptedIssuer(k, sec2.Signer())
	if err != nil {
		t.Fatal(err)
	}
	var live, dead string
	for _, s := range subs {
		if s.Revoked {
			dead = s.Fingerprint
		} else {
			live = s.Fingerprint
		}
	}
	entry, err := openpgp.PlanSubkeyRevocation(k, adqTime, live, openpgp.Retired)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, entry); err != nil || r == nil {
		t.Fatalf("the live subkey: %v", err)
	}
	bent := entry
	bent.Subject = dead
	if r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, bent); !errors.Is(err, openpgp.ErrParams) || r != nil {
		t.Errorf("the name of a subkey that is revoked: %v", err)
	}
	bent = entry
	bent.TBSSHA256[5] ^= 1
	if r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, bent); !errors.Is(err, openpgp.ErrParams) || r != nil {
		t.Errorf("an edited digest: %v", err)
	}
	if r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, func() openpgp.PlannedSignature {
		e, _ := openpgp.PlanKeyRevocation(k, adqTime, openpgp.Retired)
		return e
	}()); !errors.Is(err, openpgp.ErrParams) || r != nil {
		t.Errorf("a key revocation as a subkey revocation: %v", err)
	}
}

func TestAdoptionPlanOfARetirementSaysNoLongerValid(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "ed25519"), adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(11)}}}})
	p := adqBase(adqA)
	p.Retiring = []string{adqB}
	plan, ext := adqExtend(t, ak, p)
	last := plan.Signatures[len(plan.Signatures)-1]
	if last.Kind != openpgp.PlannedUserIDRevocation || last.Reason != (openpgp.Reason{Code: 32, Text: "no longer valid"}) || last.Type != 0x30 || last.Subject != adqB {
		t.Errorf("the retirement is %+v", last)
	}
	pk := adqParseSig(t, ext.Additions()[len(ext.Additions())-1].Signature())
	r, _ := pk.sub(29)
	if pk.typ != 0x30 || r.data[0] != 32 || string(r.data[1:]) != "no longer valid" {
		t.Errorf("the revocation packet says %d %q", pk.typ, r.data)
	}
}
