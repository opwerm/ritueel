package personalstate_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

// sbNew writes the birth of one standby key, with the switch of the keys on root cards on until the test ends.
func sbNew(t *testing.T, b *severaltest.Bundle, s severaltest.Standby) {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	b.NewStandby(s)
}

// sbRefused holds the read of the bundle to a refusal of the history that says each of the words.
func sbRefused(t *testing.T, b *severaltest.Bundle, words ...string) {
	t.Helper()
	_, err := mkRead(t, b)
	var e *personalstate.Error
	if !errors.As(err, &e) || e.Report == nil {
		t.Fatalf("not refused by the history: %v", err)
	}
	got := fmt.Sprintf("%+v", e.Report.Failing())
	for _, w := range words {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in the refusal: %s", w, got)
		}
	}
}

// sbBorn is a bundle after the birth of B and C, with the key revoked.
func sbBorn(t *testing.T, revoked string) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	if revoked != "" {
		b.RevokeKey(revoked, openpgp.Compromised)
	}
	return b
}

func TestANewStandbyAfterATakeoverCanTakeOverToo(t *testing.T) {
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	b := sbBorn(t, "")
	b.BindCard("B", "sign", "daily", day, false, mkNow)
	b.RevokeKey("B", openpgp.Compromised)
	before := mkState(t, b)
	old := before.Published()
	later := severaltest.Born.AddDate(1, 0, 0)
	retirement, err := before.RetirementAt(later)
	if err != nil || !before.StandbyDue() {
		t.Fatalf("before: %v %s", err, tkRoles(before))
	}

	sbNew(t, b, severaltest.Standby{Label: "D", By: "C"})
	st := mkState(t, b)
	if got := tkRoles(st); got != "A adopted, B former, C published active, D standby" {
		t.Fatalf("roles: %s", got)
	}
	p, d := st.Published(), st.MainKeys[3]
	if st.StandbyDue() || st.DueUnderPublished(later).Standby || len(d.Delegations) != 0 || d.CardSerial != severaltest.Serial || d.Revoked {
		t.Errorf("D: due %v, %+v", st.StandbyDue(), d)
	}
	if !p.OverlapUntil.Equal(old.OverlapUntil) || !p.CertifiedAt.Equal(old.CertifiedAt) || !slices.Equal(p.Delegations, old.Delegations) ||
		!slices.Equal(st.OldCards, before.OldCards) {
		t.Errorf("C changed: %+v", p)
	}
	b.BindCard("C", "sign", "new-daily", severaltest.Card{Name: "new-day", Serial: "7000002"}, false, severaltest.Reborn.Add(time.Hour))

	b.RevokeKey("C", openpgp.Compromised)
	st = mkState(t, b)
	if got := tkRoles(st); got != "A adopted, B former, C former, D published active" {
		t.Fatalf("roles after the second takeover: %s", got)
	}
	got, err := st.RetirementAt(later)
	if err != nil || got == nil || !got.OverlapEnds.Equal(retirement.OverlapEnds) || got.Under != "D" {
		t.Errorf("retirement: %+v, before %+v, %v", got, retirement, err)
	}
	if !st.StandbyDue() || len(st.Published().Delegations) != 0 {
		t.Errorf("after: %v %v", st.StandbyDue(), st.Published().Delegations)
	}
}

func TestANewStandbyAfterARevokedStandby(t *testing.T) {
	b := sbBorn(t, "C")
	if !mkState(t, b).StandbyDue() {
		t.Fatal("no standby is due")
	}
	sbNew(t, b, severaltest.Standby{Label: "D", By: "B"})
	st := mkState(t, b)
	if got := tkRoles(st); got != "A adopted, B published active, C standby, D standby" || st.StandbyDue() {
		t.Fatalf("roles: %s", got)
	}
	b.RevokeKey("B", openpgp.Compromised)
	if got := tkRoles(mkState(t, b)); got != "A adopted, B former, C standby, D published active" {
		t.Fatalf("roles: %s", got)
	}
}

func TestANewStandbyNeedsNoCertificationOfARevokedAdoptedKey(t *testing.T) {
	b := sbBorn(t, "B")
	b.SetRevocation("A", openpgp.Superseded)
	b.ApplyNothing()
	sbNew(t, b, severaltest.Standby{Label: "D", By: "C"})
	b.RevokeKey("C", openpgp.Compromised)
	st := mkState(t, b)
	if got := tkRoles(st); got != "A adopted, B former, C former, D published active" || !st.Adopted().Revoked || !st.Published().CertifiedAt.IsZero() {
		t.Fatalf("roles: %s, certified %s", got, st.Published().CertifiedAt)
	}
}

func TestTheVouchOfTheAdoptedKey(t *testing.T) {
	t.Run("needed while A is not revoked", func(t *testing.T) {
		b := sbBorn(t, "C")
		sbNew(t, b, severaltest.Standby{Label: "D", By: "B", NoAdopted: true})
		sbRefused(t, b, "has no vouch file of the key D by the adopted key")
	})
	t.Run("of the first published key, also when A is revoked", func(t *testing.T) {
		b := sbBorn(t, "")
		b.SetRevocation("A", openpgp.Superseded)
		b.ApplyNothing()
		b.Uncertify("A", "B")
		b.ApplyNothing()
		sbRefused(t, b, "has no vouch file of the key B by the adopted key")
	})
	t.Run("made after the revocation of A", func(t *testing.T) {
		b := sbBorn(t, "C")
		b.SetRevocation("A", openpgp.Superseded)
		b.ApplyNothing()
		sbNew(t, b, severaltest.Standby{Label: "D", By: "B", RevokedAdopted: true})
		sbRefused(t, b, "by a key that is revoked in this set")
	})
}

func TestABirthOfOneKeyThatIsRefused(t *testing.T) {
	const noLive = "a standby that is not revoked stood already"
	for name, c := range map[string]struct {
		revoked []string
		standby severaltest.Standby
		change  func(b *severaltest.Bundle)
		words   string
	}{
		"while a standby lives":            {nil, severaltest.Standby{Label: "D", By: "B"}, nil, noLive},
		"certified by a former key":        {[]string{"B"}, severaltest.Standby{Label: "D", By: "B"}, nil, "more than one standby that could take its place"},
		"certified by a revoked standby":   {[]string{"C"}, severaltest.Standby{Label: "D", By: "C"}, nil, "the published key did not vouch for"},
		"certified by a revoked published": {[]string{"C", "B"}, severaltest.Standby{Label: "D", By: "B"}, nil, "was revoked before it"},
		"certified by the adopted key":     {[]string{"C"}, severaltest.Standby{Label: "D", By: "A"}, nil, "a second published key"},
		"another certificate changed": {[]string{"C"}, severaltest.Standby{Label: "D", By: "B"},
			func(b *severaltest.Bundle) { b.AddSubkey("B", mkNow) }, "changes the certificate of another key"},
		"another vouch added": {[]string{"C"}, severaltest.Standby{Label: "D", By: "B"},
			func(b *severaltest.Bundle) { b.AddVouch("C", "B") }, "does not add the vouch files of the new key alone"},
		"a second key without a birth": {[]string{"C"}, severaltest.Standby{Label: "D", By: "B", Edit: func(r *files.Record) {
			r.Applied = append(r.Applied, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/E"})
		}}, nil, "a birth of main keys lists the root.json of each of its keys"},
	} {
		t.Run(name, func(t *testing.T) {
			b := sbBorn(t, "")
			for _, k := range c.revoked {
				b.RevokeKey(k, openpgp.Compromised)
			}
			if c.change != nil {
				c.change(b)
			}
			sbNew(t, b, c.standby)
			sbRefused(t, b, c.words)
		})
	}
}

func TestABirthOfOneKeyIsNotTheFirstBirth(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	sbNew(t, b, severaltest.Standby{Label: "B", By: "A"})
	sbRefused(t, b, "the set holds no standby that the published key vouched for")
}

func TestALaterSetWithoutTheNewStandbyIsRefused(t *testing.T) {
	b := sbBorn(t, "C")
	sbNew(t, b, severaltest.Standby{Label: "D", By: "B"})
	fp := b.Fingerprint("D")
	b.Drop("D")
	b.ApplyNothing()
	sbRefused(t, b, "does not hold the born key "+fp, "does not hold the key "+fp)
}

func TestEveryFileOfANewStandbyIsHeld(t *testing.T) {
	b := sbBorn(t, "C")
	sbNew(t, b, severaltest.Standby{Label: "D", By: "B"})
	st := mkState(t, b)
	fp := b.Fingerprint("D")
	paths := []string{
		st.SetDir + "/" + fp + ".pgp", st.SetDir + "/" + fp + ".asc", st.SetDir + "/vouches/openpgp-D-by-B.pgp", st.SetDir + "/vouches/openpgp-D-by-A.pgp",
		"roots/D/root.json",
	}
	attested, err := filepath.Glob(filepath.Join(b.Dir, "roots", "D", "attestation", "*"))
	if err != nil || len(attested) == 0 {
		t.Fatal(attested, err)
	}
	for _, a := range attested {
		rel, err := filepath.Rel(b.Dir, a)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.ToSlash(rel))
	}
	for _, p := range paths {
		at := filepath.Join(b.Dir, filepath.FromSlash(p))
		was, err := os.ReadFile(at)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, append(slices.Clone(was), 'x'), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := mkRead(t, b); err == nil {
			t.Errorf("%s was changed and is read", p)
		}
		if err := os.WriteFile(at, was, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mkState(t, b)
}

func TestAStoppedBirthOfAStandbyIsNoState(t *testing.T) {
	b := sbBorn(t, "C")
	before := mkState(t, b)
	sbNew(t, b, severaltest.Standby{Label: "D", By: "B", Stopped: true})
	st := mkState(t, b)
	f := st.Facts
	if tkRoles(st) != tkRoles(before) || st.SetDir != before.SetDir || !st.StandbyDue() {
		t.Errorf("the stopped birth changed the state: %s %s", tkRoles(st), st.SetDir)
	}
	if !slices.Equal(f.ClosedLabels, []string{"D"}) || len(f.HalfBorn) != 1 || f.HalfBorn[0].Label != "D" || len(st.Closed) != 1 || !st.Closed[0].Birth || st.Closed[0].Settled {
		t.Errorf("the facts: %v %+v %+v", f.ClosedLabels, f.HalfBorn, st.Closed)
	}

	// A birth in the same slot of another card leaves the key of the stopped one where it is.
	b.EditRoot = func(r *files.RootJSON) { r.StoreRef.Serial = "7654321" }
	sbNew(t, b, severaltest.Standby{Label: "E", By: "B"})
	st = mkState(t, b)
	if st.StandbyDue() || len(st.Facts.HalfBorn) != 1 || st.Facts.HalfBorn[0].Label != "D" || st.Closed[0].Settled {
		t.Errorf("after a birth on another card: %s %+v", tkRoles(st), st.Facts.HalfBorn)
	}
	// One on that card settles it.
	b.EditRoot = nil
	b.RevokeKey("E", openpgp.Compromised)
	sbNew(t, b, severaltest.Standby{Label: "F", By: "B"})
	st = mkState(t, b)
	if len(st.Facts.HalfBorn) != 0 || !st.Closed[0].Settled {
		t.Errorf("after a birth on that card: %+v %+v", st.Facts.HalfBorn, st.Closed)
	}
}

// A completed birth on the same card settles only the slot that it used.
func TestABirthInAnotherSlotLeavesTheStoppedKeyListed(t *testing.T) {
	b := sbBorn(t, "C")
	sbNew(t, b, severaltest.Standby{Label: "D", By: "B", Stopped: true}) // slot 83
	b.EditRoot = func(r *files.RootJSON) { r.StoreRef.Row = 3 }          // slot 87
	sbNew(t, b, severaltest.Standby{Label: "E", By: "B"})
	st := mkState(t, b)
	h := st.Facts.HalfBorn
	if len(h) != 1 || h[0].Label != "D" || h[0].Serial != severaltest.Serial || h[0].Slot != "83" || st.Closed[0].Settled {
		t.Errorf("after a birth in another slot: %+v %+v", h, st.Closed)
	}
}
