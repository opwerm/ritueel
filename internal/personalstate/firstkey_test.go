package personalstate_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The bundle of a person who had no key before (record 0027): it starts with the birth of B and C, and both the record
// and the root.json of B say so.

func fkBorn(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.FirstBirth(nil)
	return b
}

func TestABundleThatStartsWithTheBirthOfItsKeys(t *testing.T) {
	st := mkState(t, fkBorn(t))
	if got := tkRoles(st); got != "B published active, C standby" {
		t.Fatalf("roles: %s", got)
	}
	p := st.Published()
	switch {
	case !st.NoEarlierKey || st.Adopted() != nil || st.AdoptedState() != st:
		t.Error("the state does not say that there was no earlier key")
	case st.Label != "B" || st.Fingerprint != p.Fingerprint || st.CertificateSHA256 != p.CertificateSHA256 || len(st.UserIDs) != 1:
		t.Errorf("the members are not of the published key: %s %s %q", st.Label, st.Fingerprint, st.UserIDs)
	case !st.AdoptedAt.Equal(severaltest.Born) || st.Test:
		t.Errorf("started at %s, test %v", st.AdoptedAt, st.Test)
	case len(st.Sets) != 1 || st.Changes != 0 || st.Sets[0].Kind != personalstate.KindBirth || st.Sets[0].Folder != st.Adoption || st.Sets[0].CertificateSHA256 != p.CertificateSHA256 || st.SetDir != st.Sets[0].Dir:
		t.Errorf("sets %+v, %d changes, started by %s", st.Sets, st.Changes, st.Adoption)
	case st.Facts.Phase() != personalstate.PhaseBorn || st.Facts.Adoptions != 0 || st.Facts.FirstBirths != 1:
		t.Errorf("facts %+v", st.Facts)
	case !p.CertifiedAt.IsZero() || !p.OverlapUntil.IsZero() || len(st.OldCards) != 0:
		t.Errorf("an earlier key is said: %+v, old cards %q", p, st.OldCards)
	}
	// nothing is to retire, and nothing was replaced
	late := severaltest.Born.AddDate(1, 0, 0)
	if r, err := st.RetirementAt(late); r != nil || err != nil {
		t.Errorf("%+v %v", r, err)
	}
	if replaced, err := st.ReplacedAt(late); replaced || err != nil {
		t.Errorf("replaced %v %v", replaced, err)
	}
	d := st.DueUnderPublished(mkNow)
	if d == nil || d.Label != "B" || strings.Join(d.Capabilities, " ") != "sign authenticate encrypt" || len(d.Delegations) != 0 || !d.Encryption || d.Standby {
		t.Errorf("due: %+v", d)
	}
}

func TestTheLifeOfABundleThatStartsWithABirth(t *testing.T) {
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	b := fkBorn(t)
	b.BindCard("B", "sign", "daily", day, false, mkNow)
	key := b.Make("B", 1, mkNow.Add(time.Hour))
	b.Load(day, key)
	st := mkState(t, b)
	if d := st.DueUnderPublished(mkNow.Add(2 * time.Hour)); strings.Join(d.Capabilities, " ") != "authenticate" || d.Encryption {
		t.Errorf("due: %+v", d)
	}
	if len(st.OldCards) != 0 || !slices.Equal(st.Published().Delegations, []string{"delegations/daily"}) || st.EncryptionOf(st.Published()).Current == nil {
		t.Errorf("old cards %q, delegations %q", st.OldCards, st.Published().Delegations)
	}

	b.RevokeKey("B", openpgp.Compromised)
	st = mkState(t, b)
	if got := tkRoles(st); got != "B former, C published active" || !st.StandbyDue() || !slices.Equal(st.OldCards, []string{day.Serial}) {
		t.Fatalf("roles: %s, standby due %v, old cards %q", got, st.StandbyDue(), st.OldCards)
	}
	if last := st.Sets[len(st.Sets)-1]; last.CertificateSHA256 != st.Published().CertificateSHA256 || !st.AdoptedAt.Equal(severaltest.Born) {
		t.Errorf("the newest set %+v, started at %s", last, st.AdoptedAt)
	}

	sbNew(t, b, severaltest.Standby{Label: "D", By: "C"})
	if got := tkRoles(mkState(t, b)); got != "B former, C published active, D standby" {
		t.Errorf("roles: %s", got)
	}
}

// A bundle is without an earlier key only because it says so.
func TestABirthThatDoesNotSayThatThereWasNoKeyIsNoStart(t *testing.T) {
	b := severaltest.New(t)
	b.FirstBirth(func(r *files.Record) { r.NoEarlierKey = false })
	sbRefused(t, b, "the record does not say so")

	b = severaltest.New(t)
	b.EditRoot = func(r *files.RootJSON) {
		if r.NoEarlierKey { // the adopted key A is named, and the bundle does not hold it
			r.NoEarlierKey, r.VouchedBy, r.Vouches = false, "A", &files.Vouches{OpenPGPSHA256: files.Digest([]byte("x"))}
		}
	}
	b.FirstBirth(nil)
	sbRefused(t, b, "not exactly one root.json that it lists says so")
}

func TestABornRootFileIsHeldToTheFirstBirth(t *testing.T) {
	for words, edit := range map[string]func(*files.RootJSON){
		"test mark of the first main key": func(r *files.RootJSON) { r.Test = r.Label == "C" },
		"creation time":                   func(r *files.RootJSON) { r.OpenPGPCreated = severaltest.Born.Format(time.RFC3339) },
		"revocations":                     func(r *files.RootJSON) { r.Revocations[files.ReasonCompromised] = files.Digest([]byte("other")) },
	} {
		t.Run(words, func(t *testing.T) {
			b := severaltest.New(t)
			b.EditRoot = edit
			b.FirstBirth(nil)
			if _, err := mkRead(t, b); err == nil || !strings.Contains(err.Error(), words) {
				t.Errorf("%v", err)
			}
		})
	}
	b := severaltest.New(t)
	b.EditRoot = func(r *files.RootJSON) { r.Test = true }
	b.FirstBirth(nil)
	if !mkState(t, b).Test {
		t.Error("the state of test keys does not say so")
	}
}

// An adoption beside such a birth is refused by the check of the history, and the facts alone do not take it either.
func TestAnAdoptionAndAFirstBirthAreNotJudged(t *testing.T) {
	for name, f := range map[string]personalstate.Facts{
		"an adoption and a first birth": {Adoptions: 1, FirstBirths: 1, Changes: 1},
		"two first births":              {FirstBirths: 2, Changes: 2},
		"another kind":                  {FirstBirths: 1, Changes: 1, Others: 1},
	} {
		if !f.NotJudged() || f.Phase() != personalstate.PhaseOtherKind {
			t.Errorf("%s: phase %s", name, f.Phase())
		}
	}
	born := personalstate.Facts{FirstBirths: 1, Changes: 3, Closes: 2}
	if born.NotJudged() || born.Phase() != personalstate.PhaseBorn || born.Phase().String() != "born" || born.Phase().Adopted() {
		t.Errorf("a first birth: phase %s", born.Phase())
	}
	if (&personalstate.Facts{FirstBirths: 1, Changes: 1, Open: []string{"x"}}).Phase() != personalstate.PhaseOpen {
		t.Error("an open attempt is not said first")
	}
}

func TestAFileThatNoRecordListsBesideAFirstBirth(t *testing.T) {
	b := fkBorn(t)
	quWrite(t, b.Dir+"/roots/B/note.txt", []byte("x"))
	_, err := mkRead(t, b)
	var e *personalstate.Error
	if !errors.As(err, &e) || e.Stage != personalstate.StageFiles || !strings.Contains(e.Reason, "no ceremony record lists") {
		t.Errorf("%v", err)
	}
}
