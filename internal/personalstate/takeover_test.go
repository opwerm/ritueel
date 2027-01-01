package personalstate_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

func tkRoles(st *personalstate.State) string {
	var out []string
	for _, k := range st.MainKeys {
		role := k.Label + " " + string(k.Role)
		if k.Active {
			role += " active"
		}
		out = append(out, role)
	}
	return strings.Join(out, ", ")
}

func TestTheStandbyTakesOverFromARevokedPublishedKey(t *testing.T) {
	var (
		day    = severaltest.Card{Name: "day", Serial: "7000001"}
		newDay = severaltest.Card{Name: "new-day", Serial: "7000002"}
	)
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.BindCard("B", "sign", "daily", day, false, mkNow)
	b.BindCard("B", "authenticate", "ssh", day, false, mkNow.Add(time.Hour))
	b.StoppedBind("B", "sign", "daily-2", day, mkNow.Add(2*time.Hour))
	b.StoppedMake("B", 1, mkNow.Add(3*time.Hour))
	before := mkState(t, b)
	old := before.Published()
	if old.Label != "B" || before.StandbyDue() || before.OldCard(day.Serial) {
		t.Fatalf("before: %s, %v", tkRoles(before), before.OldCards)
	}

	b.RevokeKey("B", openpgp.Compromised)
	st := mkState(t, b)
	p, former := st.Published(), st.MainKeys[1]
	if got := tkRoles(st); got != "A adopted, B former, C published active" {
		t.Fatalf("roles: %s", got)
	}
	if st.Label != "C" || st.Revoked || !former.Revoked || former.Reason != "compromised" {
		t.Errorf("the state %s %v, B %v %q", st.Label, st.Revoked, former.Revoked, former.Reason)
	}
	// C inherits no delegation of B, and every one of them is due.
	if len(p.Delegations) != 0 || !slices.Equal(former.Delegations, []string{"delegations/daily", "delegations/ssh"}) {
		t.Errorf("delegations: C %v, B %v", p.Delegations, former.Delegations)
	}
	due := st.DueUnderPublished(mkNow.AddDate(0, 0, 1))
	if due == nil || !slices.Equal(due.Capabilities, []string{"sign", "authenticate", "encrypt"}) || !slices.Equal(due.Delegations, former.Delegations) || !due.Standby || !st.StandbyDue() {
		t.Errorf("due: %+v", due)
	}
	// The end of the overlap and the day of the certification are those of the birth, for C as they were for B.
	if !p.OverlapUntil.Equal(old.OverlapUntil) || !p.CertifiedAt.Equal(severaltest.Born) || !p.MadeAt.Equal(old.MadeAt) {
		t.Errorf("C: overlap %s, certified %s, made %s", p.OverlapUntil, p.CertifiedAt, p.MadeAt)
	}
	r, err := st.RetirementAt(severaltest.Born.AddDate(1, 0, 0))
	if err != nil || r == nil || r.Under != "C" || !r.Over || len(r.Missing) != 3 {
		t.Errorf("retirement: %+v %v", r, err)
	}
	if !st.OldCard(day.Serial) {
		t.Errorf("the day card of B's time is not old: %v", st.OldCards)
	}
	// The stopped make and the stopped binding of B's time are not C's to finish, and the closed set is read.
	if e := st.EncryptionOf(p); e.Current != nil || len(e.Candidates) != 0 || e.Held != 1 {
		t.Errorf("C's encryption keys: %+v", e)
	}
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	read := 0
	for _, c := range st.Closed {
		if c.Set == "" {
			continue
		}
		cert, err := st.ClosedCertificate(fsys, c)
		if err != nil || !bytes.Equal(cert[:40], former.Certificate[:40]) {
			t.Errorf("the closed set %s is not read as B's: %v", c.Set, err)
		}
		read++
	}
	if read == 0 {
		t.Error("no closed set was read")
	}

	b.BindCard("C", "sign", "daily-3", newDay, false, mkNow.Add(4*time.Hour))
	st = mkState(t, b)
	if p = st.Published(); !slices.Equal(p.Delegations, []string{"delegations/daily-3"}) || st.OldCard(newDay.Serial) || !st.OldCard(day.Serial) {
		t.Errorf("after a binding under C: %v, old %v", p.Delegations, st.OldCards)
	}

	// The standby that is revoked leaves a published key, and a new standby is due.
	b2 := severaltest.New(t)
	b2.Adopt()
	b2.Birth()
	b2.RevokeKey("C", openpgp.Superseded)
	st = mkState(t, b2)
	if got := tkRoles(st); got != "A adopted, B published active, C standby" || !st.StandbyDue() {
		t.Errorf("a revoked standby: %s, due %v", got, st.StandbyDue())
	}
	// B revoked after its standby has nobody to take over: it stays published, and nothing is due under it.
	b2.RevokeKey("B", openpgp.Compromised)
	st = mkState(t, b2)
	if got := tkRoles(st); got != "A adopted, B published active, C standby" || !st.Revoked || st.StandbyDue() || st.DueUnderPublished(mkNow) != nil {
		t.Errorf("no successor: %s, revoked %v", got, st.Revoked)
	}
	// C was revoked while it was the standby, so it never took over.
	if st.MainKeys[2].TookOver {
		t.Error("a standby that was revoked first is said to have taken over")
	}
}

// The key that the person brought along ends by a record of revoke: beside born keys nothing else changes, and as the only key the
// bundle reads as one that has nothing to sign with.
func TestTheAdoptedKeyIsEnded(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("A", openpgp.Superseded)
	st := mkState(t, b)
	a := st.Adopted()
	if got := tkRoles(st); got != "A adopted, B published active, C standby" || !a.Revoked || a.Reason != "superseded" || !a.Ended || st.Revoked || st.StandbyDue() {
		t.Errorf("beside born keys: %s, %+v", got, a)
	}
	if st.MainKeys[1].Ended || st.MainKeys[2].Ended {
		t.Error("a born key reads as ended")
	}
	if r, err := st.RetirementAt(mkNow); r != nil || err != nil {
		t.Errorf("a retirement is due after the end: %+v %v", r, err)
	}
	b.BindCard("B", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, false, mkNow)
	if st = mkState(t, b); !st.Adopted().Ended {
		t.Error("a later ceremony forgets the end")
	}

	one := severaltest.New(t)
	one.Adopt()
	one.RevokeKey("A", openpgp.Compromised)
	st = mkState(t, one)
	a = st.Adopted()
	if got := tkRoles(st); got != "A adopted active" || !st.Revoked || a.Reason != "compromised" || !a.Ended || len(st.Sets) != 2 || st.Published() != nil {
		t.Errorf("the only key: %s, %d sets, %+v", got, len(st.Sets), a)
	}
	if last := st.Sets[1]; last.Kind != personalstate.KindTakeover || last.Kind.Words() != "a revocation of a main key" {
		t.Errorf("the set of the end is of %s", last.Kind.Words())
	}

	// An earlier way to show the end, with no record of revoke, still reads.
	old := mkBorn(t)
	old.SetRevocation("A", openpgp.Superseded)
	old.BindCard("B", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, false, mkNow)
	if a = mkState(t, old).Adopted(); !a.Revoked || a.Ended {
		t.Errorf("a set that shows the end alone: %+v", a)
	}
}

// A history that holds as many completed applies as are read is read after a takeover too: a revoke is not one of
// them, and history takes one for each born key at most.
func TestAFullHistoryIsReadAfterATakeover(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	for range personalstate.MaxCompletedApplies - 2 {
		b.ApplyNothing()
	}
	if st := mkState(t, b); st.CompletedApplies != personalstate.MaxCompletedApplies {
		t.Fatalf("%d completed applies", st.CompletedApplies)
	}
	b.RevokeKey("B", openpgp.Compromised)
	st, err := mkRead(t, b)
	if err != nil {
		t.Fatalf("after the takeover: %v", err)
	}
	if st.Label != "C" || st.CompletedApplies != personalstate.MaxCompletedApplies {
		t.Errorf("after the takeover: %s, %d completed applies", st.Label, st.CompletedApplies)
	}
	b.RevokeKey("C", openpgp.Compromised)
	if _, err := mkRead(t, b); err != nil {
		t.Errorf("after the second loss: %v", err)
	}
	b.ApplyNothing()
	if _, err := mkRead(t, b); !errors.Is(err, personalstate.ErrTooManyApplies) {
		t.Errorf("one apply more: %v", err)
	}
}

// With no key left to bind under, every card that was written under any main key stays old.
func TestEveryWrittenCardStaysOldWhenNoKeyIsLeft(t *testing.T) {
	var (
		bound  = severaltest.Card{Name: "bound-b", Serial: "7000001"}
		loaded = severaltest.Card{Name: "loaded-b", Serial: "7000002"}
		later  = severaltest.Card{Name: "bound-c", Serial: "7000003"}
	)
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.BindCard("B", "sign", "daily", bound, false, mkNow)
	b.Load(loaded, b.Make("B", 1, mkNow.Add(time.Hour)))
	b.RevokeKey("B", openpgp.Compromised)
	b.BindCard("C", "sign", "daily-2", later, false, mkNow.Add(2*time.Hour))
	if st := mkState(t, b); st.OldCard(later.Serial) || st.MainKeys[2].TookOver {
		t.Errorf("while C is published: %v", st.OldCards)
	}
	b.RevokeKey("C", openpgp.Compromised)
	st := mkState(t, b)
	for _, c := range []severaltest.Card{bound, loaded, later} {
		if !st.OldCard(c.Serial) {
			t.Errorf("the card %s is not old: %v", c.Name, st.OldCards)
		}
	}
	if !st.MainKeys[2].TookOver || st.MainKeys[1].TookOver {
		t.Errorf("took over: B %v, C %v", st.MainKeys[1].TookOver, st.MainKeys[2].TookOver)
	}
}

// A binding that stopped under B is not finished under C: its subkey stays bound under B, so it is never free, and C
// holds neither it nor its delegation.
func TestAStoppedBindingOfTheFormerKeyIsNotFinishedUnderTheNewOne(t *testing.T) {
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	fp := b.StoppedBind("B", "sign", "daily", day, mkNow)
	b.RevokeKey("B", openpgp.Compromised)
	st := mkState(t, b)
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	subkeys, err := st.BoundSubkeys(fsys)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(subkeys, func(s personalstate.BoundSubkey) bool { return s.Fingerprint == fp })
	if i < 0 || subkeys[i].Label != "B" || subkeys[i].ClosedSet == "" {
		t.Errorf("the subkey of the stopped binding: %d %+v", i, subkeys)
	}
	p := st.Published()
	due := st.DueUnderPublished(mkNow)
	if p.Label != "C" || len(p.Subkeys) != 0 || len(p.Delegations) != 0 || due == nil || len(due.Delegations) != 0 {
		t.Errorf("under C: %+v, due %+v", p, due)
	}
}

// The standby that took over is revoked too and there is no further one: the revoked B is published again, nothing is
// due under it, and a closed attempt of C's time is still read as C's.
func TestARevokedStandbyThatHadTakenOverLeavesNoKeyToBindUnder(t *testing.T) {
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("B", openpgp.Compromised)
	b.StoppedBind("C", "sign", "daily", day, mkNow)
	c := mkState(t, b).Published().Certificate
	b.RevokeKey("C", openpgp.Compromised)
	st := mkState(t, b)
	if got := tkRoles(st); got != "A adopted, B published active, C standby" || !st.Revoked || !st.MainKeys[2].Revoked {
		t.Fatalf("roles: %s, revoked %v", got, st.Revoked)
	}
	if st.StandbyDue() || st.DueUnderPublished(mkNow) != nil || st.NothingMissingUnderPublished(mkNow) {
		t.Errorf("due under a revoked key: %v %+v", st.StandbyDue(), st.DueUnderPublished(mkNow))
	}
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	read := 0
	for _, a := range st.Closed {
		if a.Set == "" {
			continue
		}
		cert, err := st.ClosedCertificate(fsys, a)
		if err != nil || !bytes.Equal(cert[:40], c[:40]) {
			t.Errorf("the closed set %s is not read as C's: %v", a.Set, err)
		}
		read++
	}
	if read != 1 {
		t.Errorf("%d closed sets were read", read)
	}
}

// The revocation stays: a later set that does not hold it is not read.
func TestALaterSetWithoutTheRevocationIsRefused(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	b.RevokeKey("B", openpgp.Compromised)
	mkState(t, b)
	b.Unrevoke("B")
	_, err := mkRead(t, b)
	var e *personalstate.Error
	if !errors.As(err, &e) || e.Report == nil {
		t.Fatalf("a later set without the revocation: %v", err)
	}
	if got := fmt.Sprintf("%+v", e.Report.Failing()); !strings.Contains(got, "does not hold every packet of the certificate") {
		t.Errorf("refused for another reason: %s", got)
	}
}

// The revocation stays: a set whose file was changed by hand is not read either.
func TestATakeoverIsNotUndoneByTakingTheRevocationOut(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	without := mkState(t, b).Published().Certificate
	b.RevokeKey("B", openpgp.Compromised)
	st := mkState(t, b)
	path := filepath.Join(b.Dir, st.SetDir, st.MainKeys[1].Fingerprint+".pgp")
	if err := os.WriteFile(path, without, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := mkRead(t, b)
	var e *personalstate.Error
	if !errors.As(err, &e) || e.Report == nil {
		t.Fatalf("a set without the revocation: %v", err)
	}
	got := fmt.Sprintf("%+v", e.Report.Failing())
	for _, want := range []string{"Code:file-digest Path:" + st.SetDir + "/" + st.MainKeys[1].Fingerprint + ".pgp", "does not have the digest that the record lists"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in the refusal: %s", want, got)
		}
	}
}
