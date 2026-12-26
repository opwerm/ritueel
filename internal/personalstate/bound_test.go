package personalstate_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

var (
	oldDay  = severaltest.Card{Name: "day-old", Serial: "1111"}
	oldTwo  = severaltest.Card{Name: "day-two", Serial: "2222"}
	newDay  = severaltest.Card{Name: "day-new", Serial: "3333"}
	lostDay = severaltest.Card{Name: "day-lost", Serial: "4444"}
)

func bkSubkeys(t *testing.T, b *severaltest.Bundle, st *personalstate.State) map[string]personalstate.BoundSubkey {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	list, err := st.BoundSubkeys(fsys)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]personalstate.BoundSubkey{}
	for _, s := range list {
		out[s.Fingerprint] = s
	}
	if len(out) != len(list) {
		t.Errorf("a subkey is listed twice: %+v", list)
	}
	return out
}

// mkOld is a bundle that was born after the adopted key bound a subkey on a card, made an encryption key, loaded it
// on a second card, and stopped a binding for a third one after it wrote its set.
func mkOld(t *testing.T) (b *severaltest.Bundle, bound, closed string) {
	t.Helper()
	b = severaltest.New(t)
	b.Adopt()
	at := severaltest.Adopted
	bound = b.BindCard("A", "sign", "signing", oldDay, false, at.Add(time.Hour))
	key := b.Make("A", 1, at.Add(2*time.Hour))
	b.Load(oldTwo, key)
	closed = b.StoppedBind("A", "authenticate", "ssh", lostDay, at.Add(3*time.Hour))
	b.Birth()
	return b, bound, closed
}

func TestEverySubkeyOfEveryMainKeyIsBound(t *testing.T) {
	b, bound, closed := mkOld(t)
	st := mkState(t, b)
	// B is the active key and has no subkey yet: what A bound is still listed
	if st.Label != "B" || len(st.Subkeys) != 0 {
		t.Fatalf("%s %+v", st.Label, st.Subkeys)
	}
	got := bkSubkeys(t, b, st)
	if len(got) != 3 || got[bound].Label != "A" || got[bound].ClosedSet != "" || got[bound].PublicKeySHA256 == "" {
		t.Errorf("%+v", got)
	}
	if c := got[closed]; c.Label != "A" || !strings.HasPrefix(c.ClosedSet, "4-") || c.PublicKeySHA256 == "" {
		t.Errorf("the closed set of the time of A: %+v", c)
	}
	after := b.BindCard("B", "sign", "signing-2", newDay, true, mkNow)
	got = bkSubkeys(t, b, mkState(t, b))
	if len(got) != 4 || got[after].Label != "B" || got[bound].Label != "A" {
		t.Errorf("%+v", got)
	}
}

func TestAClosedSetIsReadForTheKeyThatWasActiveInIt(t *testing.T) {
	b, _, closedOfA := mkOld(t)
	closedOfB := b.StoppedBind("B", "sign", "signing-2", newDay, mkNow)
	st := mkState(t, b)
	got := bkSubkeys(t, b, st)
	if got[closedOfA].Label != "A" || got[closedOfB].Label != "B" || got[closedOfB].ClosedSet == "" {
		t.Errorf("%+v", got)
	}
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	if len(st.Closed) != 2 {
		t.Fatalf("%+v", st.Closed)
	}
	for i, label := range []string{"A", "B"} {
		cert, err := st.ClosedCertificate(fsys, st.Closed[i])
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		of := st.MainKeys[i].OwnCertificate
		if len(cert) <= len(of) || string(cert[:40]) != string(of[:40]) {
			t.Errorf("the certificate of %s", label)
		}
	}
}

func TestAClosedSetThatCannotBeReadHidesNoBoundKey(t *testing.T) {
	b, _, _ := mkOld(t)
	st := mkState(t, b)
	pgp, err := filepath.Glob(filepath.Join(b.Dir, "trust", "4-*", b.Fingerprint("A")+".pgp"))
	if err != nil || len(pgp) != 1 {
		t.Fatal(pgp, err)
	}
	quWrite(t, pgp[0], st.Adopted().Certificate)
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	if _, err := st.BoundSubkeys(fsys); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("%v", err)
	}
}

func TestTheOldCards(t *testing.T) {
	b, _, _ := mkOld(t)
	// the cards of a completed binding, of a load and of a stopped binding; no wanted file of them stands today
	want := []string{"1111", "2222", "4444"}
	if got := mkState(t, b).OldCards; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	// what runs under the published key makes no card old
	b.BindCard("B", "sign", "signing-2", newDay, true, mkNow)
	b.BindCard("B", "authenticate", "ssh-2", newDay, false, mkNow.Add(time.Hour))
	b.StoppedBind("B", "sign", "signing-3", newDay, mkNow.Add(2*time.Hour))
	key := b.Make("B", 2, mkNow.Add(3*time.Hour))
	b.Load(newDay, key)
	b.StoppedLoad(newDay, key)
	st := mkState(t, b)
	if !slices.Equal(st.OldCards, want) {
		t.Errorf("%q", st.OldCards)
	}
	if !st.OldCard("001111") || st.OldCard("3333") {
		t.Error("OldCard")
	}
}

func TestAStoppedLoadOfTheAdoptedKeyMakesItsCardOld(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	key := b.Make("A", 1, severaltest.Adopted.Add(time.Hour))
	b.StoppedLoad(oldDay, key)
	b.Birth()
	if got := mkState(t, b).OldCards; !slices.Equal(got, []string{"1111"}) {
		t.Errorf("%q", got)
	}
}

func TestACardFileCopyThatChangedIsNotBelieved(t *testing.T) {
	b, _, _ := mkOld(t)
	copies, err := filepath.Glob(filepath.Join(b.Dir, "history", "*", "wanted", "want", "cards", "day-old.yaml"))
	if err != nil || len(copies) != 1 {
		t.Fatal(copies, err)
	}
	data, err := os.ReadFile(copies[0])
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, copies[0], []byte(strings.Replace(string(data), "1111", "9999", 1)))
	if st, err := mkRead(t, b); err == nil {
		t.Errorf("%q", st.OldCards)
	}
}

func TestTheEncryptionKeyOfEachMainKey(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	first := b.Make("A", 1, severaltest.Adopted.Add(time.Hour))
	second := b.Make("A", 2, severaltest.Adopted.Add(2*time.Hour))
	stopped := b.StoppedMake("A", 3, severaltest.Adopted.Add(3*time.Hour))
	b.Birth()
	st := mkState(t, b)
	a, p := st.EncryptionOf(st.Adopted()), st.EncryptionOf(st.Published())
	if a.Current == nil || a.Current.Fingerprint != second.Fingerprint || len(a.Replaced) != 1 || a.Replaced[0].Fingerprint != first.Fingerprint ||
		len(a.Candidates) != 1 || a.Candidates[0].Fingerprint != stopped.Fingerprint {
		t.Errorf("of A: %+v", a)
	}
	// nothing of A is of B
	if p.Current != nil || p.Replaced != nil || p.Candidates != nil || p.Held != 3 {
		t.Errorf("of B: %+v", p)
	}
	own := b.Make("B", 4, mkNow)
	left := b.StoppedMake("B", 5, mkNow.Add(time.Hour))
	st = mkState(t, b)
	a, p = st.EncryptionOf(st.Adopted()), st.EncryptionOf(st.Published())
	if p.Current == nil || p.Current.Fingerprint != own.Fingerprint || p.Replaced != nil || len(p.Candidates) != 1 || p.Candidates[0].Fingerprint != left.Fingerprint {
		t.Errorf("of B: %+v", p)
	}
	if a.Current == nil || a.Current.Fingerprint != second.Fingerprint || a.Candidates != nil {
		t.Errorf("of A: %+v", a)
	}
}

func TestABackupOfTheAdoptedKeyIsNotFinishedUnderThePublishedOne(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	stopped := b.StoppedMake("A", 1, severaltest.Adopted.Add(time.Hour))
	b.Birth()
	b.FinishMake("B", stopped, mkNow)
	if _, err := mkRead(t, b); err == nil || !strings.Contains(err.Error(), "no stopped make") {
		t.Errorf("%v", err)
	}
}

func TestWhatIsDueIsCountedByCapability(t *testing.T) {
	b, _, _ := mkOld(t)
	d := mkState(t, b).DueUnderPublished(mkNow)
	if strings.Join(d.Capabilities, " ") != "sign authenticate encrypt" || !slices.Equal(d.Delegations, []string{"delegations/signing"}) {
		t.Fatalf("%+v", d)
	}
	// new names under B: the name that A bound stays unbound, and nothing is due
	b.BindCard("B", "sign", "signing-2", newDay, true, mkNow.Add(-3*time.Hour))
	b.BindCard("B", "authenticate", "ssh-2", newDay, true, mkNow.Add(-2*time.Hour))
	b.Make("B", 2, mkNow.Add(-time.Hour))
	st := mkState(t, b)
	if d := st.DueUnderPublished(mkNow); len(d.Capabilities) != 0 || len(d.Delegations) != 0 || d.Encryption {
		t.Errorf("%+v", d)
	}
	// an ended binding is due again
	if d := st.DueUnderPublished(mkNow.AddDate(2, 0, 0)); len(d.Capabilities) != 3 {
		t.Errorf("%+v", d)
	}
	r, err := st.RetirementAt(mkNow.AddDate(0, 6, 0))
	if err != nil || len(r.Missing) != 0 || !r.Over {
		t.Errorf("%+v %v", r, err)
	}
}
