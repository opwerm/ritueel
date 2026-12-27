package ceremony

// The plans after a takeover: B is revoked and C is the published key. The names start with TestAfterATakeover, and the helpers with pb.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

// pbTakeover is pbNew with B revoked; before runs after the birth, under B. The wanted files are not edited yet.
func pbTakeover(t *testing.T, before func(b *severaltest.Bundle)) *pbW {
	t.Helper()
	w := pbNew(t, func(b *severaltest.Bundle) { b.Overlap = "2026-09-01" })
	if before != nil {
		before(w.b)
	}
	w.b.RevokeKey("B", openpgp.Compromised)
	return w
}

// pbEntries are the entries of B and C as they are before a takeover, and of C as it is after one.
const (
	pbEntryB     = `  - {label: B, role: published, card: root-1, replaces: A, overlap_until: "2026-09-01", user_ids: [quokka@example.org]}` + "\n"
	pbEntryC     = `  - {label: C, role: standby, card: root-2, user_ids: [quokka@example.org]}` + "\n"
	pbEntryCNow  = `  - {label: C, role: published, card: root-2, replaces: A, overlap_until: "2026-09-01", user_ids: [quokka@example.org]}` + "\n"
	pbEntryOverB = `  - {label: B, role: published, card: root-2, replaces: A, overlap_until: "2026-09-01", user_ids: [quokka@example.org]}` + "\n"
)

// takenOver writes the root file that a takeover leaves, with entries in place of that of C.
func (w *pbW) takenOver(generation int, entries string) {
	w.t.Helper()
	w.root(generation)
	p := filepath.Join(w.b.Dir, "want", "roots", "openpgp.yaml")
	data, err := os.ReadFile(p)
	if err != nil {
		w.t.Fatal(err)
	}
	text := strings.Replace(string(data), pbEntryB, "", 1)
	text = strings.Replace(text, pbEntryC, entries, 1)
	w.write("want/roots/openpgp.yaml", text)
}

func TestAfterATakeoverTheRootFileSaysWhatIsLeft(t *testing.T) {
	w := pbTakeover(t, nil)
	says := []string{"key B is revoked, and key C is the published key now", "Take every revoked key that was published (B) out of keys",
		`Give key C role: published, card: root-2, replaces: A and overlap_until: "2026-09-01"`, "Keep key A with role: adopted and fingerprint: " + w.b.Fingerprint("A"),
		"and list no other key: this version does not make a new standby yet"}
	refused := func(name string) {
		t.Helper()
		found, err := w.find(nil)
		if err == nil {
			t.Errorf("%s: applies %v", name, found.Applies)
			return
		}
		var bad *wanted.Error
		if !errors.As(err, &bad) {
			t.Errorf("%s: no fault of a wanted file: %v", name, err)
		}
		pbHas(t, err.Error(), append(says, "nothing was written")...)
	}
	// the file as it was before the takeover
	refused("not edited")
	for name, entries := range map[string]string{
		"another overlap_until":   strings.Replace(pbEntryCNow, "2026-09-01", "2026-10-01", 1),
		"another label published": pbEntryOverB,
		"C on another card":       strings.Replace(pbEntryCNow, "root-2", "root-1", 1),
	} {
		w.takenOver(0, entries)
		refused(name)
	}
	// B still there, as the standby
	w.takenOver(0, pbEntryCNow+strings.Replace(pbEntryC, "label: C, role: standby, card: root-2", "label: B, role: standby, card: root-1", 1))
	refused("B as the standby")
	// C as asked, and one key too many: a new standby that a person added
	w.takenOver(0, pbEntryCNow+strings.Replace(pbEntryC, "label: C, role: standby, card: root-2", "label: D, role: standby, card: root-1", 1))
	refused("a new standby D")
	// C still a standby and no published key: the reader of the root file says what to do
	w.takenOver(0, pbEntryC)
	if _, err := w.find(nil); err == nil || !strings.Contains(err.Error(), "after a takeover, give this key the role published") {
		t.Errorf("C still a standby: %v", err)
	}
	w.takenOver(0, pbEntryCNow)
	if found := w.mustFind(); !found.Nothing() || found.Key.Published().Label != "C" {
		t.Errorf("the edited file: %v, %v", found.Applies, found.LeavesOut)
	}
}

func TestAfterATakeoverANameOfTheFormerKeyIsNotUsedAgain(t *testing.T) {
	PlanCardSetups(t, false)
	old := severaltest.Card{Name: "day-b", Serial: pbDaySerial}
	w := pbTakeover(t, func(b *severaltest.Bundle) { b.BindCard("B", "sign", "daily", old, true, pbNow) })
	w.now = pbNow.Add(time.Hour)
	w.takenOver(0, pbEntryCNow)
	w.dayCard("day-b", pbDaySerial)
	w.delegation("daily", "day-b", true)
	// what was written for the old card stays, and plans nothing
	if found := w.mustFind(); !found.Nothing() {
		t.Errorf("the card of B plans %v", found.Applies)
	}
	// the name is not used for a card that is not old
	w.dayCard("day-c", pbOtherSerial)
	w.delegation("daily", "day-c", true)
	_, err := w.find(nil)
	pbRefused(t, err, ReasonNameBound, "delegations/daily", "bound under an earlier main key", "a new name")
	// the old card itself is refused for a new name
	if err := os.Remove(filepath.Join(w.b.Dir, "want", "delegations", "daily.yaml")); err != nil {
		t.Fatal(err)
	}
	w.delegation("fresh", "day-b", true)
	_, err = w.find(nil)
	pbRefused(t, err, ReasonOldCard, "the delegation fresh", "for a key of an earlier main key")
	// a new name on the new card is bound under C
	w.delegation("fresh", "day-c", true)
	p, err := w.bindingPlan()
	if err != nil {
		t.Fatal(err)
	}
	if p.Bindings.Fingerprint != w.b.Fingerprint("C") || p.Bindings.RootCard == nil || p.Bindings.RootCard.Serial != pbStandbySerial {
		t.Errorf("the bindings: %+v", p.Bindings)
	}
}

func TestAfterATakeoverARequestOfTheFormerKeyIsRefused(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbNew(t, nil)
	before := w.mustFind().Key.Published().OwnCertificate
	w.b.RevokeKey("B", openpgp.Compromised)
	w.now = pbNow.Add(time.Hour)
	w.takenOver(0, pbEntryCNow)
	w.dayCard("day-new", pbDaySerial)
	w.delegation("work", "day-new", false)
	r := exporttest.Request(t, before, "sign", w.now.Add(-time.Minute))
	w.write("requests/work/work.proof.json", string(r.Proof))
	w.write("requests/work/work.subkey.pgp", string(r.Subkey))
	_, err := w.bindingPlan()
	pbRefused(t, err, ReasonRequestRefused, "was made for an earlier main key", "the published key C signs now", "a new name")
}

func TestAfterATakeoverAStoppedMakeOfTheFormerKeyIsNeverFinished(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbTakeover(t, func(b *severaltest.Bundle) { b.StoppedMake("B", 1, severaltest.Born.AddDate(0, 0, 1)) })
	w.now = pbNow.Add(time.Hour)
	w.takenOver(1, pbEntryCNow)
	if found, err := w.find(nil); err == nil || !strings.Contains(err.Error(), "write 2") {
		var due any
		if found != nil {
			due = found.Applies
		}
		t.Errorf("generation 1: %v, %v", due, err)
	}
	w.takenOver(2, pbEntryCNow)
	p, err := MakeEncryptionPlan(w.mustFind(), w.env())
	if err != nil {
		t.Fatal(err)
	}
	if k := p.EncryptionKey; k.Label != "C" || k.Finishes != nil || k.Generation != 2 {
		t.Errorf("the make: %+v", k)
	}
}

// A binding of B that stopped leaves its card old, and its name is bound under C only on another card.
func TestAfterATakeoverAStoppedBindingOfTheFormerKeyIsNeverFinished(t *testing.T) {
	PlanCardSetups(t, false)
	stopped := severaltest.Card{Name: "day-b", Serial: pbDaySerial}
	w := pbTakeover(t, func(b *severaltest.Bundle) { b.StoppedBind("B", "sign", "daily", stopped, pbNow) })
	w.now = pbNow.Add(time.Hour)
	w.takenOver(0, pbEntryCNow)
	w.dayCard("day-b", pbDaySerial)
	w.delegation("daily", "day-b", true)
	_, err := w.find(nil)
	pbRefused(t, err, ReasonOldCard, "the delegation daily")
	w.dayCard("day-c", pbOtherSerial)
	w.delegation("daily", "day-c", true)
	p, err := w.bindingPlan()
	if err != nil {
		t.Fatal(err)
	}
	if p.Bindings.Fingerprint != w.b.Fingerprint("C") || len(p.Bindings.Subkeys) != 1 {
		t.Errorf("the bindings: %+v", p.Bindings)
	}
}

// A day card of B is not set up again and is offered to no load.
func TestAfterATakeoverTheDayCardOfTheFormerKeyIsNotPlanned(t *testing.T) {
	w := pbTakeover(t, func(b *severaltest.Bundle) {
		b.BindCard("B", "sign", "daily", severaltest.Card{Name: "day-b", Serial: pbDaySerial}, true, pbNow)
	})
	w.now = pbNow.Add(time.Hour)
	w.takenOver(0, pbEntryCNow)
	w.dayCard("day-b", pbDaySerial)
	if found := w.mustFind(); !found.Nothing() || found.SetsUp() {
		t.Errorf("the card of B plans %v", found.Applies)
	}
	w.dayCard("day-c", pbOtherSerial)
	p, err := MakeSetupPlan(w.mustFind(), w.env())
	if err != nil {
		t.Fatal(err)
	}
	if s := p.CardSetup; s.Card != "day-c" || s.Published != "C" || s.PublishedCard != "root-2" {
		t.Errorf("the set-up: %+v", s)
	}
	st, err := personalstate.Read(context.Background(), w.fs)
	if err != nil {
		t.Fatal(err)
	}
	if !st.OldCard(pbDaySerial) || st.OldCard(pbOtherSerial) {
		t.Error(fmt.Sprint("the old cards: ", st.OldCards))
	}
}
