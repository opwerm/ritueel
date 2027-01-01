package ceremony

// The finding and the plan of the birth of one new standby. The names have NewStandby.

import (
	"errors"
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

const (
	nsSerial = "44444444"
	nsEntry  = `  - {label: D, role: standby, card: root-3, user_ids: [quokka@example.org]}` + "\n"
)

// nsTakenOver is a bundle after a takeover whose root file asks for the new standby D on the card root-3.
func nsTakenOver(t *testing.T, before func(b *severaltest.Bundle)) *pbW {
	t.Helper()
	PlanCardSetups(t, false)
	w := pbTakeover(t, before)
	w.now = pbNow.Add(time.Hour)
	w.card("root-3", nsSerial, "root", "piv")
	w.takenOver(0, pbEntryCNow+nsEntry)
	return w
}

// nsFacts records root-3 as adopted, as the records of a test bundle do not.
func nsFacts(f *personalstate.Facts) {
	sum := files.Digest([]byte("sealed"))
	f.RootCards[nsSerial] = personalstate.RootCardSealed{Generation: 1, Current: &personalstate.SealedRootCard{Card: "root-3", Generation: 1, Row: 2,
		File: files.FileRef{Path: files.SealedCardPath("root-3", sum), SHA256: sum}}}
}

func nsFind(t *testing.T, w *pbW, edit func(*personalstate.Facts)) (*Found, error) {
	t.Helper()
	return w.find(func(f *personalstate.Facts) {
		nsFacts(f)
		if edit != nil {
			edit(f)
		}
	})
}

// nsPlan is the plan of the new standby, read back from its bytes.
func nsPlan(t *testing.T, w *pbW, edit func(*personalstate.Facts)) (*PlanOut, *Found) {
	t.Helper()
	found, err := nsFind(t, w, edit)
	if err != nil {
		t.Fatal(err)
	}
	if !found.BearsMainKeys() {
		t.Fatalf("no birth: applies %v, notes %v", found.Applies, found.Notes)
	}
	made, err := MakeMainKeyPlan(found, w.env())
	if err != nil {
		t.Fatal(err)
	}
	p, err := ReadPlanOut(made.JSON)
	if err != nil || string(p.JSON) != string(made.JSON) {
		t.Fatalf("the plan is not read back: %v", err)
	}
	return p, found
}

// nsNotPlanned fails unless Find plans no birth and a note says every text.
func nsNotPlanned(t *testing.T, w *pbW, edit func(*personalstate.Facts), says ...string) {
	t.Helper()
	found, err := nsFind(t, w, edit)
	if err != nil {
		t.Fatal(err)
	}
	if found.BearsMainKeys() {
		t.Error("a birth is planned")
	}
	pbHas(t, strings.Join(found.Notes, "\n"), says...)
}

// nsRefused fails unless Find refuses with every text.
func nsRefused(t *testing.T, w *pbW, edit func(*personalstate.Facts), says ...string) {
	t.Helper()
	found, err := nsFind(t, w, edit)
	if err == nil {
		t.Errorf("no refusal: applies %v, notes %v", found.Applies, found.Notes)
		return
	}
	pbHas(t, err.Error(), append(says, "nothing was written")...)
}

func TestNewStandbyAfterATakeover(t *testing.T) {
	w := nsTakenOver(t, nil)
	p, found := nsPlan(t, w, nil)
	if !slices.Equal(found.Applies, []Change{{Change: files.ChangeMakeMainKey, Object: "openpgp/D"}}) {
		t.Fatalf("applies %v", found.Applies)
	}
	b := p.MainKeyBirth
	want := files.MainKeyCertifier{Label: "C", Fingerprint: w.b.Fingerprint("C"), Card: "root-2", Serial: pbStandbySerial, Row: 2,
		Slot: files.RootCardSlots(2)[1]}
	if b.Certifier == nil || *b.Certifier != want {
		t.Errorf("the certifier %+v", b.Certifier)
	}
	if b.Adopted == nil || b.Adopted.Label != "A" || b.Adopted.Fingerprint != w.b.Fingerprint("A") || b.Adopted.Ends == "" {
		t.Errorf("the adopted key %+v", b.Adopted)
	}
	if len(b.Keys) != 1 || b.Keys[0].Label != "D" || b.Keys[0].Card != "root-3" || b.OverlapUntil != "" || p.Touches != 7 {
		t.Errorf("%+v, %d touches", b, p.Touches)
	}
	if err := checkMainKeyStale(t.Context(), w.fs, w.env(), p); err == nil {
		t.Error("Find of the bundle alone knows no adoption of root-3, and the plan is not stale")
	}
	var signs []string
	for _, s := range p.MainKeySignatures {
		signs = append(signs, s.Key)
	}
	if !slices.Equal(signs, []string{"D", "D", "D", "C", "A"}) {
		t.Errorf("signed by %v", signs)
	}
	words := strings.Join(p.Words(), "\n")
	pbHas(t, words,
		"makes one new standby main key, D, on the root card root-3, serial "+nsSerial,
		"your published key C ("+w.b.Fingerprint("C")+") certifies it on its root card root-2",
		"your adopted key A ("+w.b.Fingerprint("A")+") certifies it too, from its key file", "the key A itself ends at "+b.Adopted.Ends,
		"the root card root-3, serial "+nsSerial+", its PIN and its sealed file",
		"the key file of A and its passphrase", "you are asked for, in this order:\n  the passphrase of the sealed file of the root card root-3\n  the PIN of the root card ",
		"signatures: 5;", "  1: primary-self-signature of D/user-id-1 by key D", "  4: openpgp-vouch of D/user-id-1 by key C",
		"  5: openpgp-vouch of D/user-id-1 by key A", "touches: 7;", "card root-3: 6, of them 3 to set up the key", "and 3 for signatures",
		"one touch fewer when the slot holds the placeholder already", "card root-2: 1, for signatures only",
		"roots/D/root.json", "vouches/openpgp-D-by-C.pgp", "vouches/openpgp-D-by-A.pgp",
		"copies unchanged into the new trust set every other file of the present one", "--revocation-dir", "<fingerprint of D>.compromised.asc",
		"plan digest "+p.SHA256)
}

func TestNewStandbyWithoutTheAdoptedKey(t *testing.T) {
	// a ceremony writes the revocation of A before the takeover
	w := nsTakenOver(t, func(b *severaltest.Bundle) {
		b.SetRevocation("A", openpgp.Superseded)
		b.ApplyNothing()
	})
	p, _ := nsPlan(t, w, nil)
	if p.MainKeyBirth.Adopted != nil || p.Touches != 7 || len(p.MainKeySignatures) != 4 {
		t.Errorf("%+v", p.MainKeyBirth)
	}
	words := strings.Join(p.Words(), "\n")
	pbHas(t, words, "your adopted key does not certify it, because it is revoked")
	for _, no := range []string{"key file of", "by key A", "openpgp-D-by-A"} {
		if strings.Contains(words, no) {
			t.Errorf("the words name %q", no)
		}
	}
}

// The standby that is revoked is replaced; it may stay listed until then, and it may be left out.
func TestNewStandbyAfterARevokedStandby(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbNew(t, nil)
	w.b.RevokeKey("C", openpgp.Compromised)
	w.now = pbNow.Add(time.Hour)
	// C listed as before: nothing is planned, and the note says what to do
	nsNotPlanned(t, w, nil, "is due", "published key B", "has held no key of this bundle", "takes the place of the entry of a revoked standby")
	edit := func(entry string) {
		t.Helper()
		w.root(0)
		path := filepath.Join(w.b.Dir, "want", "roots", "openpgp.yaml")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		w.write("want/roots/openpgp.yaml", strings.Replace(string(data), pbEntryC, entry, 1))
	}
	edit("")
	nsNotPlanned(t, w, nil, "is due")
	w.card("root-3", nsSerial, "root", "piv")
	edit(nsEntry)
	p, _ := nsPlan(t, w, nil)
	if c := p.MainKeyBirth.Certifier; c.Label != "B" || c.Card != "root-1" {
		t.Errorf("the certifier %+v", c)
	}
	// the label of the revoked standby is not used again, on another card
	edit(strings.Replace(nsEntry, "label: D", "label: C", 1))
	nsRefused(t, w, nil, "the label C is that of a main key", "a label that no key has had")
	// nor is its card: the slot holds C in the history
	edit(strings.Replace(nsEntry, "root-3", "root-2", 1))
	nsRefused(t, w, nil, "slot of the card root-2", "holds the key C", "name another root card")
}

func TestNewStandbyIsNotDueWithALiveStandby(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbNew(t, nil)
	found := w.mustFind()
	if found.BearsMainKeys() || len(found.Notes) != 0 {
		t.Errorf("applies %v, notes %v", found.Applies, found.Notes)
	}
	w.card("root-3", nsSerial, "root", "piv")
	path := filepath.Join(w.b.Dir, "want", "roots", "openpgp.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	w.write("want/roots/openpgp.yaml", strings.Replace(string(data), pbEntryC, nsEntry, 1))
	_, err = nsFind(t, w, nil)
	if !errors.Is(err, ErrNotBuilt) {
		t.Fatalf("%v", err)
	}
	pbHas(t, err.Error(), "lists D as the standby", "key C is the standby and is not revoked",
		"never replaced. List C as it was. Only if its card is lost or stolen, revoke C first", "nothing was written")
}

func TestNewStandbyRefusals(t *testing.T) {
	w := nsTakenOver(t, nil)
	cardID := personalstate.CardID{Name: "old-day", Serial: nsSerial}
	nsRefused(t, w, func(f *personalstate.Facts) { f.Cards = map[personalstate.CardID]personalstate.CardSealed{cardID: {}} },
		"the card root-3", "written as a day-to-day card", "name another root card")
	nsRefused(t, w, func(f *personalstate.Facts) { f.Loads = map[personalstate.CardID]personalstate.CardLoaded{cardID: {}} },
		"written as a day-to-day card")
	// the label of a stopped birth with no file under roots/ is free again
	if p, _ := nsPlan(t, w, func(f *personalstate.Facts) { f.ClosedLabels = []string{"D"} }); p.MainKeyBirth.Keys[0].Label != "D" {
		t.Errorf("the label of a stopped birth: %+v", p.MainKeyBirth.Keys)
	}
	nsRefused(t, w, func(f *personalstate.Facts) { f.RootCards[pbStandbySerial].Current.Row = 3 },
		"the published key C is on the card", "do not say the same")

	// the card of B holds B in its slot, and B is revoked
	w.takenOver(0, pbEntryCNow+strings.Replace(nsEntry, "root-3", "root-1", 1))
	nsRefused(t, w, nil, "slot of the card root-1", "holds the key B")

	// roots/D holds a file: the history refuses a file that no record lists, before the birth is looked at
	w.takenOver(0, pbEntryCNow+nsEntry)
	w.write("roots/D/root.json", "{}")
	nsRefused(t, w, nil, "a file stands under roots/ that no ceremony record lists")
}

// A card that a ceremony bound a subkey for, under the published key that is active too, is a day-to-day card.
func TestNewStandbyRefusesACardOfADailyKey(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbTakeover(t, nil)
	w.b.BindCard("C", "sign", "daily", severaltest.Card{Name: "day-c", Serial: nsSerial}, true, pbNow)
	w.now = pbNow.Add(time.Hour)
	w.card("root-3", nsSerial, "root", "piv")
	w.takenOver(0, pbEntryCNow+nsEntry)
	nsRefused(t, w, nil, "written as a day-to-day card")
}

func TestNewStandbyWaits(t *testing.T) {
	w := nsTakenOver(t, nil)
	nsNotPlanned(t, w, func(f *personalstate.Facts) { delete(f.RootCards, nsSerial) }, "waits")
	// other work comes first
	w.dayCard("day-new", pbDaySerial)
	w.delegation("work", "day-new", true)
	nsNotPlanned(t, w, nil, "waits: run apply again after this ceremony")
}

func TestNewStandbyNeedsAPublishedKeyThatLivesAsLongAsItsCertification(t *testing.T) {
	w := nsTakenOver(t, nil)
	found, err := nsFind(t, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	end := found.Key.Published().End
	w.now = end.AddDate(-1, -1, 0).Add(time.Second)
	found, err = nsFind(t, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = MakeMainKeyPlan(found, w.env())
	pbRefused(t, err, ReasonBirthNotDue, "the published key C ends at "+timeText(end), "would end, at "+timeText(end.Add(time.Second)),
		"C must be extended first", "does not build that extension", "take key D out of the root file")

	// with D taken out, the note gives the same reason and does not ask for a new key
	w.takenOver(0, pbEntryCNow)
	nsNotPlanned(t, w, nil, "is due", "cannot be planned", "the published key C ends at "+timeText(end), "C must be extended first")
	if found, err = nsFind(t, w, nil); err != nil || strings.Contains(strings.Join(found.Notes, "\n"), "write a key") {
		t.Errorf("%v %v", err, found.Notes)
	}
	w.takenOver(0, pbEntryCNow+nsEntry)
	w.now = end.AddDate(-1, -1, 0)
	nsPlan(t, w, nil)
}

func TestNewStandbyWithAnEndedAdoptedKey(t *testing.T) {
	w := nsTakenOver(t, nil)
	found, err := nsFind(t, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := found.Key.Adopted()
	a.End, a.HasEnd = w.now, true
	_, err = MakeMainKeyPlan(found, w.env())
	pbRefused(t, err, ReasonBirthNotDue, "the adopted key A ended at "+timeText(w.now), "does not build that extension", "take key D out of the root file")
}

// A revoked key certifies nothing, so its end does not matter.
func TestNewStandbyWithARevokedAndEndedAdoptedKey(t *testing.T) {
	w := nsTakenOver(t, func(b *severaltest.Bundle) {
		b.SetRevocation("A", openpgp.Superseded)
		b.ApplyNothing()
	})
	found, err := nsFind(t, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := found.Key.Adopted()
	a.End, a.HasEnd = w.now.Add(-time.Hour), true
	if _, err := MakeMainKeyPlan(found, w.env()); err != nil {
		t.Error(err)
	}
}

func TestNewStandbyRefusesARowOfAnotherBundle(t *testing.T) {
	w := nsTakenOver(t, nil)
	other := func(name, serial string) {
		w.write("want/cards/"+name+".yaml", "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\nother_rows: [2]\n")
	}
	other("root-3", nsSerial)
	nsRefused(t, w, nil, "root-3.yaml", "other_rows holds row 2")
	w.card("root-3", nsSerial, "root", "piv")
	other("root-2", pbStandbySerial)
	nsRefused(t, w, nil, "root-2.yaml", "other_rows holds row 2")
}

// The history refuses a file under roots/ first, so the folder of the new trust set is what a birth of one key can find taken.
func TestNewStandbyRefusesATakenSetFolder(t *testing.T) {
	w := nsTakenOver(t, nil)
	nsRefused(t, w, func(f *personalstate.Facts) { f.TrustSequence, f.ClosedSequence = f.TrustSequence-1, 0 },
		"holds files already, and the birth writes the trust set of that number")
}

// After a new standby and a takeover, the refusal keeps the live standby listed.
func TestNewStandbyThatLivesStaysInTheRootFile(t *testing.T) {
	w := nsTakenOver(t, nil)
	found, err := nsFind(t, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	card, err := wanted.ParseCard("root-3", []byte("version: 1\nserial: \""+nsSerial+"\"\nkind: root\napplications: [piv]\n"))
	if err != nil {
		t.Fatal(err)
	}
	// the published key C certified D, as it certifies each standby of its own
	found.Key.MainKeys = append(found.Key.MainKeys, personalstate.MainKey{Label: "D", Role: personalstate.RoleStandby, CardSerial: nsSerial, VouchedBy: "C"})
	err = takeoverRootError(found.Root, []*wanted.Card{card}, found.Key, []string{"B"})
	pbHas(t, err.Error(), "keep key D with role: standby and card: root-3, and list no other key")
	if strings.Contains(err.Error(), "new standby") {
		t.Error(err)
	}
}

// The same sentence in a bundle that holds the birth of D: the root file is the one from before the takeover, or it lists D and has B still as the published key.
func TestAStandbyBornAfterATakeoverStaysInTheRootFile(t *testing.T) {
	w := pbTakeover(t, nil)
	w.b.EditRoot = func(r *files.RootJSON) { r.StoreRef.Serial = nsSerial }
	w.b.NewStandby(severaltest.Standby{Label: "D", By: "C"})
	w.now = severaltest.Reborn.Add(time.Hour)
	w.card("root-3", nsSerial, "root", "piv")
	for name, write := range map[string]func(){
		"the root file from before the takeover": func() { w.root(0) },
		"D is listed beside key B":               func() { w.takenOver(0, pbEntryB+nsEntry) },
	} {
		write()
		found, err := nsFind(t, w, nil)
		if err == nil {
			t.Errorf("%s: no refusal: applies %v", name, found.Applies)
			continue
		}
		pbHas(t, err.Error(), "key B is revoked, and key C is the published key now", "keep key D with role: standby and card: root-3, and list no other key")
		if strings.Contains(err.Error(), "new standby") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the root file that the sentence asks for is taken, and nothing is to be born
	w.takenOver(0, pbEntryCNow+nsEntry)
	if found, err := nsFind(t, w, nil); err != nil || len(found.Applies) != 0 {
		t.Errorf("the root file that the refusal asks for: %+v, %v", found, err)
	}
}

func TestNewStandbyOfAKeyThatAStoppedBirthLeft(t *testing.T) {
	w := nsTakenOver(t, nil)
	slot := files.RootCardSlots(2)[1]
	left := func(serial, card string) func(*personalstate.Facts) {
		return func(f *personalstate.Facts) {
			f.HalfBorn = []personalstate.HalfBornSlot{{Serial: serial, Slot: slot, Card: card, Ceremony: "20261001T100000Z-apply", Label: "E"}}
		}
	}
	p, _ := nsPlan(t, w, left(nsSerial, "root-3"))
	if h := p.MainKeyBirth.Keys[0].HalfBorn; h == nil || h.Label != "E" || p.Touches != 8 {
		t.Errorf("half born %+v, %d touches", h, p.Touches)
	}
	pbHas(t, strings.Join(p.Words(), "\n"), "before the new key: deletes the key E", "that key is lost for good")
	nsRefused(t, w, left(pbStandbySerial, "root-2"), "may have left a key on the card root-2 of the published key", "no new standby is planned")
}
