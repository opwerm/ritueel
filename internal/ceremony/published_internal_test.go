package ceremony

// The plans once the published key on a root card is the active main key. The names start with pb.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// The serials of the cards of a test bundle that are not root card B.
const (
	pbDaySerial     = "22222222"
	pbOtherSerial   = "33333333"
	pbStandbySerial = "7654321"
)

var pbNow = severaltest.Born.AddDate(0, 1, 0)

type pbW struct {
	t   *testing.T
	b   *severaltest.Bundle
	fs  fsx.FS
	now time.Time
}

func (w *pbW) write(path, text string) {
	w.t.Helper()
	p := filepath.Join(w.b.Dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

// pbNew is a bundle that was adopted and then born; before runs between the two. The wanted files list the three main keys.
func pbNew(t *testing.T, before func(b *severaltest.Bundle)) *pbW {
	t.Helper()
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.EditRoot = func(r *files.RootJSON) {
		if r.Label == "C" {
			r.StoreRef.Serial = pbStandbySerial
		}
	}
	b.Adopt()
	if before != nil {
		before(b)
	}
	b.Birth()
	w := &pbW{t: t, b: b, now: pbNow}
	w.write("ritueel.yaml", "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: quokka@example.org\npolicy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n")
	w.root(0)
	w.card("root-1", severaltest.Serial, "root", "piv")
	w.card("root-2", pbStandbySerial, "root", "piv")
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	w.fs = fsys
	return w
}

// root writes the root file; generation 0 asks for no encryption key.
func (w *pbW) root(generation int) {
	w.t.Helper()
	encryption := "encryption: false\n"
	if generation > 0 {
		encryption = fmt.Sprintf("encryption: true\nencryption_generation: %d\n", generation)
	}
	w.write("want/roots/openpgp.yaml", "version: 1\nkind: openpgp\n"+encryption+fmt.Sprintf(`keys:
  - {label: A, role: adopted, fingerprint: %q, valid_until: "2029-01-02"}
  - {label: B, role: published, card: root-1, replaces: A, overlap_until: "2026-09-01", user_ids: [quokka@example.org]}
  - {label: C, role: standby, card: root-2, user_ids: [quokka@example.org]}
`, w.b.Fingerprint("A")))
}

func (w *pbW) card(name, serial, kind, application string) {
	w.t.Helper()
	w.write("want/cards/"+name+".yaml", fmt.Sprintf("version: 1\nserial: %q\nkind: %s\napplications: [%s]\n", serial, kind, application))
}

func (w *pbW) dayCard(name, serial string) {
	w.t.Helper()
	w.card(name, serial, "day-to-day", "openpgp")
}

// delegation writes a delegation; with born the card makes the key.
func (w *pbW) delegation(name, card string, born bool) {
	w.t.Helper()
	text := "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: " + card + "\n"
	if born {
		text += "touch: off\n"
	}
	w.write("want/delegations/"+name+".yaml", text)
}

// find is [Find] on the bundle, with the two root cards recorded as adopted, which the records of a test bundle do not say. facts, when set, changes
// what the history says before the change is found.
func (w *pbW) find(facts func(*personalstate.Facts)) (*Found, error) {
	w.t.Helper()
	in := FindInput{FS: w.fs, Now: func() time.Time { return w.now }}
	settings, rf, pf, err := readWanted(context.Background(), in.FS, in.Now)
	if err != nil {
		return nil, err
	}
	insp, err := inspect(context.Background(), in.FS)
	if err != nil {
		return nil, err
	}
	f, err := personalstate.ReadFacts(in.FS, insp.State)
	if err != nil {
		return nil, err
	}
	_, key, err := bundleState(in.FS, insp, f)
	if err != nil {
		return nil, err
	}
	f.RootCards = map[string]personalstate.RootCardSealed{}
	for name, serial := range map[string]string{"root-1": severaltest.Serial, "root-2": pbStandbySerial} {
		f.RootCards[serial] = personalstate.RootCardSealed{Current: &personalstate.SealedRootCard{Card: name, Generation: 1}, Generation: 1}
	}
	if facts != nil {
		facts(f)
	}
	requests, err := requestNames(in.FS)
	if err != nil {
		return nil, err
	}
	found, err := findChange(in.FS, settings, rf, pf, f, insp.State.Chain, key, requests, in.Now)
	if err != nil {
		return nil, err
	}
	if err := planRootCard(found, pf.cards, f.RootCards); err != nil {
		return nil, err
	}
	if err := planMainKeys(found, in.FS, pf.cards, pf.userIDs, f.RootCards); err != nil {
		return nil, err
	}
	found.State = insp.State
	return found, nil
}

func (w *pbW) mustFind() *Found {
	w.t.Helper()
	found, err := w.find(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	return found
}

func (w *pbW) env() Env { return Env{Now: func() time.Time { return w.now }} }

func (w *pbW) bindingPlan() (*PlanOut, error) {
	w.t.Helper()
	return MakeBindingPlan(context.Background(), w.mustFind(), ChangeInputs{}, w.env())
}

// pbRefused holds an error to the reason code and to words of it.
func pbRefused(t *testing.T, err error, reason string, words ...string) {
	t.Helper()
	var ref *RefusedError
	if !errors.As(err, &ref) || !slices.Equal(ref.Reasons, []string{reason}) {
		t.Fatalf("%v, want the refusal %s", err, reason)
	}
	pbHas(t, err.Error(), words...)
}

func pbHas(t *testing.T, text string, words ...string) {
	t.Helper()
	for _, word := range words {
		if !strings.Contains(text, word) {
			t.Errorf("no %q in: %s", word, text)
		}
	}
}

// pbWords holds the words of a plan under the published key: the root card signs, and no key file is named.
func pbWords(t *testing.T, lines []string, words ...string) {
	t.Helper()
	text := strings.Join(lines, "\n")
	pbHas(t, text, words...)
	for _, no := range []string{"key file", "key directory", "--key-dir", "the adopted key"} {
		if strings.Contains(text, no) {
			t.Errorf("the words name %q: %s", no, text)
		}
	}
}

func pbRootSigner() files.RootSigner {
	return files.RootSigner{Card: "root-1", Serial: severaltest.Serial, Row: 2, Slot: files.RootCardSlots(2)[1]}
}

func pbRoot(t *testing.T, w *pbW, root *files.PlanRoot, signer *files.RootSigner) {
	t.Helper()
	want := files.PlanRoot{Label: "B", Store: files.StorePIV, OpenPGP: w.b.Fingerprint("B")}
	if root == nil || *root != want {
		t.Errorf("the root of the plan: %+v", root)
	}
	if signer == nil || *signer != pbRootSigner() {
		t.Errorf("the signer of the plan: %+v", signer)
	}
}

func TestPublishedBindingPlan(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbNew(t, nil)
	w.dayCard("day-new", pbDaySerial)
	w.delegation("work", "day-new", true)
	p, err := w.bindingPlan()
	if err != nil {
		t.Fatal(err)
	}
	pbRoot(t, w, p.Plan.Root, p.Bindings.RootCard)
	if p.Bindings.Fingerprint != w.b.Fingerprint("B") || p.Bindings.Extension != nil || !p.SignsOnRootCard() {
		t.Errorf("the bindings: %+v", p.Bindings)
	}
	pbWords(t, p.Words(), "the published key B", "root card root-1 signs", "serial "+severaltest.Serial, "1 touch on root card root-1", AcceptedRootCardLimit, otherSetFilesWords)
	read, err := files.ReadPlan(p.JSON)
	if err != nil || read.Root == nil || read.Root.Copyable {
		t.Fatalf("the plan is not read back: %v", err)
	}

	// a subkey of 13 months that would end after the key extends the key first
	w.now = time.Date(2028, 6, 1, 10, 0, 0, 0, time.UTC)
	p, err = w.bindingPlan()
	if err != nil {
		t.Fatal(err)
	}
	if p.Bindings.Extension == nil {
		t.Fatal("no extension of the published key")
	}
	pbRoot(t, w, p.Plan.Root, p.Bindings.RootCard)
	signs := 0
	for _, s := range p.BindSignatures {
		if s.Kind != files.KindSubkeyBackSignature {
			signs++
		}
	}
	if signs < 2 {
		t.Fatalf("%d signatures of the published key", signs)
	}
	pbWords(t, p.Words(), fmt.Sprintf("%d touches on root card root-1", signs))

	// the reader holds the root card to another card than the day-to-day card
	signer := pbRootSigner()
	if err := checkRootSigner(&signer, severaltest.Serial); err == nil {
		t.Error("a root card that is the day-to-day card passes")
	}
}

func TestPublishedRunIsRefused(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	card := pbRootSigner()
	for what, p := range map[string]*PlanOut{
		"a binding that extends":     {Bindings: &Bindings{RootCard: &card, Extension: &KeyExtension{}}},
		"an encryption key likewise": {EncryptionKey: &EncryptionMake{RootCard: &card, Extension: &KeyExtension{}}},
	} {
		err := refusePublishedRun(p)
		pbRefused(t, err, ReasonPublishedRunNotSupported, "also extends it")
		if err != nil {
			pbHas(t, err.Error(), "Run apply again with a version of ritueel that extends the published key", "no card was opened")
		} else {
			t.Error(what, "runs")
		}
	}
	// what needs no extension runs, as do a set-up, a load and what the adopted key signs
	for _, p := range []*PlanOut{{Bindings: &Bindings{RootCard: &card}}, {EncryptionKey: &EncryptionMake{RootCard: &card}},
		{Bindings: &Bindings{Extension: &KeyExtension{}}}, {EncryptionKey: &EncryptionMake{Extension: &KeyExtension{}}},
		{CardSetup: &files.CardSetup{Published: "B"}}, {CardLoad: &files.CardLoad{Published: "B", PublishedCard: "root-1"}}, {}} {
		if err := refusePublishedRun(p); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
}

func TestPublishedEncryptionPlan(t *testing.T) {
	// A made a key of generation 2 before the birth, and stopped a make of generation 3
	w := pbNew(t, func(b *severaltest.Bundle) {
		b.Make("A", 2, severaltest.Adopted.AddDate(0, 0, 1))
		b.StoppedMake("A", 3, severaltest.Adopted.AddDate(0, 0, 2))
	})
	for _, low := range []int{1, 2, 3} {
		w.root(low)
		if _, err := w.find(nil); err == nil || !strings.Contains(err.Error(), "write 4") {
			t.Errorf("generation %d: %v", low, err)
		}
	}
	w.root(4)
	found := w.mustFind()
	if !found.MakesEncryptionKey() {
		t.Fatalf("applies %v, leaves out %v", found.Applies, found.LeavesOut)
	}
	p, err := MakeEncryptionPlan(found, w.env())
	if err != nil {
		t.Fatal(err)
	}
	k := p.EncryptionKey
	pbRoot(t, w, p.Plan.Root, k.RootCard)
	if k.Label != "B" || k.Finishes != nil || k.Generation != 4 || !p.SignsOnRootCard() {
		t.Errorf("the make: %+v", k)
	}
	pbWords(t, p.Words(), "of the published key B", "root card root-1 signs", "touches: 1 touch on root card root-1", AcceptedRootCardLimit)
	if _, err := files.ReadPlan(p.JSON); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedSetUpPlan(t *testing.T) {
	w := pbNew(t, nil)
	w.dayCard("day-new", pbDaySerial)
	found := w.mustFind()
	p, err := MakeSetupPlan(found, w.env())
	if err != nil {
		t.Fatalf("%v: applies %v, leaves out %v", err, found.Applies, found.LeavesOut)
	}
	if p.CardSetup.Published != "B" || p.CardSetup.PublishedCard != "root-1" || p.CardSetup.Card != "day-new" {
		t.Errorf("the set-up: %+v", p.CardSetup)
	}
	pbWords(t, p.Words(), "root card root-1 is not used")
}

func TestPublishedLoadPlan(t *testing.T) {
	var key files.LoadKey
	w := pbNew(t, nil)
	key = w.b.Make("B", 1, severaltest.Born.AddDate(0, 0, 1))
	w.root(1)
	w.dayCard("day-new", pbDaySerial)
	found, err := w.find(func(f *personalstate.Facts) {
		f.Cards = map[personalstate.CardID]personalstate.CardSealed{{Name: "day-new", Serial: pbDaySerial}: {Current: &personalstate.SealedCard{
			Path: "sealed/cards/day-new.age", SHA256: fmt.Sprintf("%x", sha256.Sum256(nil)), Serial: pbDaySerial, Generation: 1,
		}}}
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := MakeLoadPlan(found, w.env())
	if err != nil {
		t.Fatalf("%v: applies %v, leaves out %v", err, found.Applies, found.LeavesOut)
	}
	if p.CardLoad.Published != "B" || p.CardLoad.PublishedCard != "root-1" || p.CardLoad.Key.Fingerprint != key.Fingerprint {
		t.Errorf("the load: %+v", p.CardLoad)
	}
	pbWords(t, p.Words(), "the main key on root card root-1 is not used")
}

func TestPublishedRefusesCards(t *testing.T) {
	PlanCardSetups(t, false)
	old := pbNew(t, func(b *severaltest.Bundle) {
		b.BindCard("A", "sign", "laptop", severaltest.Card{Name: "day-old", Serial: pbDaySerial}, true, severaltest.Adopted.AddDate(0, 0, 1))
	})
	old.dayCard("day-old", pbDaySerial)
	old.delegation("laptop", "day-old", true)
	// what was written for an old card stays, and plans nothing
	if found := old.mustFind(); !found.Nothing() {
		t.Errorf("an old card plans %v", found.Applies)
	}
	// a new name for the old card, the old one gone: the card is what is refused
	if err := os.Remove(filepath.Join(old.b.Dir, "want", "delegations", "laptop.yaml")); err != nil {
		t.Fatal(err)
	}
	old.delegation("fresh", "day-old", true)
	_, err := old.find(nil)
	pbRefused(t, err, ReasonOldCard, "the delegation fresh", "add a new card", "name new delegations")

	// a name that was bound under the adopted key is not used for another card
	if err := os.Remove(filepath.Join(old.b.Dir, "want", "delegations", "fresh.yaml")); err != nil {
		t.Fatal(err)
	}
	old.dayCard("day-new", pbOtherSerial)
	old.delegation("laptop", "day-new", true)
	_, err = old.find(nil)
	pbRefused(t, err, ReasonNameBound, "delegations/laptop", "a new name")

	// a card that the history holds as a root card, under a card file of the kind day-to-day: a delegation and a set-up are refused
	root := pbNew(t, nil)
	root.dayCard("day-new", pbOtherSerial)
	root.delegation("work", "day-new", true)
	adopted := func(f *personalstate.Facts) {
		f.RootCards[pbOtherSerial] = personalstate.RootCardSealed{}
	}
	_, err = root.find(adopted)
	pbRefused(t, err, ReasonRootCardAsDayCard, "the delegation work", "root card")

	PlanCardSetups(t, true)
	if err := os.Remove(filepath.Join(root.b.Dir, "want", "delegations", "work.yaml")); err != nil {
		t.Fatal(err)
	}
	_, err = root.find(adopted)
	pbRefused(t, err, ReasonRootCardAsDayCard, "the set-up of a card")
}

func TestPublishedRefusesARequestOfTheAdoptedKey(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbNew(t, nil)
	w.dayCard("day-new", pbDaySerial)
	w.delegation("work", "day-new", false)
	found := w.mustFind()
	r := exporttest.Request(t, found.Key.Adopted().OwnCertificate, "sign", w.now.Add(-time.Minute))
	w.write("requests/work/work.proof.json", string(r.Proof))
	w.write("requests/work/work.subkey.pgp", string(r.Subkey))
	_, err := w.bindingPlan()
	pbRefused(t, err, ReasonRequestRefused, "was made for the adopted key", "a new name")
}

func TestPublishedRootFileIsHeldToTheTrustSet(t *testing.T) {
	w := pbNew(t, nil)
	good, err := os.ReadFile(filepath.Join(w.b.Dir, "want", "roots", "openpgp.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"another fingerprint":  {w.b.Fingerprint("A"), w.b.Fingerprint("B")},
		"another card for C":   {"card: root-2", "card: root-3"},
		"the standby left out": {"  - {label: C, role: standby, card: root-2, user_ids: [quokka@example.org]}\n", ""},
	} {
		w.card("root-3", pbOtherSerial, "root", "piv")
		w.write("want/roots/openpgp.yaml", strings.Replace(string(good), edit[0], edit[1], 1))
		if found, err := w.find(nil); !errors.Is(err, ErrNotBuilt) {
			t.Errorf("%s: %+v, %v", name, found, err)
		}
	}
	w.write("want/roots/openpgp.yaml", string(good))
	if found := w.mustFind(); !found.Nothing() || found.BearsMainKeys() {
		t.Errorf("a second birth is planned: %v", found.Applies)
	}
}

// The user IDs of the published and of the standby key are held both ways: one more and one less are both a difference.
func TestPublishedUserIDsOfBornKeysAreHeldBothWays(t *testing.T) {
	w := pbNew(t, nil)
	found := w.mustFind()
	_, rf, pf, err := readWanted(context.Background(), w.fs, func() time.Time { return w.now })
	if err != nil {
		t.Fatal(err)
	}
	differ := func(label string, edit func([]string) []string) bool {
		t.Helper()
		main := slices.Clone(found.Key.MainKeys)
		for i := range main {
			if main[i].Label == label {
				main[i].UserIDs = edit(slices.Clone(main[i].UserIDs))
			}
		}
		d, err := bornKeysDiffer(found.Settings, rf.roots[0], pf.userIDs, main)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if differ("", nil) {
		t.Fatal("a bundle as born differs")
	}
	for _, label := range []string{"B", "C"} {
		if !differ(label, func(ids []string) []string { return append(ids, "Other <other@example.org>") }) {
			t.Errorf("%s: a user ID that was taken out of the entry passes", label)
		}
		if !differ(label, func([]string) []string { return nil }) {
			t.Errorf("%s: a user ID that the key does not have passes", label)
		}
	}
}

// A request for the published key alone: only the root card is touched.
func TestPublishedWordsOfARequestOnly(t *testing.T) {
	PlanCardSetups(t, false)
	w := pbNew(t, nil)
	w.write("ritueel.yaml", "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: quokka@example.org\npolicy:\n  stores: [openpgp-card, software]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n")
	w.dayCard("day-new", pbDaySerial)
	w.delegation("work", "day-new", false)
	r := exporttest.Request(t, w.mustFind().Key.Published().OwnCertificate, "sign", w.now.Add(-time.Minute))
	w.write("requests/work/work.proof.json", string(r.Proof))
	w.write("requests/work/work.subkey.pgp", string(r.Subkey))
	p, err := w.bindingPlan()
	if err != nil {
		t.Fatal(err)
	}
	pbWords(t, p.Words(), "touches: 1 touch on root card root-1")
	if strings.Contains(strings.Join(p.Words(), "\n"), "touches: 0") {
		t.Error("the words say that nothing is touched")
	}
}

// A plan of a set-up or of a load says which key is the active one, and is stale when it says another.
func TestPublishedMembersOfAPlanAreHeld(t *testing.T) {
	w := pbNew(t, nil)
	w.dayCard("day-new", pbDaySerial)
	found := w.mustFind()
	p, err := MakeSetupPlan(found, w.env())
	if err != nil {
		t.Fatal(err)
	}
	if err := setupStale(found, p); err != nil {
		t.Fatal(err)
	}
	for _, other := range [][2]string{{"", ""}, {"C", "root-1"}, {"B", "root-2"}} {
		edited := *p.CardSetup
		edited.Published, edited.PublishedCard = other[0], other[1]
		q := *p
		q.CardSetup = &edited
		pbRefused(t, setupStale(found, &q), ReasonPlanStale)
	}
	// under the adopted key a plan names no published key
	adopted := &Found{Key: &personalstate.State{}}
	if !samePublished(adopted, "", "") || samePublished(adopted, "B", "root-1") {
		t.Error("a published key is accepted under the adopted key")
	}
	load := &PlanOut{CardLoad: &files.CardLoad{Published: "B", PublishedCard: "root-1"}}
	pbRefused(t, loadStale(&Found{State: found.State, Key: found.Key}, &PlanOut{Plan: p.Plan, CardLoad: load.CardLoad}), ReasonPlanStale)

	// with the switch off the reader refuses both members
	if _, err := ReadPlanOut(p.JSON); err != nil {
		t.Fatal(err)
	}
	restore := wanted.SetCardBornKeys(false)
	defer restore()
	if _, err := ReadPlanOut(p.JSON); err == nil || !strings.Contains(err.Error(), "published") {
		t.Errorf("with the switch off: %v", err)
	}
	if publishedNamed("B", "root-1") || !publishedNamed("", "") {
		t.Error("the members pass with the switch off")
	}
}

// A history that cannot be read stops the run of a set-up, before anything is asked.
func TestPublishedRunStopsOnAHistoryThatCannotBeRead(t *testing.T) {
	w := pbNew(t, nil)
	w.dayCard("day-new", pbDaySerial)
	p, err := MakeSetupPlan(w.mustFind(), w.env())
	if err != nil {
		t.Fatal(err)
	}
	records, err := filepath.Glob(filepath.Join(w.b.Dir, "history", "*", "record.json"))
	if err != nil || len(records) == 0 {
		t.Fatal(err)
	}
	if err := os.WriteFile(records[0], []byte("no record"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, want := inspect(context.Background(), w.fs)
	if want == nil {
		t.Fatal("the history is read")
	}
	writer, err := fsx.Open(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	env := w.env()
	env.Out = NewConsole(io.Discard, io.Discard)
	// The history is judged before a question is asked and before a card is opened, so neither answers here.
	in := RunIn{Plan: p, Env: env, Writer: writer, Setup: SetupIn{Prompts: struct{ SetupPrompts }{}},
		OpenCard: func(context.Context, openpgpapp.Serial) (daycard.Session, error) {
			t.Error("a card was opened")
			return nil, errors.New("no card")
		}}
	_, err = Run(context.Background(), in)
	if err == nil || err.Error() != want.Error() {
		t.Errorf("%v, want %v", err, want)
	}
}

// The refusal names the key that signs, the adopted one as before.
func TestPublishedSignerWordsOfACertificateThatCannotBeRead(t *testing.T) {
	t.Parallel()
	junk := []byte("no certificate")
	_, err := bindingKey(&Found{Key: &personalstate.State{Certificate: junk, CertificateSHA256: files.Digest(junk)}}, pbNow)
	if err == nil || !strings.Contains(err.Error(), "the certificate of the adopted key cannot be read again") {
		t.Error(err)
	}
}

// A closed set of the adopted key that was changed or is not whole stops a plan that would make a key on a card.
func TestPublishedAChangedClosedSetStopsTheBirth(t *testing.T) {
	PlanCardSetups(t, false)
	var stopped string
	w := pbNew(t, func(b *severaltest.Bundle) {
		stopped = b.StoppedBind("A", "sign", "desktop", severaltest.Card{Name: "day-old", Serial: pbDaySerial}, severaltest.Adopted.AddDate(0, 0, 2))
	})
	w.dayCard("day-new", pbOtherSerial)
	w.delegation("work", "day-new", true)
	subkeys, err := w.mustFind().Key.BoundSubkeys(w.fs)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(subkeys, func(s personalstate.BoundSubkey) bool { return s.Fingerprint == stopped })
	if i < 0 || subkeys[i].ClosedSet == "" {
		t.Fatalf("no subkey of a closed set: %+v", subkeys)
	}
	sets, err := filepath.Glob(filepath.Join(w.b.Dir, "trust", subkeys[i].ClosedSet, "*.pgp"))
	if err != nil || len(sets) == 0 {
		t.Fatal(sets, err)
	}
	before, err := os.ReadFile(sets[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sets[0], before[:len(before)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	if found, err := w.find(nil); err == nil {
		t.Errorf("a changed closed set passes: %v", found.Applies)
	}
	if err := os.Remove(sets[0]); err != nil {
		t.Fatal(err)
	}
	if found, err := w.find(nil); err == nil {
		t.Errorf("a closed set that is not whole passes: %v", found.Applies)
	}
}

// A key of the adopted key is never replaced, also when only a closed attempt left the set that holds it.
func TestPublishedKeepsTheKeysOfTheAdoptedKey(t *testing.T) {
	var done, stopped string
	w := pbNew(t, func(b *severaltest.Bundle) {
		done = b.BindCard("A", "sign", "laptop", severaltest.Card{Name: "day-old", Serial: pbDaySerial}, false, severaltest.Adopted.AddDate(0, 0, 1))
		stopped = b.StoppedBind("A", "sign", "desktop", severaltest.Card{Name: "day-old", Serial: pbDaySerial}, severaltest.Adopted.AddDate(0, 0, 2))
	})
	found := w.mustFind()
	subkeys, err := found.Key.BoundSubkeys(w.fs)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := boundOf(w.fs, found.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, fingerprint := range []string{done, stopped} {
		i := slices.IndexFunc(subkeys, func(s personalstate.BoundSubkey) bool { return s.Fingerprint == fingerprint })
		if i < 0 || !bound[subkeys[i].PublicKeySHA256] {
			t.Errorf("the key %s is not a bound key", fingerprint)
		}
	}
}

// A key that no digest can match, of another algorithm than P-384, occupies its slot: on any card, old or not.
func TestASlotWithAKeyThatNothingMatchesIsOccupied(t *testing.T) {
	t.Parallel()
	var st daycard.State
	s := &st.Slots[0]
	s.Origin, s.Touch = openpgpapp.KeyGenerated, openpgpapp.TouchOff
	s.Public = openpgpapp.PublicKey{Algorithm: openpgpapp.Ed25519, Bytes: make([]byte, 32)}
	birth := CardBirth{Place: "12345678/signature", Destroys: []OldKey{{PublicKeySHA256: ""}}, Unjournaled: []string{"x"}}
	replaced, _, err := holdSlot(birth, st, map[string]bool{})
	var ref *RefusedError
	if !errors.As(err, &ref) || ref.Reasons[0] != ReasonSlotOccupied || replaced != nil {
		t.Errorf("%+v, %v", replaced, err)
	}
}
