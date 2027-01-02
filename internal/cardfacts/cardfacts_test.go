//go:build linux || darwin

package cardfacts_test

import (
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/ceremonytest"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// An own GPG key: the key from before in a file, two root cards, and a day-to-day card that made its signing key.
func TestAnOwnKeyWithTwoRootCardsAndADayCard(t *testing.T) {
	b := person(t, 2)
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
	signing := b.LastSubkey()
	cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	w.card(rootOne, "root-a")
	w.card(spare, "spare-a")
	first, second, old := mainKey(t, b, "B"), mainKey(t, b, "C"), mainKey(t, b, "A")

	in, v := w.clean(card(t, rootOne, at{"83", first}))
	refused(t, "the card of the published key", v, cardview.ReasonInUse)
	wantKey(t, "published", key(t, in, first), cardview.RoleMainKey, cardview.KeyInUse, cardview.Yes, rootOne)
	wantKey(t, "standby", key(t, in, second), cardview.RoleMainKey, cardview.KeyInUse, cardview.Yes, rootTwo)
	wantKey(t, "taken over", key(t, in, old), cardview.RoleMainKey, cardview.KeyInUse, cardview.NoCard)
	wantKey(t, "signing", key(t, in, signing), cardview.RoleSigning, cardview.KeyInUse, cardview.Yes, dayCard)
	if k := key(t, in, first); k.Partner != cardview.Yes || len(k.Fingerprint) != 20 || len(k.Public) == 0 || k.Part != cardview.PartPIV || k.Homes[0].Name != "root-a" {
		t.Errorf("the published key is %+v", k)
	}

	_, v = w.clean(card(t, rootTwo, at{"83", second}))
	refused(t, "the card of the standby, which the list does not have", v, cardview.ReasonInUse)
	_, v = w.clean(card(t, rootOne))
	refused(t, "a root card that shows no key", v, cardview.ReasonKeyGone)
	_, v = w.clean(card(t, dayCard, at{"signature", signing}))
	refused(t, "the day card", v, cardview.ReasonInUse)
	_, v = w.clean(card(t, dayCard))
	refused(t, "the day card that shows no key", v, cardview.ReasonKeyGone)
	_, v = w.clean(card(t, spare))
	allowed(t, "an empty spare card", v, cardview.NormalYes, cardview.NormalYes)
	_, v = w.clean(card(t, spare, at{"9a", stranger(t)}))
	allowed(t, "a spare card with a key of another program", v, cardview.StrongerYes, cardview.NormalYes)
	_, v = w.clean(card(t, spare, at{"9c", old}))
	refused(t, "a spare card with a copy of the key from before", v, cardview.ReasonInUse)
	_, v = w.clean(card(t, spare, at{"authentication", signing}))
	refused(t, "a spare card with the signing key in another place", v, cardview.ReasonInUse)
}

// An encryption key is on the cards that a completed load put it on. A load that stopped may have put it on another one.
func TestAnEncryptionKeyAndItsLoads(t *testing.T) {
	b := person(t, 2)
	made := b.Make("B", 1, later)
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	encryption := func(in cardview.Input) cardview.Key {
		t.Helper()
		for _, k := range in.Folders[0].Keys {
			if k.Role == cardview.RoleEncryption {
				return k
			}
		}
		t.Fatal("no encryption key")
		return cardview.Key{}
	}
	in, v := w.clean(card(t, spare))
	wantKey(t, "on no card yet", encryption(in), cardview.RoleEncryption, cardview.KeyInUse, cardview.NoCard)
	allowed(t, "a spare card", v, cardview.NormalYes, cardview.NormalYes)

	b.Load(severaltest.Card{Name: "day-a", Serial: dayCard}, made)
	in, v = w.clean(card(t, dayCard))
	wantKey(t, "loaded", encryption(in), cardview.RoleEncryption, cardview.KeyInUse, cardview.Yes, dayCard)
	refused(t, "the loaded card that shows no key", v, cardview.ReasonKeyGone)
	in, v = w.clean(card(t, dayCard, at{"decryption", encryption(in).Public}))
	refused(t, "the loaded card", v, cardview.ReasonInUse)
	if k := encryption(in); k.Part != cardview.PartOpenPGP || len(k.Fingerprint) != 20 {
		t.Errorf("the encryption key is %+v", k)
	}

	b.StoppedLoad(severaltest.Card{Name: "day-b", Serial: newDay}, made)
	in, v = w.clean(hidden(card(t, newDay), "decryption"))
	wantKey(t, "a second load stopped", encryption(in), cardview.RoleEncryption, cardview.KeyInUse, cardview.No, dayCard)
	refused(t, "the card of the stopped load, which hides a key", v, cardview.ReasonRecords)
}

// Two owners share two root cards: each has a row of its own. What ended for one is in use for the other.
func TestRootKeysOfTwoOwnersOnSharedCards(t *testing.T) {
	a, b := person(t, 2), person(t, 3)
	a.RevokeKey("B", openpgp.Superseded)
	a.RevokeKey("C", openpgp.Superseded)
	w := newWorld(t)
	w.owner("Ada", a.Dir)
	w.owner("Bob", b.Dir)
	w.card(rootOne, "root-a")
	w.card(rootTwo, "root-b")
	both := card(t, rootOne, at{"83", mainKey(t, a, "B")}, at{"87", mainKey(t, b, "B")})
	in, v := w.clean(both)
	wantKey(t, "of Ada", key(t, in, mainKey(t, a, "B")), cardview.RoleMainKey, cardview.KeyEnded, cardview.Yes, rootOne)
	wantKey(t, "of Bob", key(t, in, mainKey(t, b, "B")), cardview.RoleMainKey, cardview.KeyInUse, cardview.Yes, rootOne)
	refused(t, "the shared card", v, cardview.ReasonInUse)

	// Bob's folder is on a USB stick that is not there. Ada's folder still says what it knows.
	away := filepath.Join(t.TempDir(), "away")
	w.ok(os.Rename(b.Dir, away))
	r, v := w.read(both)
	refused(t, "the shared card without the folder of Bob", v, cardview.ReasonFolder, cardview.ReasonRecords)
	says(t, r, b.Dir)
	wantKey(t, "of Ada, still", key(t, r.Input, mainKey(t, a, "B")), cardview.RoleMainKey, cardview.KeyEnded, cardview.Yes, rootOne)
	if len(r.Input.Folders) != 2 || r.Input.Folders[1].Readable || r.Input.Folders[1].Owner != "Bob" || r.Input.PlansRead {
		t.Errorf("the folder that is not there: %+v", r.Input)
	}
}

// A signing key of a person without an earlier key: on a card, in a cloud key service, and in a file.
func TestASigningKeyOnACardInACloudAndInAFile(t *testing.T) {
	make := func(born bool) *severaltest.Bundle {
		b := onCards(t, 2)
		b.FirstBirth(nil)
		b.BindCard("B", "sign", "release", severaltest.Card{Name: "sign-a", Serial: dayCard}, born, later)
		return b
	}
	ask := func(b *severaltest.Bundle, c cardview.Card) (cardview.Key, cardview.View) {
		w := newWorld(t)
		w.owner("Example", b.Dir)
		in, v := w.clean(c)
		return key(t, in, b.LastSubkey()), v
	}

	onCard := make(true)
	k, v := ask(onCard, card(t, dayCard, at{"signature", onCard.LastSubkey()}))
	wantKey(t, "on a card", k, cardview.RoleSigning, cardview.KeyInUse, cardview.Yes, dayCard)
	refused(t, "the card with the signing key", v, cardview.ReasonInUse)

	cloud := make(false)
	toCloud(t, cloud, "B", "release")
	k, v = ask(cloud, card(t, spare))
	wantKey(t, "in a cloud", k, cardview.RoleSigning, cardview.KeyInUse, cardview.NoCard)
	allowed(t, "a spare card beside a cloud key", v, cardview.NormalYes, cardview.NormalYes)
	_, v = ask(cloud, card(t, spare, at{"signature", cloud.LastSubkey()}))
	refused(t, "a card that shows the key of the cloud", v, cardview.ReasonInUse)

	inFile := make(false)
	editNewest(t, inFile.Dir, func(r *files.Record) { r.Requests[0].Policy.Delegation.Card = "" })
	k, v = ask(inFile, card(t, spare))
	wantKey(t, "in a file", k, cardview.RoleSigning, cardview.KeyInUse, cardview.NoCard)
	allowed(t, "a spare card beside a key in a file", v, cardview.NormalYes, cardview.NormalYes)

	// The record says a file, and names a card: nobody knows where the key is.
	either := make(false)
	k, v = ask(either, hidden(card(t, spare), "signature"))
	wantKey(t, "in a file, for a card", k, cardview.RoleSigning, cardview.KeyInUse, cardview.No)
	refused(t, "a card that hides a key", v, cardview.ReasonRecords)
}

// The root keys of a company: in use, one revoked, and one replaced with an overlap.
func TestTheRootKeysOfACompany(t *testing.T) {
	const first, second, third = "1234567", "7654321", "8800002"
	b := company(t)
	w := newWorld(t)
	w.owner("Example", b.Dir)
	w.card(first, "root-1")
	root := func(label string) []byte { return companyKey(t, b, label, port.PurposeX509Root) }
	recovery := func(label string) []byte { return companyKey(t, b, label, port.PurposeBackupRecovery) }
	write := func() { b.Files["ritueel.yaml"] = []byte(settings); b.Write() }

	write()
	in, v := w.clean(card(t, first, at{"86", root("A")}))
	refused(t, "the first card", v, cardview.ReasonInUse)
	wantKey(t, "the root", key(t, in, root("A")), cardview.RoleRoot, cardview.KeyInUse, cardview.Yes, first)
	wantKey(t, "the GPG key", key(t, in, companyKey(t, b, "A", port.PurposeOpenPGPPrimary)), cardview.RoleMainKey, cardview.KeyInUse, cardview.Yes, first)
	wantKey(t, "the recovery key", key(t, in, recovery("A")), cardview.RoleBackupRecovery, cardview.KeyInUse, cardview.Yes, first)
	software := 0
	for _, k := range in.Folders[0].Keys {
		if k.RecordTest != true || k.WantedTest {
			t.Errorf("the marks of a test key are %v and %v, and no wanted file says it", k.RecordTest, k.WantedTest)
		}
		if k.Role == cardview.RoleBackupRecovery && k.HomesTold == cardview.NoCard {
			software++
		}
	}
	if software != 1 {
		t.Errorf("%d recovery pairs in software, want 1", software)
	}
	_, v = w.clean(card(t, spare))
	allowed(t, "a spare card", v, cardview.NormalYes, cardview.NormalYes)

	b.Revoke("A", files.ReasonCompromised)
	write()
	in, v = w.clean(card(t, first, at{"86", root("A")}))
	wantKey(t, "the revoked root", key(t, in, root("A")), cardview.RoleRoot, cardview.KeyEnded, cardview.Yes, first)
	if key(t, in, root("A")).EndedOn.IsZero() {
		t.Error("the day of the revocation is not given")
	}
	allowed(t, "the card of the revoked root", v, cardview.NormalYes, cardview.NormalYes)
	_, v = w.clean(card(t, first, at{"86", root("A")}, at{"89", recovery("A")}))
	allowed(t, "the card of the revoked root with its recovery key", v, cardview.StrongerYes, cardview.NormalYes)
	_, v = w.clean(card(t, second, at{"86", root("B")}))
	refused(t, "the card that stays", v, cardview.ReasonInUse)

	// C takes the place of B. Until the overlap ends both are in use.
	b = company(t)
	w = newWorld(t)
	b.Add("C", "A", replacesB)
	attest(t, b, "C")
	write()
	w.owner("Example", b.Dir)
	in, v = w.clean(card(t, second, at{"86", root("B")}))
	refused(t, "the card that is replaced, in the overlap", v, cardview.ReasonInUse)
	wantKey(t, "the new root", key(t, in, root("C")), cardview.RoleRoot, cardview.KeyInUse, cardview.Yes, third)
	_, v = w.clean(card(t, third, at{"86", root("C")}))
	refused(t, "the new card", v, cardview.ReasonInUse)
	b.Retire("B", endsB)
	write()
	_, v = w.clean(card(t, second, at{"86", root("B")}))
	allowed(t, "the card that was replaced, after the overlap", v, cardview.NormalYes, cardview.NormalYes)
	_, v = w.clean(card(t, third, at{"86", root("C")}))
	refused(t, "the new card, after the overlap", v, cardview.ReasonInUse)
}

// The card files of a company: a server card is never emptied, and no card opens old mail.
func TestTheCardFilesOfACompany(t *testing.T) {
	b := company(t)
	w := newWorld(t)
	w.owner("Example", b.Dir)
	cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
	cardFile(t, b.Dir, "server-a", newDay, "server")
	_, v := w.clean(card(t, newDay))
	refused(t, "the server card", v, cardview.ReasonNotReset)
	in, v := w.clean(card(t, dayCard))
	allowed(t, "an empty card with a card file", v, cardview.NormalYes, cardview.NormalYes)
	if c := in.Folders[0].Cards; len(c) != 2 || c[0].OldMail != cardview.No || c[1].OldMail != cardview.No {
		t.Errorf("the cards are %+v", c)
	}
}

// A test root of ritueel's own ceremony lives in key files, so it is on no card.
func TestARootInKeyFiles(t *testing.T) {
	m := ceremonytest.Bundle(t, ceremonytest.Options{Step: ceremonytest.Recorded})
	w := newWorld(t)
	w.ok(w.addAsItIs("Example", m.Dir))
	in, v := w.clean(card(t, spare))
	allowed(t, "a spare card", v, cardview.NormalYes, cardview.NormalYes)
	if len(in.Folders[0].Keys) == 0 {
		t.Error("the folder gives no key")
	}
	for _, k := range in.Folders[0].Keys {
		if k.HomesTold != cardview.NoCard || k.State != cardview.KeyInUse || !k.RecordTest {
			t.Errorf("a key in a file is %+v", k)
		}
	}
}

// Only the record and the wanted file together make a test key.
func TestATestKey(t *testing.T) {
	b := company(t)
	w := newWorld(t)
	w.owner("Example", b.Dir)
	put(t, b.Dir, "want/roots/tls.yaml", []byte("version: 1\nkind: x509\ntest: true\n"))
	shown := card(t, "1234567", at{"86", companyKey(t, b, "A", port.PurposeX509Root)})
	_, v := w.clean(shown)
	allowed(t, "a card with a test key", v, cardview.NormalYes, cardview.NormalYes)
	put(t, b.Dir, "want/roots/tls.yaml", []byte("version: 1\nkind: x509\ntest: false\n"))
	_, v = w.clean(shown)
	refused(t, "a wanted file that says no test", v, cardview.ReasonInUse)
}

// The main key that ended, and the day card below it, which still opens old mail.
func TestAKeyThatEnded(t *testing.T) {
	b := person(t, 2)
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
	signing := b.LastSubkey()
	b.RevokeKey("B", openpgp.Superseded)
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
	in, v := w.clean(card(t, rootOne, at{"83", mainKey(t, b, "B")}))
	allowed(t, "the root card of the key that ended", v, cardview.NormalYes, cardview.NormalYes)
	wantKey(t, "the subkey below it", key(t, in, signing), cardview.RoleSigning, cardview.KeyEnded, cardview.Yes, dayCard)
	_, v = w.clean(card(t, rootTwo, at{"83", mainKey(t, b, "C")}))
	refused(t, "the standby that took its place", v, cardview.ReasonInUse)
	_, v = w.clean(card(t, dayCard, at{"signature", signing}))
	refused(t, "the old day card", v, cardview.ReasonOldMail)
}

// A person whose one key, from before, ended: the card that a ceremony wrote for it still opens old mail.
func TestTheOnlyKeyEnded(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.BindCard("A", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
	signing := b.LastSubkey()
	cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
	cardFile(t, b.Dir, "day-b", newDay, "day-to-day")
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	in, v := w.clean(card(t, newDay))
	allowed(t, "a card that no ceremony wrote", v, cardview.NormalYes, cardview.NormalYes)
	wantKey(t, "the key from before", key(t, in, mainKey(t, b, "A")), cardview.RoleMainKey, cardview.KeyInUse, cardview.NoCard)
	b.RevokeKey("A", openpgp.Superseded)
	_, v = w.clean(card(t, dayCard, at{"signature", signing}))
	refused(t, "the card of the key that ended", v, cardview.ReasonOldMail)
	_, v = w.clean(card(t, newDay))
	allowed(t, "the other card", v, cardview.NormalYes, cardview.NormalYes)
}

// An intermediate is the key of a service, in a file here. No record says that it ended.
func TestAnIntermediateOfACompany(t *testing.T) {
	b := company(t)
	r := requesttest.New(t, "mesh-2026", "mesh.example.org")
	b.Renew("A", companytest.Renewal{Request: r, Names: []string{"mesh.example.org"}})
	w := newWorld(t)
	w.owner("Example", b.Dir)
	service := der(t, &r.Key.PublicKey)
	in, v := w.clean(card(t, spare, at{"9c", service}))
	wantKey(t, "the intermediate", key(t, in, service), cardview.RoleOther, cardview.KeyInUse, cardview.NoCard)
	refused(t, "a card with the key of the intermediate", v, cardview.ReasonInUse)
	_, v = w.clean(card(t, spare))
	allowed(t, "a spare card", v, cardview.NormalYes, cardview.NormalYes)
}

// A subkey that was revoked alone has ended, and its card can be emptied.
func TestASubkeyThatWasReplaced(t *testing.T) {
	b := person(t, 2)
	old := b.BindCard("B", "sign", "day", severaltest.Card{Name: "day-a", Serial: dayCard}, true, later)
	oldKey := b.LastSubkey()
	b.BindCard("B", "sign", "day-b", severaltest.Card{Name: "day-b", Serial: newDay}, true, later.AddDate(0, 0, 1))
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	_, v := w.clean(card(t, dayCard, at{"signature", oldKey}))
	refused(t, "the old card while both are in use", v, cardview.ReasonInUse)
	b.Revoke("B", later.AddDate(0, 0, 2), old)
	_, v = w.clean(card(t, dayCard, at{"signature", oldKey}))
	allowed(t, "the old card after the old key ended", v, cardview.NormalYes, cardview.NormalYes)
	_, v = w.clean(card(t, newDay, at{"signature", b.LastSubkey()}))
	refused(t, "the new card", v, cardview.ReasonInUse)
}

func stoppedPlan() *owners.Plan {
	return &owners.Plan{
		AgreedAt: severaltest.Born, Bundle: "gpg",
		Answers: guide.Answers{
			Goal: guide.GoalMakeGPG, Key: guide.KeyGPG, Place: guide.PlaceCards, Below: guide.PlaceCards, DailyCards: 1,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, Daily: []string{"day-a"}},
		},
	}
}

// A plan of a goal that stopped half way names its cards by name only.
func TestAPlanThatStoppedHalfWay(t *testing.T) {
	w := newWorld(t)
	ada := w.owner("Ada")
	w.ok(w.store.Save(w.list))
	w.ok(w.store.SavePlan(ada, stoppedPlan()))
	w.card(rootOne, "root-a")
	w.card(rootTwo, "root-b")
	w.card(spare, "spare-a")
	_, v := w.clean(card(t, spare))
	refused(t, "a name that nobody knows can be any card", v, cardview.ReasonInPlan)

	w.card(dayCard, "day-a")
	in, v := w.clean(card(t, spare))
	allowed(t, "a card that the plan does not name", v, cardview.NormalYes, cardview.NormalYes)
	if len(in.Stops) != 1 || in.Stops[0].CardsTold != cardview.Yes || len(in.Stops[0].Serials) != 3 {
		t.Errorf("the stop is %+v", in.Stops)
	}
	_, v = w.clean(card(t, dayCard))
	refused(t, "a card of the plan", v, cardview.ReasonInPlan)

	put(t, w.store.OwnerPath(ada), "plan.json", []byte("{\"version\":2}\n"))
	r, v := w.read(card(t, spare))
	refused(t, "a plan of a later version", v, cardview.ReasonRecords)
	says(t, r, "the plan that was stopped")
}

// The folder of one owner knows a card by the name that the plan of another owner uses for a card nobody knows.
func TestANameOfAnotherOwnerExplainsNoPlan(t *testing.T) {
	b := person(t, 2)
	cardFile(t, b.Dir, "day-a", dayCard, "day-to-day")
	w := newWorld(t)
	w.owner("Bob", b.Dir)
	ada := w.owner("Ada")
	w.ok(w.store.Save(w.list))
	w.ok(w.store.SavePlan(ada, stoppedPlan()))
	w.card(rootOne, "root-a")
	w.card(rootTwo, "root-b")
	_, v := w.clean(card(t, spare))
	refused(t, "the card can be the day card of Ada", v, cardview.ReasonInPlan)
}

// A ceremony that stopped and that no record settles names its card. After it is closed the key it bound is still given.
func TestAnOpenCeremony(t *testing.T) {
	b := person(t, 2)
	b.StoppedBind("B", "sign", "day", severaltest.Card{Name: "day-b", Serial: newDay}, later)
	bound := b.LastSubkey()
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	in, v := w.clean(card(t, newDay, at{"signature", bound}))
	wantKey(t, "the key of the closed ceremony", key(t, in, bound), cardview.RoleOther, cardview.KeyInUse, cardview.No)
	refused(t, "a card that shows it", v, cardview.ReasonInUse)
	_, v = w.clean(card(t, spare))
	allowed(t, "a spare card, the ceremony is closed", v, cardview.NormalYes, cardview.NormalYes)

	w.ok(os.RemoveAll(filepath.Join(b.Dir, newest(t, b.Dir))))
	r, v := w.read(card(t, newDay))
	refused(t, "the card of the open ceremony", v, cardview.ReasonInPlan)
	if s := r.Input.Stops; len(s) != 1 || s[0].CardsTold != cardview.Yes || len(s[0].Serials) != 1 || s[0].Serials[0] != newDay {
		t.Errorf("the stop is %+v", s)
	}
	_, v = w.read(card(t, spare))
	allowed(t, "a card that it does not name", v, cardview.NormalYes, cardview.NormalYes)

	put(t, b.Dir, newest(t, b.Dir)+"/"+files.PlanFile, []byte("{}"))
	r, v = w.read(card(t, spare))
	refused(t, "an open ceremony whose plan cannot be read", v, cardview.ReasonRecords)
	says(t, r, "does not say its cards")
}

// A birth that stopped made keys: they are in use while it is open. After it was closed the records say that they were
// never used.
func TestTheKeysOfABirthThatStopped(t *testing.T) {
	b := company(t)
	c := b.Add("C", "A", replacesB)
	made := companyKey(t, b, "C", port.PurposeX509Root)
	w := newWorld(t)
	w.owner("Example", b.Dir)
	nothing := func(string) bool { return false }
	b.Stop(c, nothing)
	put(t, b.Dir, "ritueel.yaml", []byte(settings))
	in, v := w.clean(card(t, spare, at{"86", made}))
	refused(t, "a card with a key of the open birth", v, cardview.ReasonInUse)
	if len(in.Stops) != 1 {
		t.Errorf("the stops are %+v", in.Stops)
	}
	_, v = w.clean(card(t, "8800002"))
	refused(t, "the card that the open birth names", v, cardview.ReasonInPlan)

	b = company(t)
	c = b.Add("C", "A", replacesB)
	made = companyKey(t, b, "C", port.PurposeX509Root)
	b.Close(c, nothing)
	w = newWorld(t)
	w.owner("Example", b.Dir)
	in, v = w.clean(card(t, "8800002", at{"86", made}))
	if k := key(t, in, made); k.State != cardview.KeyNeverUsed || k.Role != cardview.RoleRoot {
		t.Errorf("the key of the closed birth is %+v", k)
	}
	// Once a normal yes for PIV. But only this copy of the folder says that the birth did not finish: see
	// [TestTwoCopiesOfAFolder].
	allowed(t, "the card of the closed birth", v, cardview.StrongerYes, cardview.NormalYes)
}

// A folder that is not there, cannot be opened, is empty or is of a later version is named, and hides no other folder.
func TestAFolderThatCannotBeRead(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, dir string){
		"missing": func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable": func(t *testing.T, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("the superuser reads every folder")
			}
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		},
		"empty": func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"settings of a later version": func(t *testing.T, dir string) {
			put(t, dir, "ritueel.yaml", []byte(strings.Replace(settings, "version: 1", "version: 2", 1)))
		},
		"a record of a later version": func(t *testing.T, dir string) {
			p := newest(t, dir) + "/" + files.RecordFile
			data, err := os.ReadFile(filepath.Join(dir, p))
			if err != nil {
				t.Fatal(err)
			}
			put(t, dir, p, []byte(strings.Replace(string(data), `"version":1`, `"version":99`, 1)))
		},
		"a root file of a later version": func(t *testing.T, dir string) {
			put(t, dir, "roots/B/root.json", []byte(`{"version":99}`))
		},
		"a file that no record has": func(t *testing.T, dir string) {
			put(t, dir, "trust/new-kind.bin", []byte("?"))
		},
		"a card file of a later version": func(t *testing.T, dir string) {
			put(t, dir, "want/cards/day-a.yaml", []byte("version: 2\n"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			good, bad := person(t, 2), person(t, 3)
			w := newWorld(t)
			w.owner("Bob", bad.Dir)
			w.owner("Ada", good.Dir)
			w.card(spare, "spare-a")
			spoil(t, bad.Dir)
			r, v := w.read(card(t, spare))
			refused(t, "a card of the list", v, cardview.ReasonFolder)
			if f := r.Input.Folders; len(f) != 2 || f[0].Owner != "Bob" || f[0].Readable || !f[1].Readable {
				t.Errorf("the folders are %+v", f)
			}
			if len(r.NotRead) == 0 || r.NotRead[0].Owner != "Bob" || r.NotRead[0].Path != bad.Dir || r.NotRead[0].Why == "" {
				t.Errorf("not read: %+v", r.NotRead)
			}
			wantKey(t, "the key of the other folder", key(t, r.Input, mainKey(t, good, "B")), cardview.RoleMainKey, cardview.KeyInUse, cardview.Yes, rootOne)
		})
	}
}

// A public key that no record explains is given: as one in use when it waits for an answer, and as a fault in a completed
// file.
func TestAKeyThatNoRecordExplains(t *testing.T) {
	b := person(t, 2)
	waits := stranger(t)
	put(t, b.Dir, "requests/new/request.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: waits}))
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	in, v := w.clean(card(t, spare, at{"signature", waits}))
	wantKey(t, "the key of a request", key(t, in, waits), cardview.RoleOther, cardview.KeyInUse, cardview.No)
	refused(t, "a card that shows it", v, cardview.ReasonInUse)

	// a record says a change that this version does not know
	b.ApplyNothing()
	editNewest(t, b.Dir, func(r *files.Record) {
		r.Applied = []any{map[string]any{"change": "make-something-new", "object": "x"}}
	})
	r, _ := w.read(card(t, spare))
	if r.Input.Folders[0].Readable {
		t.Error("a folder with an unknown change is readable")
	}
	says(t, r, "make-something-new")
}

// A new folder has settings and no history. When the history of an old one is lost, its keys still stand in its files.
func TestAFolderWithoutAHistory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	put(t, dir, "ritueel.yaml", []byte(settings))
	w := newWorld(t)
	w.owner("Ada", dir)
	in, v := w.clean(card(t, spare))
	allowed(t, "a spare card beside a new folder", v, cardview.NormalYes, cardview.NormalYes)
	if len(in.Folders) != 1 || len(in.Folders[0].Keys) != 0 {
		t.Errorf("the folders are %+v", in.Folders)
	}

	b := person(t, 2)
	w.owner("Bob", b.Dir)
	w.ok(os.RemoveAll(filepath.Join(b.Dir, "history")))
	_, v = w.read(card(t, rootOne, at{"83", mainKey(t, b, "B")}))
	refused(t, "a root card of a folder that lost its history", v, cardview.ReasonInUse)
}

// An empty list says that there is nothing. No list, or one that cannot be read, says nothing.
func TestTheList(t *testing.T) {
	w := newWorld(t)
	in, v := w.clean(card(t, spare))
	allowed(t, "an empty list", v, cardview.NormalYes, cardview.NormalYes)
	if !in.ListRead || !in.PlansRead || len(in.Folders) != 0 || len(in.Stops) != 0 {
		t.Errorf("the input of an empty list is %+v", in)
	}
	for name, spoil := range map[string]func(path string) error{
		"a later version": func(path string) error { return os.WriteFile(path, []byte("{\"version\":2}\n"), 0o600) },
		"damaged":         func(path string) error { return os.WriteFile(path, []byte("{"), 0o600) },
		"missing":         os.Remove,
	} {
		w := newWorld(t)
		w.ok(w.store.Save(w.list))
		w.ok(spoil(w.store.ListPath()))
		r := cardfacts.Read(context.Background(), w.home, "", card(t, spare))
		refused(t, name, cardview.Of(r.Input), cardview.ReasonRecords)
		says(t, r, w.store.ListPath())
		if r.NeverEmpty != cardview.Unknown {
			t.Errorf("%s: the mark is %v, and nobody read it", name, r.NeverEmpty)
		}
	}
	r := cardfacts.Read(context.Background(), "not-a-whole-path", "", card(t, spare))
	refused(t, "no home folder", cardview.Of(r.Input), cardview.ReasonRecords)
	if r.NeverEmpty != cardview.Unknown {
		t.Errorf("no home folder: the mark is %v", r.NeverEmpty)
	}
}

// The mark "never empty this card" is No only when the list of the person and that of the practice were read, and a practice
// that never was has no mark.
func TestTheMarkIsKnownOnlyFromListsThatWereRead(t *testing.T) {
	w := newWorld(t)
	w.ok(w.store.Save(w.list))
	if r := cardfacts.Read(context.Background(), w.home, "", card(t, spare)); r.NeverEmpty != cardview.No {
		t.Errorf("the mark is %v", r.NeverEmpty)
	}
	practice, err := owners.OpenPractice(w.home, "")
	w.ok(err)
	w.ok(practice.Save(&owners.List{}))
	if r := cardfacts.Read(context.Background(), w.home, "", card(t, spare)); r.NeverEmpty != cardview.No {
		t.Errorf("with a practice the mark is %v", r.NeverEmpty)
	}
	w.ok(os.WriteFile(practice.ListPath(), []byte("{"), 0o600))
	if r := cardfacts.Read(context.Background(), w.home, "", card(t, spare)); r.NeverEmpty != cardview.Unknown {
		t.Errorf("with a broken practice list the mark is %v", r.NeverEmpty)
	}
}

// A folder in the default place that the list does not name is read too, and so are the keys of a practice.
func TestFoldersThatTheListDoesNotName(t *testing.T) {
	b := person(t, 2)
	put(t, b.Dir, "ritueel.yaml", []byte(settings))
	w := newWorld(t)
	w.ok(w.store.Save(w.list))
	w.ok(os.MkdirAll(filepath.Join(w.store.DataPath(), "ada"), 0o700))
	w.ok(os.Rename(b.Dir, filepath.Join(w.store.DataPath(), "ada", "gpg")))
	_, v := w.clean(card(t, rootOne, at{"83", mainKey(t, b, "B")}))
	refused(t, "a root card of a folder that left the list", v, cardview.ReasonInUse)

	p := person(t, 2)
	put(t, p.Dir, "ritueel.yaml", []byte(settings))
	practice, err := owners.OpenPractice(w.home, "")
	w.ok(err)
	list := &owners.List{}
	_, err = list.AddOwner("Ada")
	w.ok(err)
	w.ok(list.AddBundle("Ada", p.Dir))
	w.ok(practice.Save(list))
	_, v = w.clean(card(t, spare, at{"83", mainKey(t, p, "B")}))
	refused(t, "a card with a key of the practice that is not marked as a test key", v, cardview.ReasonInUse)

	// A caller that locks the folders gets every one of them, also one that is missing.
	gone := filepath.Join(t.TempDir(), "gone")
	w.owner("Bob", gone)
	r, _ := w.read(card(t, spare))
	want := []cardfacts.Place{{Owner: "Bob", Path: gone}, {Owner: "ada", Path: filepath.Join(w.store.DataPath(), "ada", "gpg")}, {Owner: "Ada", Path: p.Dir}}
	if !slices.Equal(r.Folders, want) {
		t.Errorf("the folders are %q, want %q", r.Folders, want)
	}
}
