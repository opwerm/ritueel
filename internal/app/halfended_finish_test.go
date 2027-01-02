//go:build linux

package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
)

// The whole way of an end of a root key that the command "ritueel revoke" left half done: what the pages say, and how the person
// finishes it. The files do not say why the key ends, and the card can hold a GPG main key that still signs.

// samePIN types the PIN of every root card.
type samePIN struct{}

func (samePIN) PIN(context.Context, string, string) ([]byte, error) { return []byte(rootPINs), nil }

// halfEndRoot leaves the bundle of the root as the command leaves it when it stops between the new files and the record: the
// command runs in a copy, and the new files alone go back. The caller has the app look again. Afterwards no card is plugged in.
func (r *rig) halfEndRoot(card string, reason openpgp.Reason) {
	r.t.Helper()
	f := r.rootFacts()
	key := f.rootKey(card)
	r.endFolder()
	removal, err := os.ReadFile(r.computer.at("Documents", "ends", key.Pin+".removal.jws"))
	if err != nil {
		r.t.Fatal(err)
	}
	dir := r.t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(f.Dir)); err != nil {
		r.t.Fatal(err)
	}
	for _, k := range f.keysThatStay(card) {
		r.plug(k.Card)
	}
	w, err := next.OpenToWrite(dir)
	if err != nil {
		r.t.Fatal(err)
	}
	env := r.s.cfg.Env
	env.Now, env.In, env.InIsTerminal, env.Out = r.clock, strings.NewReader(key.Pin[:8]+"\n"), true, ceremony.NewConsole(io.Discard, io.Discard)
	_, err = ceremony.RevokeCompany(r.t.Context(), ceremony.CompanyRevokeIn{Writer: w, Env: env, Label: key.Label, Reason: reason, Removal: removal,
		Prompts: samePIN{}, Open: func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error) {
			c, err := r.s.cfg.Readers.Cards.CompanySign(ctx, serial, row, purpose)
			if err != nil {
				return nil, err
			}
			return c.(ceremony.RootSignCard), nil
		}})
	if err = errors.Join(err, w.Close()); err != nil {
		r.t.Fatal(err)
	}
	sets, err := os.ReadDir(filepath.Join(dir, "trust"))
	if err != nil {
		r.t.Fatal(err)
	}
	made := 0
	for _, set := range sets {
		to := filepath.Join(f.Dir, "trust", set.Name())
		if _, err := os.Stat(to); err == nil {
			continue
		}
		if err := os.CopyFS(to, os.DirFS(filepath.Join(dir, "trust", set.Name()))); err != nil {
			r.t.Fatal(err)
		}
		made++
	}
	if made != 1 {
		r.t.Fatalf("the command made %d trust sets", made)
	}
	r.noCards()
	r.person.mu.Lock()
	r.person.asked, r.person.said, r.person.pins, r.person.secrets = nil, nil, nil, nil
	r.person.mu.Unlock()
	r.mu.Lock()
	r.opened = nil
	r.mu.Unlock()
}

// noCards pulls every card out.
func (r *rig) noCards() {
	for name := range serials {
		if r.plugged(name) {
			r.unplug(name)
		}
	}
}

// again ends the program and starts it, and forgets what the end of the program itself reported.
func (r *rig) again() {
	r.t.Helper()
	r.stop()
	r.start()
	r.mu.Lock()
	r.faults = nil
	r.mu.Unlock()
}

// noCardAsked holds that no card was wanted or opened since [rig.noCards], and that no PIN and no passphrase was asked for. The person
// of the rig puts in every card that a page asks for.
func (r *rig) noCardAsked() {
	r.t.Helper()
	for name := range serials {
		if r.plugged(name) {
			r.t.Errorf("the page asked for %s", name)
		}
	}
	r.mu.Lock()
	opened := slices.Clone(r.opened)
	r.mu.Unlock()
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	if len(opened) > 0 || len(r.person.pins) > 0 || len(r.person.secrets) > 0 {
		r.t.Errorf("the cards %d were opened, and %d PINs and %d secrets asked for", opened, len(r.person.pins), len(r.person.secrets))
	}
}

// gpgFacts are the facts of the GPG key of the person.
func (r *rig) gpgFacts() *Facts {
	r.t.Helper()
	for _, dir := range r.kept().Owners[0].Bundles {
		if f, err := readFacts(r.t.Context(), r.kept(), dir); err != nil {
			r.t.Fatal(err)
		} else if f.Company == nil {
			return f
		}
	}
	r.t.Fatal("there is no GPG key")
	return nil
}

// endedAs holds that the root key on the card is ended, once, for the reason.
func (r *rig) endedAs(card string, reason openpgp.Reason) {
	r.t.Helper()
	f := r.rootFacts()
	n := 0
	for _, k := range f.Company.Revoked {
		if k.Card == card && k.Reason == reason.Text {
			n++
		}
	}
	if n != 1 || len(f.Company.Revoked) != 1 || f.HalfEnded != nil || f.rootKey(card) != nil {
		r.t.Errorf("the record: %+v, half ended %+v, the keys %+v; faults %v; said %q", f.Company.Revoked, f.HalfEnded, f.Company.Keys, r.faults, r.person.said)
	}
}

var bothReasons = map[string]openpgp.Reason{wantStolen: openpgp.Compromised, wantEnd: openpgp.Superseded}

// The end of the root key alone stopped, on a card that holds a GPG main key too. Nothing says why, no page that the person can take
// ends the GPG key, and each of the two ways finishes the end as the person said. It asks for no card, whatever ends in between.
func TestAHalfDoneEndOfASharedRootKeyLeavesTheGPGKeyAlone(t *testing.T) {
	t.Parallel()
	for goal, reason := range bothReasons {
		t.Run(goal, func(t *testing.T) {
			t.Parallel()
			r := rootOn(t, true)
			r.halfEndRoot("root-a", reason)
			r.again()
			_, v := r.view(0)
			line := stoppedLine(v)
			if line == nil || line.Card != "root-a" || line.Why != finishStolen || line.On != r.idOf("root-a") || !line.Either || !strings.HasSuffix(line.Key, rootKeyEnd) {
				t.Fatalf("left to do: %+v", v.Left)
			}
			r.refusesAll(map[string]string{"the loss of the card": r.lostRoot("root-a")}, "stopped half way", "under “Left to do”", whatStolenMeans, whatReplacedMeans,
				"would end your GPG main key on root-a too, and that key still signs")
			r.refusesAll(map[string]string{"the loss of the other card": r.lostRoot("root-b"), "another new root key": r.rootWishOf("replace", "root-b")},
				"stopped half way", "under “Left to do”")

			wish := func() string { return strings.Replace(r.endOf("root-a"), `"goal":"end"`, `"goal":"`+goal+`"`, 1) }
			p := r.preview(wish())
			all := asJSON(t, p)
			means := map[string]string{wantStolen: whatStolenMeans, wantEnd: whatReplacedMeans}[goal]
			for _, say := range []string{means, newerCopy, signedAlready, "Your GPG main key on root-a", "it still signs"} {
				if !strings.Contains(all, say) {
					t.Errorf("the plan does not say %q: %s", say, all)
				}
			}
			if !p.CanStart || strings.Contains(p.Ready, "PIN") || strings.Contains(p.Ready, "root-b") {
				t.Errorf("the plan: %s", all)
			}
			at := r.restartsWith(wish, func(v View) string { return stepTitle(v) + ": " + string(v.Goal.Now.Phase) })
			if len(at) == 0 {
				t.Error("the program never ended")
			}
			r.noCardAsked()
			r.endedAs("root-a", reason)
			if g := r.gpgFacts(); len(g.Ended) > 0 || g.Published != "root-a" || g.Standby != "root-b" {
				t.Errorf("the GPG key: published %s, standby %s, ended %v", g.Published, g.Standby, g.Ended)
			}
			_, v = r.view(0)
			if stoppedLine(v) != nil || !slices.Contains(v.Left, Left{Kind: leftPublishEnded, Key: wayRoot}) {
				t.Errorf("left to do: %+v", v.Left)
			}
			if said := strings.Join(r.person.said, " "); !strings.Contains(said, needRootKey) || !strings.Contains(said, oneRootKey) {
				t.Errorf("it said %q", said)
			}
			r.clean()

			// the card was lost after all: now the page of the card ends the GPG key too
			if p := r.preview(r.lostRoot("root-a")); !p.CanStart {
				t.Errorf("the loss of the card afterwards: %q", p.Why)
			}
		})
	}
}

// A plan about the lost card that was there already when the end stopped is held to the same, and the GPG key stays.
func TestAPlanAboutALostCardDoesNotEndTheGPGKeyBesideAHalfDoneEnd(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	r.halfEndRoot("root-a", openpgp.Superseded)
	dir := r.gpgFacts().Dir
	r.stop()
	r.keeper.mu.Lock()
	r.keeper.book.Plan = &Plan{Goal: lostRootID, Owner: r.keeper.book.Owners[0].Name, Dir: dir, AgreedAt: r.clock(),
		Roots: []string{"root-a", "root-b", "root-c"}, Days: []string{"day-b"}}
	r.keeper.mu.Unlock()
	r.start()
	r.walk(func(View) bool {
		return slices.ContainsFunc(r.saidNow(), func(s string) bool {
			return strings.Contains(s, "that key still signs") && strings.Contains(s, endPlanFirst)
		})
	})
	if g := r.gpgFacts(); len(g.Ended) > 0 {
		t.Errorf("the GPG key ended: %v", g.Ended)
	}
	if f := r.rootFacts(); f.HalfEnded == nil {
		t.Errorf("the end of the root key was finished: %+v", f.Company.Revoked)
	}
}

// The program ends right after the record. The plan that was kept says why the key ended, and the person still hears what to publish.
func TestAFinishThatStoppedAfterItsRecordStillSaysWhatToPublish(t *testing.T) {
	t.Parallel()
	for goal, reason := range bothReasons {
		t.Run(goal, func(t *testing.T) {
			t.Parallel()
			r := rootOn(t, true)
			r.halfEndRoot("root-a", reason)
			r.again()
			done := false
			r.person.mu.Lock()
			r.person.instead = func(title string) (string, error, bool) {
				if done || title != "Publish the new files now" {
					return "", nil, false
				}
				done = true // the page with these words goes away unread
				r.kill()
				return "", context.Canceled, true
			}
			r.person.mu.Unlock()
			r.wish(strings.Replace(r.endOf("root-a"), `"goal":"end"`, `"goal":"`+goal+`"`, 1))
			over := r.over()
			r.walk(over)
			if !done {
				t.Fatal("the program did not end after the record")
			}
			r.noCardAsked()
			r.endedAs("root-a", reason)
			if said := strings.Join(r.person.said, " "); !strings.Contains(said, needRootKey) || !strings.Contains(said, "The root key on root-a is ended.") {
				t.Errorf("it said %q", said)
			}
			if _, v := r.view(0); !slices.Contains(v.Left, Left{Kind: leftPublishEnded, Key: wayRoot}) || stoppedLine(v) != nil {
				t.Errorf("left to do: %+v", v.Left)
			}
		})
	}
}

// A root on cards of its own: the page of the lost card finishes the end without a card, and asks for the other card only when it
// makes the new root key. What was left to do about the place of the lost card goes away with the end, also when the plan stops there.
func TestTheFinishOfALostRootKeyAsksForNoCard(t *testing.T) {
	t.Parallel()
	r := rootOn(t, false)
	r.halfEndRoot("root-a", openpgp.Compromised)
	r.again()
	_, v := r.view(0)
	if line := stoppedLine(v); line == nil || line.Why != finishLost || line.On != r.idOf("root-a") || !line.Either {
		t.Fatalf("left to do: %+v", v.Left)
	}
	p := r.preview(r.lostRoot("root-a"))
	all := asJSON(t, p)
	for _, say := range []string{"Finish the end of the root key on root-a", signedAlready, whatStolenMeans, newerCopy, "go back"} {
		if !strings.Contains(all, say) {
			t.Errorf("the plan does not say %q: %s", say, all)
		}
	}
	if !p.CanStart {
		t.Fatalf("the plan cannot start: %q", p.Why)
	}
	r.wish(r.lostRoot("root-a"))
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Open && v.Goal.At > 0 })
	r.noCardAsked()
	r.endedAs("root-a", openpgp.Compromised)
	r.again() // the plan stands still then, and can be ended
	r.s.update(func() { r.s.left = List[Left]{{Kind: leftCardPlace, Card: "root-a", ApartFrom: "root-b"}} })
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	if v := r.walk(func(v View) bool { return v.Goal == nil }); slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftCardPlace && l.Card == "root-a" }) {
		t.Errorf("the place of the lost card is left to do: %+v", v.Left)
	}
	r.wish(r.lostRoot("root-a"))
	r.goesOn()
	if f := r.rootFacts(); len(f.Company.Keys) != 2 || f.rootKey("root-c") == nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	r.readsAndRests()
}

// The same root, whose key was only replaced: the record says so, and no other key ends.
func TestTheFinishOfAReplacedRootKey(t *testing.T) {
	t.Parallel()
	r := rootOn(t, false)
	r.halfEndRoot("root-a", openpgp.Superseded)
	r.again()
	r.wish(r.endOf("root-a"))
	r.goesOn()
	r.noCardAsked()
	r.endedAs("root-a", openpgp.Superseded)
	if f := r.rootFacts(); len(f.Company.Keys) != 1 || f.rootKey("root-b") == nil {
		t.Errorf("the root keys: %+v", f.Company.Keys)
	}
}

// A root key that nothing happened to is not ended as stolen by this goal, and the wish says where that is done.
func TestAStolenRootKeyIsEndedFromThePageOfItsCard(t *testing.T) {
	t.Parallel()
	r := rootOn(t, false)
	r.refusesAll(map[string]string{"stolen": strings.Replace(r.endOf("root-a"), `"goal":"end"`, `"goal":"stolen"`, 1)}, "from the page of its card")
}

// Three root keys: the end of A stopped, and then the card of B is lost. A is finished without the card of B, and B can end then.
func TestAHalfDoneEndIsFinishedWithoutTheCardThatIsLostNow(t *testing.T) {
	t.Parallel()
	r, _ := threeRootKeys(t)
	r.halfEndRoot("root-1", openpgp.Compromised)
	if err := r.s.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, v := r.view(0)
	if line := stoppedLine(v); line == nil || line.Why != finishLost || !line.Either {
		t.Fatalf("left to do: %+v", v.Left)
	}
	lost := func(name string) string { return `{"goal":"lost-root","card":"` + r.idOf(name) + `"}` } // the list of owners names no card here
	r.refusesAll(map[string]string{"the loss of B": lost("root-2")}, "The end of the key on root-1 stopped half way")
	p := r.preview(lost("root-1"))
	if !p.CanStart || strings.Contains(p.Ready, "PIN") || strings.Contains(p.Ready, "root-2") {
		t.Errorf("the plan: %s", asJSON(t, p))
	}
	r.wish(lost("root-1"))
	r.goesOn()
	r.noCardAsked()
	r.endedAs("root-1", openpgp.Compromised)
	if p := r.preview(lost("root-2")); !p.CanStart {
		t.Errorf("B cannot end: %q", p.Why)
	}
}

// B vouched for C and so has a CRL. It says why C ended, so nobody is asked, and the other reason is refused.
func TestTheFilesOfAnEndCanSayWhyTheKeyEnds(t *testing.T) {
	t.Parallel()
	for goal, reason := range bothReasons {
		t.Run(goal, func(t *testing.T) {
			t.Parallel()
			r, _ := threeRootKeys(t)
			r.halfEndRoot("added-c", reason)
			if err := r.s.look(t.Context()); err != nil {
				t.Fatal(err)
			}
			f := r.rootFacts()
			if f.HalfEnded == nil || !slices.Equal(f.HalfEnded.Reasons, []openpgp.Reason{reason}) {
				t.Fatalf("half ended: %+v", f.HalfEnded)
			}
			_, v := r.view(0)
			line := stoppedLine(v)
			if line == nil || line.Either || line.Why != map[string]string{wantStolen: finishLost, wantEnd: finishEnd}[goal] {
				t.Fatalf("left to do: %+v", v.Left)
			}
			if strings.Contains(f.endFirst(), "do not say why") {
				t.Errorf("it says %q", f.endFirst())
			}
			for other := range bothReasons {
				p := r.preview(strings.Replace(r.endOf("added-c"), `"goal":"end"`, `"goal":"`+other+`"`, 1))
				if p.CanStart != (other == goal) {
					t.Errorf("the finish as %s: %v, %q", other, p.CanStart, p.Why)
				}
			}
			r.wish(strings.Replace(r.endOf("added-c"), `"goal":"end"`, `"goal":"`+goal+`"`, 1))
			r.goesOn()
			r.noCardAsked()
			r.endedAs("added-c", reason)
		})
	}
}

// The passphrase is tried on the folder of the key whose cards the root has now, whatever other folder holds the same cards, and the
// question names the folder.
func TestThePassphraseIsThatOfTheFolderWithTheCardsOfTheRoot(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	root, gpg := r.rootFacts().Dir, r.gpgFacts().Dir
	old := t.TempDir()
	if err := os.CopyFS(old, os.DirFS(gpg)); err != nil {
		t.Fatal(err)
	}
	records, err := os.ReadDir(filepath.Join(old, "history"))
	if err != nil || len(records) < 2 {
		t.Fatalf("%d records, %v", len(records), err)
	}
	r.wish(r.lostRoot("root-a")) // the key moves on, and the copy does not
	r.plug("root-b")
	r.goesOn()
	cards := r.kept().Cards
	for name, owners := range map[string][]BookOwner{
		"my folders alone":              {{ID: "me", Bundles: []string{gpg, root}}},
		"an old copy of mine first":     {{ID: "me", Bundles: []string{old, gpg, root}}},
		"an old copy of another before": {{ID: "other", Bundles: []string{old}}, {ID: "me", Bundles: []string{gpg, root}}},
		"the root of another owner":     {{ID: "other", Bundles: []string{old, root}}, {ID: "me", Bundles: []string{gpg}}},
	} {
		f, err := readFacts(t.Context(), Book{Cards: cards, Owners: owners}, root)
		if err != nil {
			t.Fatal(err)
		}
		f.Sealed = nil // the root on shared cards has no locked file of its own; the new card of this goal brought one
		if got := lockedBundle(t.Context(), f); got.Dir != gpg {
			t.Errorf("%s: it opens %s", name, filepath.Base(got.Dir))
		}
	}
}

// A folder that cannot be read may hold the key of a card, so the card is not called empty.
func TestACardOfAnUnreadFolderIsNotCalledEmpty(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	r.stop()
	gpg := r.gpgFacts().Dir
	records, err := filepath.Glob(filepath.Join(gpg, "history", "*", "record.json"))
	if err != nil || len(records) == 0 {
		t.Fatal(records, err)
	}
	if err := os.WriteFile(records[0], []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.keeper.mu.Lock()
	r.keeper.book.Owners[0].Bundles = slices.DeleteFunc(slices.Clone(r.keeper.book.Owners[0].Bundles), func(dir string) bool { return dir == gpg })
	r.keeper.book.Owners[0].Bundles = append(r.keeper.book.Owners[0].Bundles, gpg)
	r.keeper.mu.Unlock()
	r.start()
	_, v := r.view(0)
	seen := false
	for _, c := range v.Cards {
		if c.State == holdsNothing {
			t.Errorf("%s: %s", c.Name, c.State)
		}
		seen = seen || c.Name == "day-a" && c.State == folderUnread
	}
	if !seen {
		t.Errorf("the cards: %s", asJSON(t, v.Cards))
	}
}
