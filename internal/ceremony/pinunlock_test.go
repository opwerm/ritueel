//go:build linux || darwin

package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The tests of the unlock of a root card whose PIN has no try left. The names have UnlockRootPIN.

const ulPIN = "zq7xw4" // the new PIN

// ulPerson is the person of an unlock, and the card that is plugged in.
type ulPerson struct {
	t      *testing.T
	dir    string
	card   *rootcardtest.Card
	name   string
	serial string
	// unplugged is true when the computer does not have the card.
	unplugged bool
	// pass, pins and yes are what is typed. The last entry is typed again.
	pass, pins []string
	pinErr     error
	yes        string
	// asked and words are what the person was asked and read, whys the reasons for another PIN, and events the lines.
	asked, words, whys []string
	events             []string
	// at runs at a question, before the answer.
	at func(question string)
}

func ulNew(t *testing.T, dir string, card *rootcardtest.Card, pass string) *ulPerson {
	return &ulPerson{t: t, dir: dir, card: card, name: "root-a", serial: "101", pass: []string{pass}, pins: []string{ulPIN}, yes: "root-a"}
}

func (p *ulPerson) question(name string) {
	p.asked = append(p.asked, name)
	if p.at != nil {
		p.at(name)
	}
}

func (p *ulPerson) next(lines *[]string) []byte {
	line := (*lines)[0]
	if len(*lines) > 1 {
		*lines = (*lines)[1:]
	}
	return []byte(line)
}

// unlock runs the unlock, and holds the bundle to be unchanged and the error to show no secret.
func (p *ulPerson) unlock(secrets ...string) (ceremony.PINUnlocked, error) {
	p.t.Helper()
	before := ulTree(p.t, p.dir)
	out, err := ceremony.UnlockRootPIN(context.Background(), ceremony.PINUnlockIn{
		FS: pfOpen(p.t, p.dir), Card: p.name, Serial: p.serial, Row: 2,
		Open: func(ctx context.Context, serial uint32, row int) (ceremony.PINUnlockCard, error) {
			p.asked = append(p.asked, "card")
			if p.unplugged {
				return nil, rootcard.ErrNoCard
			}
			o := p.card.Options(rootcard.JobUnblockPIN)
			o.Serial, o.Row = serial, row
			c, err := rootcard.Open(ctx, o)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Passphrase: func(_ context.Context, words []string, path string, again bool) ([]byte, error) {
			p.question("passphrase")
			if again != (len(words) == 0) || !strings.HasPrefix(path, "sealed/cards/") {
				p.t.Errorf("again %v, words %q, path %q", again, words, path)
			}
			p.words = append(p.words, words...)
			return p.next(&p.pass), nil
		},
		NewPIN: func(_ context.Context, why string) ([]byte, error) {
			p.question("pin")
			p.whys = append(p.whys, why)
			if p.pinErr != nil {
				return nil, p.pinErr
			}
			return p.next(&p.pins), nil
		},
		Confirm: func(_ context.Context, card string) ([]byte, error) {
			p.question("yes " + card)
			return []byte(p.yes), nil
		},
		Events: func(e ceremony.Event) {
			told := fmt.Sprint(e.Kind, " ", e.Line)
			p.events = append(p.events, told)
			if p.at != nil {
				p.at(told)
			}
		},
	})
	if after := ulTree(p.t, p.dir); after != before {
		p.t.Error("the bundle changed")
	}
	if err != nil {
		for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			for _, s := range append(secrets, ulPIN, rrPass, mrPass, mrPUK) {
				if strings.Contains(text, s) {
					p.t.Errorf("the error shows a secret: %.80s", text)
				}
			}
		}
	}
	return out, err
}

func ulTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	if err := filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		fmt.Fprintf(&b, "%s %x\n", path, data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// refused holds the outcome and the error to a refusal with the reason and the words, and the card to no PUK sent.
func (p *ulPerson) refused(out ceremony.PINUnlocked, err error, reason string, words ...string) {
	p.t.Helper()
	if err == nil || out.Outcome != rootcard.Unchanged || !slices.Contains(rrReasons(err), reason) {
		p.t.Fatalf("%v, %v, want the reason %s", out, err, reason)
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			p.t.Errorf("no %q in: %s", w, err)
		}
	}
	if n := p.card.Received(rootcardtest.ResetRetryCounter); n != 0 {
		p.t.Errorf("the PUK was sent %d times", n)
	}
}

// ulAdopted is a locked root card that a bundle adopted, and has no key yet.
func ulAdopted(t *testing.T) (*rrW, *ulPerson) {
	t.Helper()
	w := rrNew(t, rootcardtest.Options{})
	_, done, err := w.adopt(rrSomeone())
	w.adopted("the adoption", done, err)
	w.card.SpendPIN(0)
	return w, ulNew(t, w.dir(), w.card, rrPass)
}

// ulBorn is a locked root card with a main key.
func ulBorn(t *testing.T) (*mrW, *ulPerson) {
	t.Helper()
	m := mrNew(t, 1)
	m.cards[0] = rootcardtest.New(t, rootcardtest.Options{Serial: 101, PIN: string(mmkPINs[0]), PUK: mrPUK, ManagementKey: mmkKeys[0], ManagementKeyTouch: true})
	if _, _, err := m.birth(); err != nil {
		t.Fatal(err)
	}
	m.cards[0].SpendPIN(0)
	return m, ulNew(t, m.dir(), m.cards[0], mrPass)
}

func TestUnlockRootPINOfACardWithAKey(t *testing.T) {
	_, p := ulBorn(t)
	out, err := p.unlock()
	if err != nil || out.Outcome != rootcard.Changed || out.Keys != 1 {
		t.Fatal(out, err)
	}
	if !p.card.PINIs([]byte(ulPIN)) || !p.card.PUKIs([]byte(mrPUK)) || p.card.State().PIN.TriesLeft != 3 || p.card.State().PUK.TriesLeft != 3 {
		t.Error("the card does not have the new PIN, the PUK of before and all its tries")
	}
	if n := p.card.Received(rootcardtest.ResetRetryCounter); n != 1 {
		t.Errorf("the PUK was sent %d times", n)
	}
	if want := []string{"card", "passphrase", "pin", "yes root-a"}; !slices.Equal(p.asked, want) {
		t.Errorf("asked %v, want %v", p.asked, want)
	}
	if want := []string{"list 0", "line-begins 1", "line-done 1", "line-begins 2", "line-done 2"}; !slices.Equal(p.events, want) {
		t.Errorf("events %v, want %v", p.events, want)
	}
	said := strings.Join(p.words, " ")
	at := -1
	for _, part := range []string{"root-a is locked", "your keys are still on root-a", "Nothing was signed", "sealed/cards/root-a-", "choose a new PIN"} {
		i := strings.Index(said, part)
		if i <= at {
			t.Errorf("%q is not in its place in: %s", part, said)
		}
		at = i
	}
	// the next run finds a card that is not locked, and asks nothing
	p.asked = nil
	if out, err = p.unlock(); out.Outcome != rootcard.Unchanged || !slices.Contains(rrReasons(err), ceremony.ReasonPINNotLocked) || !slices.Equal(p.asked, []string{"card"}) {
		t.Error(out, err, p.asked)
	}
}

func TestUnlockRootPINOfACardWithoutAKey(t *testing.T) {
	w, p := ulAdopted(t)
	puk, key := w.secrets(w.sealed()[0])
	out, err := p.unlock(puk, key)
	if err != nil || out.Outcome != rootcard.Changed || out.Keys != 0 || !p.card.PINIs([]byte(ulPIN)) || !p.card.PUKIs([]byte(puk)) {
		t.Fatal(out, err)
	}
}

// The birth of a company's root seals the secrets again under a new passphrase, and that newer file is the one to open.
func TestUnlockRootPINAfterTheBirthOfACompanysRoot(t *testing.T) {
	w := coNew(t)
	old := w.both()
	if _, err := w.birth(); err != nil {
		t.Fatalf("the birth: %v\n%s", err, w.console.String())
	}
	w.cards["101"].SpendPIN(0)
	p := ulNew(t, w.dir, w.cards["101"], w.pass["root-a"])
	out, err := p.unlock()
	if err != nil || out.Outcome != rootcard.Changed || out.Keys == 0 || !p.card.PINIs([]byte(ulPIN)) {
		t.Fatal(out, err)
	}
	if strings.Contains(strings.Join(p.words, " "), old[0]) {
		t.Error("the file of the adoption was opened, and the birth wrote a newer one")
	}
}

func TestUnlockRootPINByTheTriesOfTheCard(t *testing.T) {
	_, p := ulBorn(t)
	if _, err := p.unlock(); err != nil {
		t.Fatal(err)
	}
	sent := p.card.Received(rootcardtest.ResetRetryCounter)
	for _, tc := range []struct {
		left   int
		reason string
		words  []string
	}{
		{3, ceremony.ReasonPINNotLocked, []string{"is not locked", "3 tries left", "cards check-pin root-a"}},
		{2, ceremony.ReasonPINNotLocked, []string{"is not locked", "2 tries left", "cards check-pin root-a"}},
		{1, ceremony.ReasonPINTriesLow, []string{"one try left. Stop and look up the PIN", "not locked", "keys are still on it"}},
	} {
		p.card.SpendPIN(tc.left)
		p.asked = nil
		out, err := p.unlock()
		if out.Outcome != rootcard.Unchanged || !slices.Contains(rrReasons(err), tc.reason) || !slices.Equal(p.asked, []string{"card"}) {
			t.Errorf("%d tries: %v %v, asked %v", tc.left, out, err, p.asked)
			continue
		}
		for _, w := range tc.words {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%d tries: no %q in: %s", tc.left, w, err)
			}
		}
	}
	if n := p.card.Received(rootcardtest.ResetRetryCounter); n != sent {
		t.Error("the PUK was sent to a card that is not locked")
	}
}

func TestUnlockRootPINByTheTriesOfThePUK(t *testing.T) {
	_, p := ulAdopted(t)
	for _, tc := range []struct {
		left   int
		reason string
		words  []string
	}{
		{2, ceremony.ReasonPINTriesLow, []string{"2 tries left", "needs 3", "by hand"}},
		{1, ceremony.ReasonPINTriesLow, []string{"1 try left", "needs 3"}},
		{0, ceremony.ReasonPUKLocked, []string{"nothing can unlock it", "counts as lost", "other root card"}},
	} {
		p.card.SpendPUK(tc.left)
		p.asked = nil
		out, err := p.unlock()
		p.refused(out, err, tc.reason, tc.words...)
		if !slices.Equal(p.asked, []string{"card"}) {
			t.Errorf("%d tries of the PUK: asked %v", tc.left, p.asked)
		}
	}
}

func TestUnlockRootPINWithWrongEntries(t *testing.T) {
	_, p := ulAdopted(t)

	p.pass = []string{"not the passphrase of this file"}
	out, err := p.unlock()
	p.refused(out, err, ceremony.ReasonWrongPassphrase, "did not open the sealed file")
	if want := []string{"card", "passphrase", "passphrase", "passphrase"}; !slices.Equal(p.asked, want) {
		t.Errorf("asked %v", p.asked)
	}

	p.pass, p.pins, p.asked, p.whys = []string{rrPass}, []string{"12345", "123456", "pąssword"}, nil, nil
	out, err = p.unlock()
	if err == nil || out.Outcome != rootcard.Unchanged || !strings.Contains(err.Error(), "still locked") {
		t.Error(out, err)
	}
	if len(p.whys) != 3 || p.whys[0] != "" || !strings.Contains(p.whys[1], "6 to 8 characters") || !strings.Contains(p.whys[2], "every new card has") {
		t.Errorf("told %q", p.whys)
	}

	p.pinErr, p.whys = prompt.ErrMismatch, nil
	if out, err = p.unlock(); err == nil || out.Outcome != rootcard.Unchanged || len(p.whys) != 3 || p.whys[1] != "The two entries were not the same." {
		t.Error(out, err, p.whys)
	}
	stop := errors.New("the person closed the window")
	p.pinErr = stop
	if out, err = p.unlock(); !errors.Is(err, stop) || out.Outcome != rootcard.Unchanged {
		t.Error(out, err)
	}

	p.pinErr, p.pins = nil, []string{ulPIN}
	for _, yes := range []string{"", "yes", "root-b", "root-a "} {
		p.yes = yes
		if out, err = p.unlock(); !errors.Is(err, ceremony.ErrNotConfirmed) || out.Outcome != rootcard.Unchanged {
			t.Errorf("%q: %v %v", yes, out, err)
		}
	}
	if p.card.Received(rootcardtest.ResetRetryCounter) != 0 || len(p.events) != 0 || p.card.State().PUK.TriesLeft != 3 {
		t.Error("something was sent before the yes")
	}
}

// What the bundle says of the card decides before the card is opened.
func TestUnlockRootPINByWhatTheBundleHas(t *testing.T) {
	sealed := func(w *rrW) string { return filepath.Join(w.dir(), filepath.FromSlash(w.sealed()[0])) }
	for name, tc := range map[string]struct {
		change func(t *testing.T, w *rrW, p *ulPerson)
		reason string
		words  []string
	}{
		"the file is missing": {func(t *testing.T, w *rrW, _ *ulPerson) {
			if err := os.Remove(sealed(w)); err != nil {
				t.Fatal(err)
			}
		}, ceremony.ReasonSealedMissing, []string{"locked file of the root card root-a", "backup", "Only that file"}},
		"the file is changed": {func(t *testing.T, w *rrW, _ *ulPerson) {
			if err := os.WriteFile(sealed(w), []byte("other bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, ceremony.ReasonSealedWrong, []string{"not the one that ritueel wrote", "backup"}},
		"another card": {func(_ *testing.T, _ *rrW, p *ulPerson) {
			p.name, p.serial = "root-b", "202"
		}, ceremony.ReasonCardOfOtherKeys, []string{"did not set up the root card root-b", "--dir"}},
		"a set-up that was stopped": {func(_ *testing.T, w *rrW, _ *ulPerson) {
			w.rcRecord("root-a", "101", 2, true)
		}, ceremony.ReasonUnfinishedCeremony, []string{"Finish the set-up first", "ritueel status"}},
	} {
		t.Run(name, func(t *testing.T) {
			w, p := ulAdopted(t)
			tc.change(t, w, p)
			out, err := p.unlock()
			p.refused(out, err, tc.reason, tc.words...)
			if len(p.asked) != 0 {
				t.Errorf("asked %v", p.asked)
			}
		})
	}
}

// An adoption that stopped at the PUK and is still open.
func TestUnlockRootPINWhileTheSetUpIsOpen(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	w.card.PullAfter(rootcardtest.Point{Command: rootcardtest.ChangeReference, N: 1})
	if _, _, err := w.adopt(rrSomeone()); err == nil {
		t.Fatal("the adoption did not stop")
	}
	w.card.Insert()
	w.card.SpendPIN(0)
	p := ulNew(t, w.dir(), w.card, rrPass)
	out, err := p.unlock()
	p.refused(out, err, ceremony.ReasonUnfinishedCeremony, "Finish the set-up first")
}

// The content of the file is held to the card, the ceremony and the generation, each with its own words.
func TestUnlockRootPINWithAFileOfAnotherSetUp(t *testing.T) {
	for name, tc := range map[string]struct {
		alter func(card string, ceremonyName *string, gen *int)
		words string
	}{
		"generation": {func(_ string, _ *string, gen *int) { *gen = 7 }, "another set-up of this card"},
		"ceremony":   {func(_ string, c *string, _ *int) { *c = "20250101T000000Z-apply" }, "another set-up of this card"},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNewWith(t, 1, tc.alter)
			m.cards[0].SpendPIN(0)
			p := ulNew(t, m.dir(), m.cards[0], mrPass)
			out, err := p.unlock()
			p.refused(out, err, ceremony.ReasonSealedWrong, tc.words, "backup")
		})
	}
	t.Run("card", func(t *testing.T) {
		w := rrNew(t, rootcardtest.Options{PUK: mrPUK, ManagementKey: mmkKeys[0]})
		w.rcWrite(rcAdoption{card: "root-a", serial: "101", gen: 1, content: func(folder string) []byte {
			data, err := software.SealCardSecrets([]byte(rrPass), &software.CardSecrets{Card: "root-b", Serial: "202", Generation: 1, Ceremony: folder,
				Secrets: []software.CardSecret{software.NewCardSecret("piv", "puk", []byte(mrPUK)), software.NewCardSecret("piv", "management-key", []byte(rrOwnMK))}})
			if err != nil {
				t.Fatal(err)
			}
			return data
		}})
		w.card.SpendPIN(0)
		p := ulNew(t, w.dir(), w.card, rrPass)
		out, err := p.unlock()
		p.refused(out, err, ceremony.ReasonSealedWrong, "secrets of another card")
	})
}

// A card with the right serial number and other keys gets nothing: it was reset, or it is not the card.
func TestUnlockRootPINOfACardWithOtherKeys(t *testing.T) {
	_, p := ulBorn(t)
	p.card = rootcardtest.New(t, rootcardtest.Options{Serial: 101, PIN: "48151623", PUK: mrPUK, ManagementKey: mmkKeys[0]})
	p.card.SpendPIN(0)
	out, err := p.unlock()
	p.refused(out, err, ceremony.ReasonCardKeysDiffer, "does not have the key in slot")
	if !slices.Equal(p.asked, []string{"card"}) {
		t.Errorf("asked %v", p.asked)
	}
}

func TestUnlockRootPINWithAPUKThatWasChanged(t *testing.T) {
	m := mrNew(t, 1) // its cards have another PUK than their sealed files
	m.cards[0].SpendPIN(0)
	p := ulNew(t, m.dir(), m.cards[0], mrPass)
	out, err := p.unlock()
	if out.Outcome != rootcard.Unchanged || !slices.Contains(rrReasons(err), ceremony.ReasonWrongPIN) || !strings.Contains(err.Error(), "Tries of its PUK left: 2") {
		t.Fatal(out, err)
	}
	if want := []string{"list 0", "line-begins 1", "stopped 1"}; !slices.Equal(p.events, want) {
		t.Errorf("events %v", p.events)
	}
	// the next run sends nothing: the floor of three tries keeps the last two
	out, err = p.unlock()
	if out.Outcome != rootcard.Unchanged || !slices.Contains(rrReasons(err), ceremony.ReasonPINTriesLow) || p.card.Received(rootcardtest.ResetRetryCounter) != 1 {
		t.Error(out, err)
	}
}

func TestUnlockRootPINWithoutTheCard(t *testing.T) {
	_, p := ulAdopted(t)
	p.unplugged = true
	out, err := p.unlock()
	p.refused(out, err, ceremony.ReasonCardUnknown, "was not found", "the root card root-a")
}

// The card is pulled at every question, before and after each command that carries a secret, and while the keys are read
// again. Whatever was left, the next run ends with a card that has the new PIN. The test of package rootcard pulls it at
// every command of the job.
func TestUnlockRootPINAfterEveryPull(t *testing.T) {
	resume := func(t *testing.T, p *ulPerson, out ceremony.PINUnlocked, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("the run did not stop")
		}
		p.card.Insert()
		locked := p.card.State().PIN.TriesLeft == 0
		if out.Outcome == rootcard.Unchanged && !locked || out.Outcome == rootcard.Changed && locked {
			t.Errorf("told %v, and locked is %v", out.Outcome, locked)
		}
		p.asked, p.at = nil, nil
		again, err := p.unlock()
		switch {
		case locked && (err != nil || again.Outcome != rootcard.Changed):
			t.Errorf("the next run: %v %v", again, err)
		case !locked && (!slices.Contains(rrReasons(err), ceremony.ReasonPINNotLocked) || !slices.Equal(p.asked, []string{"card"})):
			t.Errorf("the next run of an unlocked card: %v, asked %v", err, p.asked)
		}
		if !p.card.PINIs([]byte(ulPIN)) || !p.card.PUKIs([]byte(mrPUK)) || p.card.State().PIN.TriesLeft != 3 {
			t.Error("the card does not have the new PIN with all its tries")
		}
	}
	// one bundle serves all cuts: a run changes nothing in it
	m, _ := ulBorn(t)
	born := m.cards[0]
	relock := func() *ulPerson {
		born.SpendPIN(0)
		return ulNew(t, m.dir(), born, mrPass)
	}
	first := func(c rootcardtest.Command) rootcardtest.Point { return rootcardtest.Point{Command: c, N: 1} }
	for name, tc := range map[string]struct {
		at   string // the question or the event at which the pull is armed
		pull func()
		want rootcard.Outcome
	}{
		"at the passphrase":            {"passphrase", func() { born.PullBefore(first(rootcardtest.AnyCommand)) }, rootcard.Unchanged},
		"at the new PIN":               {"pin", func() { born.PullBefore(first(rootcardtest.AnyCommand)) }, rootcard.Unchanged},
		"at the yes":                   {"yes root-a", func() { born.PullBefore(first(rootcardtest.AnyCommand)) }, rootcard.Unchanged},
		"before the PUK":               {"yes root-a", func() { born.PullBefore(first(rootcardtest.ResetRetryCounter)) }, rootcard.Unknown},
		"after the PUK":                {"yes root-a", func() { born.PullAfter(first(rootcardtest.ResetRetryCounter)) }, rootcard.Unknown},
		"before the check":             {"yes root-a", func() { born.PullBefore(first(rootcardtest.Verify)) }, rootcard.Changed},
		"after the check":              {"yes root-a", func() { born.PullAfter(first(rootcardtest.Verify)) }, rootcard.Changed},
		"while the keys are read":      {"line-begins 2", func() { born.PullBefore(first(rootcardtest.AnyCommand)) }, rootcard.Changed},
		"after the keys began to read": {"line-begins 2", func() { born.PullAfter(first(rootcardtest.AnyCommand)) }, rootcard.Changed},
	} {
		t.Run(name, func(t *testing.T) {
			p := relock()
			p.t = t
			p.at = func(now string) {
				if now == tc.at {
					tc.pull()
				}
			}
			out, err := p.unlock()
			if out.Outcome != tc.want {
				t.Errorf("told %v, want %v", out.Outcome, tc.want)
			}
			resume(t, p, out, err)
		})
	}
}

// Every ceremony that meets a locked card names the way back.
func TestALockedCardStopsABirthWithTheWayBack(t *testing.T) {
	m := mrNew(t, 1)
	m.cards[0].SpendPIN(0)
	_, _, err := m.birth()
	if !slices.Contains(rrReasons(err), ceremony.ReasonPINLocked) || !strings.Contains(err.Error(), "ritueel cards unlock root-a") || !strings.Contains(err.Error(), "keys are still on it") {
		t.Fatal(err)
	}
}
