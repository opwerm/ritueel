package ceremony_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The tests of the run of the adoption of a root card, on a simulated card. The names have RootCardRun.

const (
	rrPass  = "a passphrase of the sealed file only"
	rrOwn   = "Ab3dEf7h" // a PUK that the holder set
	rrOwnMK = "0f0e0d0c0b0a09080706050403020100aabbccddeeff0011"
)

// rrPerson answers the questions of the run, and counts them.
type rrPerson struct {
	pass, puk, key string
	asks           []string
}

func (p *rrPerson) NewPassphrase(context.Context) ([]byte, error) {
	p.asks = append(p.asks, "new passphrase")
	return []byte(p.pass), nil
}

func (p *rrPerson) SealedPassphrase(context.Context, string, bool) ([]byte, error) {
	p.asks = append(p.asks, "sealed passphrase")
	return []byte(p.pass), nil
}

func (p *rrPerson) CurrentPUK(context.Context, bool) ([]byte, error) {
	p.asks = append(p.asks, "puk")
	return []byte(p.puk), nil
}

func (p *rrPerson) CurrentManagementKey(context.Context, bool) ([]byte, error) {
	p.asks = append(p.asks, "management key")
	return []byte(p.key), nil
}

func rrSomeone() *rrPerson { return &rrPerson{pass: rrPass} }

// rrOTP is the management application of the card: OTP on until it is switched off.
type rrOTP struct {
	off, locked bool
	// lost has the answer of the switch lost, and gone has the card not come back after it.
	lost, gone bool
	switches   int
	// serial is the card that is plugged in; absent has none.
	serial uint32
	absent bool
}

type rrSession struct {
	o    *rrOTP
	info mgmtapp.Info
}

func (s rrSession) Opened() mgmtapp.Info { return s.info }
func (s rrSession) Close() error         { return nil }

func (s rrSession) SwitchOTPOff() (mgmtapp.Outcome, error) {
	s.o.switches++
	if s.o.lost {
		return mgmtapp.Unknown, errors.New("test: the answer was lost")
	}
	s.o.off = true
	return mgmtapp.ChangedRestarting, nil
}

func (o *rrOTP) open(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
	switch {
	case o.absent:
		return nil, errors.New("test: no card")
	case serial != openpgpapp.Serial(o.serial):
		return nil, openpgpapp.ErrWrongSerial
	}
	if o.gone && o.switches > 0 {
		return nil, errors.New("test: the card did not come back")
	}
	apps := mgmtapp.AppPIV | mgmtapp.AppOpenPGP
	if !o.off {
		apps |= mgmtapp.AppOTP
	}
	return rrSession{o: o, info: mgmtapp.Info{Serial: serial, Locked: o.locked, USB: mgmtapp.Interface{Enabled: apps}}}, nil
}

// rrW is a bundle whose root-a is due, with its card.
type rrW struct {
	*cgW
	card *rootcardtest.Card
	otp  *rrOTP
}

func rrNew(t *testing.T, o rootcardtest.Options) *rrW {
	t.Helper()
	if o.Serial == 0 {
		o.Serial = 101
	}
	if o.PIN == "" {
		o.PIN = "246813" // the holder sets it; an empty value of the simulated card is the factory one
	}
	return &rrW{cgW: rcNew(t), card: rootcardtest.New(t, o), otp: &rrOTP{serial: o.Serial}}
}

func (w *rrW) input(who ceremony.RootCardPrompts) ceremony.RootCardIn {
	return ceremony.RootCardIn{
		Prompts: who, Management: w.otp.open,
		Wait: func(context.Context, time.Duration) error { return nil },
		Open: func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error) {
			o := w.card.Options(rootcard.JobAdopt)
			o.Serial, o.Row = serial, row
			c, err := rootcard.Open(ctx, o)
			if err != nil {
				return nil, err
			}
			w.t.Cleanup(func() { _ = c.Close() })
			return c, nil
		},
	}
}

// adopt plans what is due and runs it with the person.
func (w *rrW) adopt(who *rrPerson) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	w.now = w.now.Add(time.Hour)
	p, found := w.rcPlan()
	w.ride = func(in *ceremony.RunIn) { in.RootCard = w.input(who) }
	done, err := w.run(p, found)
	return p, done, err
}

// sealed are the files under sealed/cards.
func (w *rrW) sealed() (out []string) {
	ents, err := os.ReadDir(filepath.Join(w.dir(), "sealed", "cards"))
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".rt-") {
			out = append(out, "sealed/cards/"+e.Name())
		}
	}
	return out
}

// secrets are the PUK and the management key, in hex, of a sealed file.
func (w *rrW) secrets(path string) (puk, key string) {
	w.t.Helper()
	c, err := software.OpenPIVCardSecrets([]byte(rrPass), w.read(path), func(*software.CardSecrets) error { return nil })
	if err != nil {
		w.t.Fatal(err)
	}
	a, _ := c.Secret("piv", "puk")
	b, _ := c.Secret("piv", "management-key")
	return string(a), string(b)
}

// adopted holds the card, the file, the record and every text to a finished adoption.
func (w *rrW) adopted(what string, done *ceremony.Done, err error) {
	w.t.Helper()
	if err != nil || done == nil || len(done.Artifacts) != 1 {
		w.t.Fatalf("%s: %v", what, err)
	}
	puk, key := w.secrets(done.Artifacts[0].Path)
	raw, _ := hex.DecodeString(key)
	if !w.card.PUKIs([]byte(puk)) || !w.card.ManagementKeyIs(raw) || !w.otp.off {
		w.t.Errorf("%s: the card does not have the secrets of the file, or OTP is on", what)
	}
	rec, err := files.ReadRecord(w.read(done.RecordPath))
	if err != nil || rec.CardAdoption == nil || rec.CardAdoption.Serial != "101" || rec.CardAdoption.Row != 2 || rec.CardAdoption.Firmware == "" {
		w.t.Errorf("%s: the record: %v", what, err)
	}
	w.clean(what)
	w.suNoSecret(nil, rrPass, puk, key, strings.ToUpper(key), string(raw), rrOwn, rrOwnMK)
	if found := w.suFind(); !found.AdoptsCard() {
		w.t.Errorf("%s: root-b is not next: %v", what, found.Applies)
	}
}

func TestRootCardRunAdopts(t *testing.T) {
	for name, o := range map[string]struct {
		card rootcardtest.Options
		puk  string
		key  string
	}{
		"factory values": {},
		"own values":     {card: rootcardtest.Options{PUK: rrOwn, ManagementKey: rrKey(rrOwnMK)}, puk: rrOwn, key: rrOwnMK},
	} {
		t.Run(name, func(t *testing.T) {
			w := rrNew(t, o.card)
			who := &rrPerson{pass: rrPass, puk: o.puk, key: o.key}
			p, done, err := w.adopt(who)
			w.adopted(name, done, err)
			if !slices.Equal(who.asks, []string{"new passphrase", "puk", "management key"}) {
				t.Errorf("asked %v", who.asks)
			}
			said := w.console.String()
			last := -1
			for _, line := range []string{
				"type the first", "read back and opened", "next: the card gets the new PUK", "done: the card has the new PUK",
				"next: the card gets the new management key", "done: the card took the new management key", "next: touch the card now",
				"done: the card proved the new management key", "next: the one-time password application (OTP) is switched off",
				"done: OTP is off", "writes: the record", "ceremony " + p.Name + " is recorded", "the root card root-a is adopted",
			} {
				at := strings.Index(said, line)
				if at <= last {
					t.Errorf("%q is not in its place:\n%s", line, said)
				}
				last = at
			}
		})
	}
}

func rrKey(text string) []byte {
	b, _ := hex.DecodeString(text)
	return b
}

// stopped holds err to a stop at the step, and that no secret stands anywhere.
func (w *rrW) stopped(what string, err error, step string, words ...string) {
	w.t.Helper()
	suStopped(w.t, what, err, step, words...)
	w.suNoSecret(err, rrPass, rrOwn, rrOwnMK)
	for _, path := range w.sealed() {
		puk, key := w.secrets(path)
		w.suNoSecret(err, puk, key, string(rrKey(key)))
	}
}

// finish closes the stopped run and runs apply again, which must finish with the same file.
func (w *rrW) finish(what, folder string, who *rrPerson) {
	w.t.Helper()
	before := w.sealed()
	w.suCloseStopped(folder)
	p, done, err := w.adopt(who)
	w.adopted(what, done, err)
	if p.CardAdoption.Finishes == nil || !slices.Equal(w.sealed(), before) {
		w.t.Errorf("%s: a new secret was drawn: %v, then %v", what, before, w.sealed())
	}
}

func TestRootCardRunFinishesAfterEveryStop(t *testing.T) {
	// The commands that change the card or prove a secret, each with the card pulled before and after it.
	clean := rrNew(t, rootcardtest.Options{})
	_, done, err := clean.adopt(rrSomeone())
	clean.adopted("straight", done, err)
	cuts := 0
	for name, command := range map[string]rootcardtest.Command{
		"puk": rootcardtest.ChangeReference, "key": rootcardtest.SetManagementKey, "authenticate": rootcardtest.Authenticate,
	} {
		for n := 1; n <= clean.card.Received(command); n++ {
			for side, pull := range map[string]func(*rootcardtest.Card, rootcardtest.Point){
				"before": func(c *rootcardtest.Card, p rootcardtest.Point) { c.PullBefore(p) },
				"after":  func(c *rootcardtest.Card, p rootcardtest.Point) { c.PullAfter(p) },
			} {
				cuts++
				what := fmt.Sprintf("pulled %s %s %d", side, name, n)
				t.Run(what, func(t *testing.T) {
					w := rrNew(t, rootcardtest.Options{})
					pull(w.card, rootcardtest.Point{Command: command, N: n})
					p, _, err := w.adopt(rrSomeone())
					var stop *ceremony.StoppedError
					if !errors.As(err, &stop) || !stop.Attempt || w.exists("history/"+p.Name+"/record.json") {
						t.Fatalf("%v", err)
					}
					t.Log(stop.Msg)
					w.stopped(what, err, stop.Step, "nothing was retried", "ritueel close "+p.Name, "finishes this adoption with the same secrets")
					rrPUKWords(t, stop.Msg)
					// a command that the card took before it was pulled is never told as no change
					if side == "after" && command != rootcardtest.Authenticate && strings.Contains(stop.Msg, "the card was not changed") {
						t.Errorf("told as unchanged: %s", stop.Msg)
					}
					w.card.Insert()
					w.finish(what, p.Name, rrSomeone())
				})
			}
		}
	}
	if cuts < 8 {
		t.Errorf("only %d cuts", cuts)
	}
}

func TestRootCardRunFinishesAfterAStopOfOTPOrOfTheRecord(t *testing.T) {
	for name, c := range map[string]struct {
		fault func(w *rrW)
		step  string
		words []string
		after int // switches of OTP in all
	}{
		"the switch is not answered": {func(w *rrW) { w.otp.lost = true }, ceremony.StepOTPOff,
			[]string{"it is not known whether OTP is off", "the card has the new PUK"}, 2},
		"the card does not come back": {func(w *rrW) { w.otp.gone = true }, ceremony.StepOTPOff, []string{"it is not known whether OTP is off"}, 1},
		"no touch":                    {func(w *rrW) { w.card.NoTouch() }, ceremony.StepProveManagementKey, []string{"no touch", "the card has the new PUK"}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := rrNew(t, rootcardtest.Options{})
			c.fault(w)
			p, _, err := w.adopt(rrSomeone())
			w.stopped(name, err, c.step, c.words...)
			w.otp.lost, w.otp.gone = false, false
			w.card.Touch()
			w.finish(name, p.Name, rrSomeone())
			if w.otp.switches != c.after {
				t.Errorf("OTP was switched %d times", w.otp.switches)
			}
		})
	}
}

// refused holds that the run was refused before the attempt: nothing sent, no sealed file, no attempt.
func (w *rrW) refused(what string, p *ceremony.PlanOut, err error, reason string, words ...string) {
	w.t.Helper()
	var stop *ceremony.StoppedError
	if err == nil || errors.As(err, &stop) {
		w.t.Fatalf("%s: %v", what, err)
	}
	var r *ceremony.RefusedError
	var b *ceremony.BackendError
	has := (errors.As(err, &r) && slices.Contains(r.Reasons, reason)) || (errors.As(err, &b) && slices.Contains(b.Reasons, reason))
	if reason != "" && !has {
		w.t.Errorf("%s: the reason is not %s: %v", what, reason, err)
	}
	for _, s := range words {
		if !strings.Contains(err.Error(), s) {
			w.t.Errorf("%s: the refusal misses %q: %v", what, s, err)
		}
	}
	if n := w.card.Received(rootcardtest.ChangeReference) + w.card.Received(rootcardtest.Authenticate); n != 0 || w.exists("history/"+p.Name+"/attempt.json") || len(w.sealed()) != 0 {
		w.t.Errorf("%s: %d commands sent, files %v", what, n, w.sealed())
	}
}

func TestRootCardRunRefusesACardBeforeAnyChange(t *testing.T) {
	for name, c := range map[string]struct {
		card    rootcardtest.Options
		prepare func(w *rrW)
		reason  string
		words   string
	}{
		"another serial": {card: rootcardtest.Options{Serial: 999}, reason: ceremony.ReasonCardUnknown, words: "plug it in"},
		"a factory PIN":  {card: rootcardtest.Options{PIN: "123456"}, reason: ceremony.ReasonPINDefault, words: "set your own PIN"},
		"no card":        {prepare: func(w *rrW) { w.otp.absent = true }, words: "the root card root-a could not be read: plug it in"},
		"two tries of the PUK": {card: rootcardtest.Options{PUK: rrOwn}, reason: ceremony.ReasonPINTriesLow, words: "gives the tries back",
			prepare: func(w *rrW) {
				_, _ = w.card.Open(rootcard.JobAdopt).ChangePUK(context.Background(), []byte("wrongPUK"), []byte("Zz9yXw8v"))
			}},
		"a slot that is not empty": {card: rootcardtest.Options{PUK: rrOwn, ManagementKey: rrKey(rrOwnMK)}, reason: ceremony.ReasonSlotOccupied,
			words: "slot 83", prepare: func(w *rrW) {
				birth := w.card.Open(rootcard.JobBirth)
				if _, err := birth.WritePlaceholder(context.Background(), rrKey(rrOwnMK)); err != nil {
					w.t.Fatal(err)
				}
			}},
		"OTP that is locked": {prepare: func(w *rrW) { w.otp.locked = true }, words: "OTP"},
	} {
		t.Run(name, func(t *testing.T) {
			w := rrNew(t, c.card)
			if c.prepare != nil {
				c.prepare(w)
			}
			sent := w.card.Received(rootcardtest.ChangeReference) + w.card.Received(rootcardtest.Authenticate)
			who := rrSomeone()
			p, _, err := w.adopt(who)
			var stop *ceremony.StoppedError
			if err == nil || errors.As(err, &stop) || !strings.Contains(err.Error(), c.words) || len(who.asks) != 0 {
				t.Fatalf("asked %v: %v", who.asks, err)
			}
			if c.reason != "" && !slices.Contains(rrReasons(err), c.reason) {
				t.Errorf("the reason is not %s: %v", c.reason, err)
			}
			if w.card.Received(rootcardtest.ChangeReference)+w.card.Received(rootcardtest.Authenticate) != sent || w.exists("history/"+p.Name+"/attempt.json") {
				t.Errorf("something was sent or written")
			}
		})
	}
}

func rrReasons(err error) []string {
	var r *ceremony.RefusedError
	var b *ceremony.BackendError
	switch {
	case errors.As(err, &r):
		return r.Reasons
	case errors.As(err, &b):
		return b.Reasons
	}
	return nil
}

func TestRootCardRunRefusesATypedValueBeforeItIsSent(t *testing.T) {
	for name, c := range map[string]struct {
		card  rootcardtest.Options
		who   rrPerson
		words string
	}{
		"a value where the card has the factory PUK":   {who: rrPerson{puk: rrOwn}, words: "press Enter alone"},
		"nothing where the card has its own PUK":       {card: rootcardtest.Options{PUK: rrOwn}, words: "does not have the factory value"},
		"a PUK that is too short":                      {card: rootcardtest.Options{PUK: rrOwn}, who: rrPerson{puk: "12345"}, words: "6 to 8 characters"},
		"a management key that is not hex":             {card: rootcardtest.Options{ManagementKey: rrKey(rrOwnMK)}, who: rrPerson{key: strings.Repeat("x", 48)}, words: "48 hex digits"},
		"nothing where the card has its own key":       {card: rootcardtest.Options{ManagementKey: rrKey(rrOwnMK)}, words: "does not have the factory value"},
		"a passphrase that the rules of one refuse it": {who: rrPerson{pass: "short"}, words: "no passphrase was taken"},
	} {
		t.Run(name, func(t *testing.T) {
			w := rrNew(t, c.card)
			who := c.who
			if who.pass == "" {
				who.pass = rrPass
			}
			p, _, err := w.adopt(&who)
			w.refused(name, p, err, "", c.words)
		})
	}
}

func TestRootCardRunWithAWrongPresentPUKSendsNothingElse(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{PUK: rrOwn})
	p, _, err := w.adopt(&rrPerson{pass: rrPass, puk: "Wr0ngPUK"})
	w.stopped("a wrong PUK", err, ceremony.StepSetPUK, "a try of its PUK may be spent", "with the maker's tool", "ritueel close "+p.Name)
	if w.card.Received(rootcardtest.ChangeReference) != 1 || w.card.Received(rootcardtest.SetManagementKey)+w.card.Received(rootcardtest.Authenticate) != 0 ||
		w.card.State().PUK.TriesLeft != 2 || w.otp.switches != 0 {
		t.Errorf("sent %d, state %+v", w.card.Received(rootcardtest.ChangeReference), w.card.State())
	}
	// with two tries the next run sends no PUK
	w.suCloseStopped(p.Name)
	_, _, err = w.adopt(&rrPerson{pass: rrPass, puk: rrOwn})
	if err == nil || !slices.Contains(rrReasons(err), ceremony.ReasonPINTriesLow) || w.card.Received(rootcardtest.ChangeReference) != 1 {
		t.Fatalf("with two tries: %v", err)
	}
	rrTwoTries(t, err)
}

// rrSilent is a card that does not say whether its PUK is the factory one.
type rrSilent struct{ ceremony.RootCard }

func (c rrSilent) Look(ctx context.Context) (rootcard.State, error) {
	st, err := c.RootCard.Look(ctx)
	var unsaid rootcard.Answer
	st.PUK.Factory = unsaid
	return st, err
}

func TestRootCardRunThatFinishesNeverSendsTheFactoryPUKToACardWithItsOwn(t *testing.T) {
	// The first run stops with the card at its own PUK, or with the new one after the factory one; the run that finishes is answered with Enter.
	stopped := func(t *testing.T, o rootcardtest.Options, at rootcardtest.Command, who *rrPerson) *rrW {
		t.Helper()
		w := rrNew(t, o)
		w.card.PullBefore(rootcardtest.Point{Command: at})
		p, _, err := w.adopt(who)
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) {
			t.Fatal(err)
		}
		w.card.Insert()
		w.suCloseStopped(p.Name)
		return w
	}
	own := func(t *testing.T) *rrW {
		return stopped(t, rootcardtest.Options{PUK: rrOwn}, rootcardtest.ChangeReference, &rrPerson{pass: rrPass, puk: rrOwn})
	}

	t.Run("its own PUK", func(t *testing.T) {
		w := own(t)
		sent := w.card.Received(rootcardtest.ChangeReference)
		_, _, err := w.adopt(rrSomeone())
		w.stopped("Enter by mistake", err, ceremony.StepSetPUK, "neither the new PUK nor the factory one",
			"so it has another PUK", "one try of its PUK was spent", "change the PUK that the card has to itself",
			"if the card refuses it, stop: one try is left", "and type that PUK, not Enter")
		if n := w.card.Received(rootcardtest.ChangeReference) - sent; n != 1 || w.card.State().PUK.TriesLeft != 2 || !w.card.PUKIs([]byte(rrOwn)) {
			t.Errorf("sent %d, state %+v", n, w.card.State())
		}
	})
	t.Run("the answer is lost", func(t *testing.T) {
		w := own(t)
		w.card.PullAfter(rootcardtest.Point{Command: rootcardtest.ChangeReference})
		sent := w.card.Received(rootcardtest.ChangeReference)
		_, _, err := w.adopt(rrSomeone())
		w.stopped("lost", err, ceremony.StepSetPUK, "not known whether the card has the new PUK")
		rrPUKWords(t, err.Error())
		if n := w.card.Received(rootcardtest.ChangeReference) - sent; n != 1 {
			t.Errorf("sent %d", n)
		}
	})
	t.Run("the new one after the factory one", func(t *testing.T) {
		w := stopped(t, rootcardtest.Options{}, rootcardtest.SetManagementKey, rrSomeone())
		sent := w.card.Received(rootcardtest.ChangeReference)
		_, done, err := w.adopt(rrSomeone())
		w.adopted("finished", done, err)
		if n := w.card.Received(rootcardtest.ChangeReference) - sent; n != 1 {
			t.Errorf("sent %d", n)
		}
	})
	t.Run("a card that does not say", func(t *testing.T) {
		w := own(t)
		sent := w.card.Received(rootcardtest.ChangeReference)
		w.now = w.now.Add(time.Hour)
		p, found := w.rcPlan()
		w.ride = func(in *ceremony.RunIn) {
			in.RootCard = w.input(rrSomeone())
			open := in.RootCard.Open
			in.RootCard.Open = func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error) {
				c, err := open(ctx, serial, row)
				return rrSilent{c}, err
			}
		}
		_, err := w.run(p, found)
		w.stopped("silent", err, ceremony.StepSetPUK, "refused both the new PUK")
		if n := w.card.Received(rootcardtest.ChangeReference) - sent; n != 2 {
			t.Errorf("sent %d", n)
		}
	})
}

// rrPUKWords holds the words of a stop about the PUK to what is known: a card whose PUK is not known is never told to have the one of before,
// and no PUK is sent to it with another tool.
func rrPUKWords(t *testing.T, msg string) {
	t.Helper()
	if !strings.Contains(msg, "not known whether the card has the new PUK") {
		return
	}
	if strings.Contains(msg, "still has the PUK") || !strings.Contains(msg, "send no PUK to this card with another tool") {
		t.Errorf("an unknown PUK: %s", msg)
	}
}

// rrTwoTries holds the refusal of a finishing run on a card with too few tries of its PUK.
func rrTwoTries(t *testing.T, err error) {
	t.Helper()
	if s := err.Error(); strings.Contains(s, "still has the PUK") || !strings.Contains(s, "may have the new PUK") ||
		!strings.Contains(s, "one try is left, and a wrong PUK then blocks the PUK for good") || !strings.Contains(s, "age -d sealed/cards/") {
		t.Errorf("with two tries: %v", err)
	}
}

func TestRootCardRunFinishingCutAtEveryCardStep(t *testing.T) {
	// The first run stops with the card at the old PUK, or at the new one; the run that finishes is cut before and after each command to the card;
	// a third run ends the adoption, or refuses a card with two tries and sends nothing. A card with the factory PUK says so and gets the change at
	// once. A card with a PUK of its own gets the proof of the new PUK first, and then the change.
	type cut struct {
		own     bool // the card has a PUK of its own
		first   rootcardtest.Command
		command rootcardtest.Command
		n       int
		after   bool
	}
	var cuts []cut
	for _, first := range []rootcardtest.Command{rootcardtest.ChangeReference, rootcardtest.SetManagementKey} {
		for _, c := range []cut{{command: rootcardtest.ChangeReference, n: 1}, {command: rootcardtest.ChangeReference, n: 2},
			{command: rootcardtest.Authenticate, n: 1}, {command: rootcardtest.SetManagementKey, n: 1}} {
			if first == rootcardtest.SetManagementKey && c.n == 2 {
				continue // the card takes the proof of the new PUK, so one command goes
			}
			c.first = first
			for _, own := range []bool{false, true} {
				if own && (first != rootcardtest.ChangeReference || c.command != rootcardtest.ChangeReference) || !own && c.n == 2 {
					continue
				}
				c.own = own
				c.after = false
				cuts = append(cuts, c)
				c.after = true
				cuts = append(cuts, c)
			}
		}
	}
	for _, c := range cuts {
		t.Run(fmt.Sprintf("own PUK %t, first %d, then %d number %d after %t", c.own, c.first, c.command, c.n, c.after), func(t *testing.T) {
			options, person := rootcardtest.Options{}, rrPerson{pass: rrPass}
			if c.own {
				options.PUK, person.puk = rrOwn, rrOwn
			}
			someone := func() *rrPerson { p := person; return &p }
			w := rrNew(t, options)
			w.card.PullBefore(rootcardtest.Point{Command: c.first})
			p, _, err := w.adopt(someone())
			w.stopped("first", err, map[rootcardtest.Command]string{rootcardtest.ChangeReference: ceremony.StepSetPUK,
				rootcardtest.SetManagementKey: ceremony.StepSetManagementKey}[c.first])
			w.card.Insert()
			w.suCloseStopped(p.Name)

			point := rootcardtest.Point{Command: c.command, N: c.n}
			if c.after {
				w.card.PullAfter(point)
			} else {
				w.card.PullBefore(point)
			}
			q, done, err := w.adopt(someone())
			if err == nil {
				t.Fatalf("the cut was not reached: %v", done.Artifacts)
			}
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) {
				t.Fatal(err)
			}
			rrPUKWords(t, stop.Msg)
			if strings.Contains(stop.Msg, "still has the PUK") {
				t.Errorf("a finishing run says that the PUK was kept: %s", stop.Msg)
			}
			w.card.Insert()
			w.suCloseStopped(q.Name)

			sent := w.card.Received(rootcardtest.ChangeReference)
			tries := w.card.State().PUK.TriesLeft
			_, done, err = w.adopt(someone())
			if tries == 3 {
				w.adopted("third", done, err)
				return
			}
			if err == nil || !slices.Contains(rrReasons(err), ceremony.ReasonPINTriesLow) || w.card.Received(rootcardtest.ChangeReference) != sent {
				t.Fatalf("with %d tries: %v", tries, err)
			}
			rrTwoTries(t, err)
		})
	}
}

func TestRootCardRunThatFinishesWithAWrongManagementKeyIsRunAgain(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{ManagementKey: rrKey(rrOwnMK)})
	w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	p, _, err := w.adopt(&rrPerson{pass: rrPass, key: rrOwnMK})
	w.stopped("first", err, ceremony.StepSetManagementKey)
	w.card.Insert()
	w.suCloseStopped(p.Name)
	q, _, err := w.adopt(&rrPerson{pass: rrPass, key: strings.Repeat("7a", 24)})
	w.stopped("a wrong key", err, ceremony.StepSetManagementKey, "check the management key that you typed", "as often as you need")
	if strings.Contains(err.Error(), "send nothing more") {
		t.Errorf("the card is given up: %v", err)
	}
	w.suCloseStopped(q.Name)
	_, done, err := w.adopt(&rrPerson{pass: rrPass, key: rrOwnMK})
	w.adopted("the right key", done, err)
}

func TestRootCardRunOvertakenBeforeItSealsNamesNoSealedFile(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	moved := false
	w.fsst.onOp = func(kind, desc string, _ int) {
		if !moved && kind == "write" && strings.Contains(desc, "attempt.json") {
			moved = true
			w.write("history/29991231T235959Z-apply/attempt.json", "{}")
		}
	}
	_, _, err := w.adopt(rrSomeone())
	suStopped(t, "overtaken", err, ceremony.StepLookAgain, "no sealed file was written", "another command may have changed the bundle")
	if strings.Contains(err.Error(), "keep the sealed file") {
		t.Errorf("a sealed file that was not written is to be kept: %v", err)
	}
}

func TestRootCardRunThatFinishesWithAWrongPassphraseOrValue(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	p, _, err := w.adopt(rrSomeone())
	w.stopped("stopped", err, ceremony.StepSetManagementKey)
	w.card.Insert()
	w.suCloseStopped(p.Name)
	sent := w.card.Received(rootcardtest.ChangeReference)
	puk, key := w.secrets(w.sealed()[0])
	for name, c := range map[string]struct {
		who   rrPerson
		words string
	}{
		"wrong passphrase": {rrPerson{pass: "not the passphrase of the file at all"}, "did not open the sealed file"},
		"the new PUK":      {rrPerson{pass: rrPass, puk: puk}, "that is the new value"},
		"the new key":      {rrPerson{pass: rrPass, key: key}, "that is the new value"},
	} {
		who := c.who
		q, _, err := w.adopt(&who)
		if err == nil || !strings.Contains(err.Error(), c.words) || w.card.Received(rootcardtest.ChangeReference) != sent || w.exists("history/"+q.Name+"/attempt.json") {
			t.Errorf("%s: %v", name, err)
		}
		w.suNoSecret(err, puk, key, who.pass)
	}
}

func TestRootCardRunThatFinishesAndTheCardTakesNeither(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{PUK: rrOwn})
	w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.ChangeReference})
	p, _, err := w.adopt(&rrPerson{pass: rrPass, puk: rrOwn})
	w.stopped("stopped", err, ceremony.StepSetPUK)
	w.card.Insert()
	w.suCloseStopped(p.Name)
	q, _, err := w.adopt(&rrPerson{pass: rrPass, puk: "Wr0ngPUK"})
	w.stopped("neither", err, ceremony.StepSetPUK, "refused both the new PUK", "send nothing more to this card", "never resets")
	if w.card.Received(rootcardtest.ChangeReference) != 2 || w.card.Received(rootcardtest.Authenticate) != 0 || w.exists("history/"+q.Name+"/record.json") {
		t.Errorf("sent %d", w.card.Received(rootcardtest.ChangeReference))
	}
}

func TestRootCardRunDoesNotChangeTheCardWhenTheFileOnDiskChanged(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	w.fsst.flip, w.fsst.flipAt = "sealed/cards/", 1
	_, _, err := w.adopt(rrSomeone())
	suStopped(t, "changed", err, ceremony.StepReadBack, "the card was not changed", "do not fit its name", "delete that file")
	if w.card.Received(rootcardtest.ChangeReference)+w.card.Received(rootcardtest.Authenticate) != 0 || w.otp.switches != 0 {
		t.Error("the card was changed")
	}
}

func TestRootCardRunStoppedAtTheRecord(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	ctx := w.ctx
	w.lineHook = func() error {
		if strings.Contains(w.console.String(), "done: OTP is off") {
			return errors.New("test: the console broke")
		}
		return nil
	}
	p, _, err := w.adopt(rrSomeone())
	w.stopped("at the record", err, ceremony.StepTranscript, "OTP is off", "the card has the new management key")
	w.lineHook, w.ctx = nil, ctx
	w.finish("after the record", p.Name, rrSomeone())
}

func TestRootCardRunWithNothingToAskWithIsRefused(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	p, _ := w.rcPlan()
	_, err := ceremony.Run(context.Background(), ceremony.RunIn{Plan: p})
	const today = "the run of the adoption of a root card; apply --plan-only makes its plan, and nothing was written"
	if !errors.Is(err, ceremony.ErrNotBuilt) || !strings.HasSuffix(err.Error(), today) {
		t.Errorf("with nothing to ask with: %v", err)
	}
}

func TestRootCardRunDoesNotFinishWithAFileOfAnotherCeremony(t *testing.T) {
	// Somebody who can write the bundle puts another file of the same card, generation and passphrase in the place of the one of the stopped run.
	w := rrNew(t, rootcardtest.Options{})
	w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	p, _, err := w.adopt(rrSomeone())
	w.stopped("stopped", err, ceremony.StepSetManagementKey)
	w.card.Insert()
	other, err := software.SealCardSecrets([]byte(rrPass), &software.CardSecrets{
		Card: "root-a", Serial: "101", Generation: 1, Ceremony: "20250101T100000Z-apply",
		Secrets: []software.CardSecret{
			software.NewCardSecret(software.ApplicationPIV, software.SecretPUK, []byte("abcdefgh")),
			software.NewCardSecret(software.ApplicationPIV, software.SecretManagementKey, []byte(strings.Repeat("0123456789abcdef", 3))),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(w.sealed()[0]))); err != nil {
		t.Fatal(err)
	}
	w.write(files.SealedCardPath("root-a", files.Digest(other)), string(other))
	w.suCloseStopped(p.Name)
	sent := w.card.Received(rootcardtest.ChangeReference)
	q, _, err := w.adopt(rrSomeone())
	if err == nil || !strings.Contains(err.Error(), "is of another ceremony than the stopped one") || w.card.Received(rootcardtest.ChangeReference) != sent ||
		w.exists("history/"+q.Name+"/attempt.json") {
		t.Errorf("%v", err)
	}
}

func TestRootCardRunGivesUpALostFileAndSealsNewSecrets(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	p, _, err := w.adopt(rrSomeone())
	w.stopped("stopped", err, ceremony.StepSetManagementKey)
	w.card.Insert()
	w.suCloseStopped(p.Name)
	lost := w.sealed()
	puk, _ := w.secrets(lost[0]) // the card took this PUK, and has its factory management key
	w.rcCard("root-a", "101", "admin_pin_generation: 2\n")
	who := &rrPerson{pass: rrPass, puk: puk}
	q, done, err := w.adopt(who)
	w.adopted("the new adoption", done, err)
	a := q.CardAdoption
	if a.Finishes != nil || a.Generation != 2 || len(a.GivesUp) != 1 || a.GivesUp[0].Path != lost[0] || len(w.sealed()) != 2 || done.Artifacts[0].Path == lost[0] {
		t.Errorf("the plan %+v, the files %v", a, w.sealed())
	}
	if !slices.Equal(who.asks, []string{"new passphrase", "puk", "management key"}) {
		t.Errorf("asked %v", who.asks)
	}
}
