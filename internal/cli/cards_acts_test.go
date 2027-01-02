//go:build linux

package cli_test

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/daycard"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// ritueel cards show, test, change, reset, name and keep, with made-up cards and a made-up terminal.

const (
	caSerial = 23456789
	caGPG    = "582047"
	caNew    = "730915"
)

type caRig struct {
	t     *testing.T
	home  string
	store *owners.Store
	piv   *rootcardtest.Card
	gpg   *openpgpcardtest.Card
	term  *cpTerminal
	// off says that there is no terminal, and wire changes the way to the card that is emptied.
	off  bool
	wire func(openpgpapp.Transport) openpgpapp.Transport
	out  string
}

type caNoTerminal struct{ *cpTerminal }

func (caNoTerminal) IsTerminal() bool { return false }

// newCARig is a computer with one card, which the list calls name; "" is a card that the list does not have.
func newCARig(t *testing.T, name string) *caRig {
	t.Helper()
	r := &caRig{t: t, home: t.TempDir()}
	beside := mgmtcardtest.New(mgmtcardtest.Options{Serial: caSerial, Firmware: [3]byte{5, 8, 0}, SaysAll: true, FormFactor: 3})
	r.gpg = openpgpcardtest.New(openpgpcardtest.Options{Serial: openpgpapp.Serial(caSerial).String(), UserPIN: caGPG, Resettable: true,
		Firmware: [3]byte{5, 8, 0}, Beside: beside})
	r.gpg.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: [20]byte{1, 9}, Created: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)})
	r.piv = rootcardtest.New(t, rootcardtest.Options{Serial: caSerial, PIN: cpPIN, PUK: "kd4mz8qp"})
	store, err := owners.Open(r.home, "")
	if err != nil {
		t.Fatal(err)
	}
	r.store = store
	list := &owners.List{}
	if name != "" {
		if err := list.SetCard(strconv.Itoa(caSerial), name, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(list); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *caRig) hands() cli.CardHands {
	return cli.CardHands{
		Plugs: func() ([]usbreader.Plug, error) { return []usbreader.Plug{{Port: "1-1"}}, nil },
		Identify: func(usbreader.Plug) (mgmtapp.Identity, error) {
			apps := mgmtapp.AppPIV | mgmtapp.AppOpenPGP | mgmtapp.AppFIDO2
			return mgmtapp.Identity{Serial: caSerial, Firmware: [3]byte{5, 8, 0}, FormFactor: 3, HasUSB: true,
				USB: mgmtapp.Interface{Supported: apps, Enabled: apps}}, nil
		},
		HandPIV: func(_ context.Context, _ uint32, job rootcard.Job) (ceremony.HandPINCard, error) {
			return r.piv.Open(job), nil
		},
		DayHand: func(_ context.Context, serial openpgpapp.Serial) (daycard.PINActSession, error) {
			return openpgpapp.Open(r.gpg.Transport(), serial, openpgpapp.Options{})
		},
		Options: func(o cardreset.Options) cardreset.Options {
			return cardreset.ForTest(r.t, o, cardreset.Doubles{
				ReadPIV: func(_ context.Context, serial uint32) (pivread.Reading, error) {
					var places []cardview.Place
					for _, id := range evidencepiv.Slots() {
						places = append(places, cardview.Place{ID: id, Presence: cardview.PlaceNoKey})
					}
					return pivread.ForTest(r.t, serial, places), nil
				},
				OpenGPG: func(_ string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error) {
					var tr openpgpapp.Transport = r.gpg.Transport()
					if r.wire != nil {
						tr = r.wire(tr)
					}
					info, s, err := mgmtapp.OpenForReset(tr, openpgpapp.Serial(serial), openpgpapp.Options{})
					if err != nil {
						return info, nil, err
					}
					return info, s, nil
				},
			})
		},
	}
}

// run types the lines and runs the command. No PIN and no digit of the serial number may be in what it writes.
func (r *caRig) run(want cli.ExitCode, args string, lines ...string) string {
	r.t.Helper()
	r.term = &cpTerminal{lines: lines}
	var term prompt.Terminal = r.term
	if r.off {
		term = caNoTerminal{r.term}
	}
	var out, diag bytes.Buffer
	code := cli.Run(r.t.Context(), strings.Fields(args), cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &diag,
		Home: r.home, Terminal: term, Now: time.Now, Harden: func(func(error)) error { return nil }, Cards: r.hands()})
	r.out = out.String() + diag.String() + r.term.written.String()
	if code != want {
		r.t.Fatalf("%s: exit %d, want %d: %s", args, code, want, r.out)
	}
	for _, secret := range []string{cpPIN, cpWrong, caGPG, caNew, "kd4mz8qp", strconv.Itoa(caSerial), "6789"} {
		if strings.Contains(r.out, secret) {
			r.t.Errorf("%s: a secret or the serial number is written: %s", args, r.out)
		}
	}
	return r.out
}

func (r *caRig) has(words ...string) {
	r.t.Helper()
	for _, w := range words {
		if !strings.Contains(r.out, w) {
			r.t.Errorf("no %q in: %s", w, r.out)
		}
	}
}

func (r *caRig) keyThere() bool { return r.gpg.Public(openpgpcardtest.Signature) != nil }

func TestCardsShowSaysTheCard(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	r.run(cli.ExitOK, "cards show")
	r.has("The card day-a.", "Firmware 5.8.0.", "NOT KNOWN: ", "PIV PIN: 3 tries left. Your own PIN.", "GPG admin PIN: ", "ritueel cards reset day-a gpg")
	r.run(cli.ExitOK, "cards show day-a")
	r.run(cli.ExitUsage, "cards show other")
	r.run(cli.ExitUsage, "--output json cards show")
	r.run(cli.ExitUsage, "--dir /nowhere cards show")
}

func TestCardsTestSendsOnce(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	r.run(cli.ExitOK, "cards test day-a pin", cpPIN)
	r.has(ceremony.SaidRight)
	r.run(cli.ExitOK, "cards test day-a gpg-pin", caGPG)
	r.run(cli.ExitBackend, "cards test day-a pin", cpWrong)
	r.has("Wrong.", "2 tries left")
	r.run(cli.ExitNotConfirmed, "cards test day-a gpg-pin", "")
	r.run(cli.ExitNotConfirmed, "cards test day-a gpg-pin")
	r.run(cli.ExitUsage, "cards test day-a code")
	r.run(cli.ExitUsage, "cards test")
	r.piv.SpendPIN(1)
	r.run(cli.ExitBackend, "cards test day-a pin", cpPIN)
	r.has("One try left.")
	if len(r.term.lines) != 1 {
		t.Error("a PIN was asked for a card with one try left")
	}
}

func TestCardsChangeAsksTheNewValueTwice(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	r.run(cli.ExitBackend, "cards change day-a gpg-pin", caGPG, caNew, caNew+"1")
	r.has(ceremony.SaidNotSame)
	r.run(cli.ExitOK, "cards change day-a gpg-pin", caGPG, caNew, caNew)
	r.has(ceremony.SaidChanged, "every other program")
	r.run(cli.ExitOK, "cards test day-a gpg-pin", caNew)
	r.run(cli.ExitOK, "cards change day-a pin", cpPIN, caNew, caNew)
	r.run(cli.ExitOK, "cards test day-a pin", caNew)
}

func TestCardsChangeSendsNoFactoryPINToACardWithFewTries(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	r.gpg.SetTries(3, 0, 2)
	r.run(cli.ExitBackend, "cards change day-a gpg-admin-pin", "", "86420975", "86420975")
	r.has(ceremony.SaidFewForEmpty, "On another card that costs one try.")
	if _, _, admin := r.gpg.Tries(); admin != 2 {
		t.Errorf("%d tries left", admin)
	}
}

func TestCardsActsNeedATerminal(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	r.off = true
	for _, args := range []string{"cards test day-a pin", "cards change day-a pin", "cards reset day-a gpg"} {
		r.run(cli.ExitUsage, args, cpPIN)
		r.has("terminal")
	}
	r.off = false
	r.run(cli.ExitUsage, "--output json cards reset day-a gpg")
	if !r.keyThere() {
		t.Error("the key is gone")
	}
}

func TestCardsResetAsksBothLines(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	for _, part := range []string{"piv", "passkeys"} {
		r.run(cli.ExitRefused, "cards reset day-a "+part)
		r.has("ykman", "check your records")
	}
	r.run(cli.ExitNotConfirmed, "cards reset day-a gpg", "day-b")
	r.has("NOT KNOWN: ", "not the name of the card")
	r.run(cli.ExitNotConfirmed, "cards reset day-a gpg", "")
	r.run(cli.ExitNotConfirmed, "cards reset day-a gpg", "day-a", "delete")
	r.has("not the second line")
	if !r.keyThere() {
		t.Fatal("the key is gone without the yes")
	}
	// Ctrl-C while the card is emptied does not end the program
	r.wire = func(tr openpgpapp.Transport) openpgpapp.Transport { return interrupting{tr} }
	r.run(cli.ExitOK, "cards reset day-a gpg", "day-a", "delete 1 unknown key")
	if r.keyThere() {
		t.Error("the key is still there")
	}
}

type interrupting struct{ openpgpapp.Transport }

func (i interrupting) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 1 && command[1] == 0xE6 {
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			return nil, err
		}
	}
	return i.Transport.Transmit(command, budget)
}

func TestCardsKeepMarksACard(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "day-a")
	r.run(cli.ExitOK, "cards keep day-a")
	r.run(cli.ExitRefused, "cards reset day-a gpg", "day-a", "delete 1 unknown key")
	r.has("never emptied")
	r.run(cli.ExitNotConfirmed, "cards keep day-a --off", "day-b")
	r.has("the mark stays")
	r.off = true
	r.run(cli.ExitUsage, "cards keep day-a --off", "day-a")
	r.off = false
	r.run(cli.ExitOK, "cards keep --off", "day-a")
	r.has("The mark is taken away.")
	r.run(cli.ExitOK, "cards keep")
}

func TestACardWithoutANameGetsOneFirst(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "")
	r.run(cli.ExitOK, "cards show")
	r.has("A YubiKey without a name.")
	r.run(cli.ExitUsage, "cards test gpg-pin", "day-x")
	r.run(cli.ExitNotConfirmed, "cards test gpg-pin", "")
	r.run(cli.ExitOK, "cards test gpg-pin", "spare", caGPG)
	r.has("The card is spare in your list.")
	r.run(cli.ExitUsage, "cards name other")
}

func TestCardsName(t *testing.T) {
	t.Parallel()
	r := newCARig(t, "")
	r.run(cli.ExitUsage, "cards name root-z")
	r.run(cli.ExitUsage, "cards name My")
	r.run(cli.ExitOK, "cards name spare")
	r.run(cli.ExitOK, "cards show spare")
}
