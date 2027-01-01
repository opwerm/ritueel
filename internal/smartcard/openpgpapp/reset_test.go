package openpgpapp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

var (
	cmdTerminate = apdu.Command{INS: 0xE6}
	cmdActivate  = apdu.Command{INS: 0x44}
)

// resetCard is a model card that can be reset, with a key in each slot and made-up PINs.
func resetCard(o openpgpcardtest.Options) *openpgpcardtest.Card {
	o.Resettable = true
	o.UserPIN, o.AdminPIN = "zq7xw4", "vk3jhn9p"
	c := openpgpcardtest.New(o)
	for s := openpgpcardtest.Signature; s <= openpgpcardtest.Authentication; s++ {
		c.SetKey(s, openpgpcardtest.Key{Fingerprint: testFingerprint, Created: testTime})
	}
	return c
}

func openReset(t testing.TB, tr Transport) *ResetSession {
	t.Helper()
	r, err := OpenReset(tr, 1, 1, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// tail is the log of the card from a place on, as headers and status words.
func tail(c *openpgpcardtest.Card, from int) (out []string) {
	for _, l := range c.Log()[from:] {
		out = append(out, l.String())
	}
	return out
}

// No session of another kind sends a termination or an activation, whatever its mode is, whether the application is
// selected, and whichever of the two ways to the card is used. This is the proof that only a [ResetSession] empties a card.
func TestOnlyAResetSessionReachesTheReset(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		for _, selected := range []bool{false, true} {
			for _, off := range []bool{false, true} {
				for _, cmd := range []apdu.Command{cmdTerminate, cmdActivate, {INS: 0xE6, Le: 256}, {INS: 0x44, Le: 256}, {INS: 0xE6, P2: 1}, {INS: 0x44, P1: 1}} {
					q := &qaTransport{}
					s := qaUnselected(t, q, Options{ReadOnly: readOnly}, nil)
					s.selected, s.off = selected, off
					for name, send := range map[string]func(apdu.Command) ([]byte, error){"send": s.send, "sendPermanent": s.sendPermanent} {
						if _, err := send(cmd); !errors.Is(err, ErrNotAllowed) || q.calls() != 0 {
							t.Errorf("%s, read-only %v, selected %v: %02X: %v", name, readOnly, selected, cmd.INS, err)
						}
					}
				}
			}
		}
	}
	// The same with a session that Open gave, on a card that would take it: one with both PINs blocked.
	for _, o := range []Options{{}, {ReadOnly: true}} {
		c := resetCard(openpgpcardtest.Options{})
		c.SetTries(0, 0, 0)
		s, err := Open(c.Transport(), 1, o)
		if err != nil {
			t.Fatal(err)
		}
		n := len(c.Log())
		for _, send := range []func(apdu.Command) ([]byte, error){s.send, s.sendPermanent} {
			for _, cmd := range []apdu.Command{cmdTerminate, cmdActivate} {
				if _, err := send(cmd); !errors.Is(err, ErrNotAllowed) {
					t.Error(err)
				}
			}
		}
		if len(c.Log()) != n || c.Terminated() || c.Public(openpgpcardtest.Signature) == nil {
			t.Error("the card got something")
		}
		_ = s.Close()
	}
	// A switched-off application is an error to Open, and it is not switched on.
	c := resetCard(openpgpcardtest.Options{})
	c.SetTries(0, 0, 0)
	if err := openReset(t, c.Transport()).s.terminateForTest(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(c.Transport(), 1, Options{}); err == nil || !c.Terminated() {
		t.Error("a session of another kind opened a switched-off application")
	}
}

func (s *Session) terminateForTest() error { _, err := s.sendPermanent(cmdTerminate); return err }

// The table of the reset, written a second time by hand: header, what the row says, and the data.
func TestTheRowsOfTheReset(t *testing.T) {
	var got []string
	for _, r := range resetList {
		flags := ""
		for _, f := range []struct {
			set  bool
			name string
		}{{r.readOnly, " read"}, {r.changes, " changes"}, {r.secret, " secret"}, {r.mayWait, " waits"}, {r.permanent, " permanent"}, {r.internal, " internal"}} {
			if f.set {
				flags += f.name
			}
		}
		var params []string
		for _, p := range r.params {
			params = append(params, fmt.Sprintf("%04X", p))
		}
		got = append(got, fmt.Sprintf("%s %02X%02X %s%s", r.name, r.cla, r.ins, strings.Join(params, ","), flags))
	}
	want := []string{
		"select-application 00A4 0400 read",
		"get-data 00CA 004F,006E,00C4,00DE,00FC read",
		"get-public-key 0047 8100 read",
		"get-firmware-version 00F1 0000 read",
		"get-response 00C0 0000 read internal",
		"spend-user-try 0020 0081 changes secret permanent",
		"spend-admin-try 0020 0083 changes secret permanent",
		"terminate 00E6 0000 changes waits permanent",
		"activate 0044 0000 changes waits permanent",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the rows are\n%s", strings.Join(got, "\n"))
	}
	if !bytes.Equal(spentValue, make([]byte, 8)) {
		t.Errorf("the value is %X", spentValue)
	}
}

// Nothing else leaves a [ResetSession]: every header with every parameter that matters is tried, with no data and with data
// of several forms, through the wider of the two ways.
func TestAResetSessionSendsNothingElse(t *testing.T) {
	allowed := map[uint32]bool{
		0xA4_0400: true, 0xCA_004F: true, 0xCA_006E: true, 0xCA_00C4: true, 0xCA_00DE: true, 0xCA_00FC: true,
		0x47_8100: true, 0xF1_0000: true, 0x20_0081: true, 0x20_0083: true, 0xE6_0000: true, 0x44_0000: true,
	}
	seen := map[uint32]bool{}
	secret := func(b []byte) func(apdu.Command) apdu.Command {
		return func(c apdu.Command) apdu.Command { return c.WithSecretData(apdu.NewSecret(b)) }
	}
	plain := func(b []byte) func(apdu.Command) apdu.Command {
		return func(c apdu.Command) apdu.Command { c.Data = b; return c }
	}
	bodies := []func(apdu.Command) apdu.Command{
		plain(nil), plain(applicationIDForTest), plain([]byte{0xB6, 0}), plain([]byte{0xB8, 0}), plain([]byte{0xA4, 0}), plain(make([]byte, 8)),
		secret(make([]byte, 8)), secret(make([]byte, 6)), secret([]byte("vk3jhn9p")), secret([]byte("12345678")), secret([]byte{0, 0, 0, 0, 0, 0, 0, 1}),
	}
	for ins := 0; ins < 256; ins++ {
		for _, p1 := range []int{0, 1, 2, 4, 0x3F, 0x5F, 0x7F, 0x80, 0x81, 0xFF} {
			for p2 := 0; p2 < 256; p2++ {
				header := uint32(ins)<<16 | uint32(p1)<<8 | uint32(p2)
				for i, body := range bodies {
					_, _, ok := judge(resetList, body(apdu.Command{INS: byte(ins), P1: byte(p1), P2: byte(p2)}), false)
					if !ok {
						continue
					}
					if seen[header] = true; !allowed[header] {
						t.Errorf("%06X with body %d is allowed", header, i)
					}
					if ins == 0x20 && i != 6 {
						t.Errorf("a PIN that is not the one value is allowed: body %d", i)
					}
				}
			}
		}
	}
	if len(seen) != len(allowed) {
		t.Errorf("%d headers of %d are allowed", len(seen), len(allowed))
	}
	// The plain way refuses the four that change the card.
	for _, cmd := range []apdu.Command{
		cmdTerminate, cmdActivate,
		apdu.Command{INS: 0x20, P2: 0x81}.WithSecretData(apdu.NewSecret(spentValue)),
		apdu.Command{INS: 0x20, P2: 0x83}.WithSecretData(apdu.NewSecret(spentValue)),
	} {
		q := &qaTransport{}
		if _, err := qaSession(t, q, Options{}, resetList).send(cmd); !errors.Is(err, ErrNotAllowed) || q.calls() != 0 {
			t.Errorf("%02X: %v", cmd.INS, err)
		}
	}
}

var applicationIDForTest = []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01}

// In the source, sendPermanent is used by three methods, and the table of the reset is given to a session in one place.
func TestWhoUsesTheWayToTheReset(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	uses := map[string][]string{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id != fn.Name && (id.Name == "sendPermanent" || id.Name == "resetList" || id.Name == "renews") {
					if !slices.Contains(uses[id.Name], fn.Name.Name) {
						uses[id.Name] = append(uses[id.Name], fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	for name, want := range map[string][]string{
		"sendPermanent": {"Renew", "SetTouch", "SpendTry"}, "resetList": {"OpenReset"}, "renews": {"OpenReset", "exchange"},
	} {
		slices.Sort(uses[name])
		if !slices.Equal(uses[name], want) {
			t.Errorf("%s is used by %v, want %v", name, uses[name], want)
		}
	}
}

func TestTheResetOfTheModelCard(t *testing.T) {
	c := resetCard(openpgpcardtest.Options{})
	certificate := c.AttestationCertificate()
	r := openReset(t, c.Transport())
	if r.Off() || r.Identity().Serial != 1 {
		t.Fatalf("off %v, %+v", r.Off(), r.Identity())
	}
	if got, err := r.FactoryCertificate(); err != nil || !bytes.Equal(got, certificate) {
		t.Fatal(err)
	}
	for _, ref := range []PINRef{PINAdmin, PINSignature} {
		for left := 2; left >= 0; left-- {
			if err := r.Renew(); !errors.Is(err, ErrNotBlocked) || c.Terminated() {
				t.Fatalf("with a try left: %v", err)
			}
			if err := r.SpendTry(ref); err != nil {
				t.Fatal(err)
			}
			tries, err := r.PINTries()
			if err != nil || map[PINRef]int{PINAdmin: tries.Admin, PINSignature: tries.User}[ref] != left {
				t.Fatalf("%+v, %v", tries, err)
			}
		}
		// A blocked PIN has no try to spend, and that is no error.
		if err := r.SpendTry(ref); err != nil {
			t.Error(err)
		}
	}
	n := len(c.Log())
	if err := r.Renew(); err != nil {
		t.Fatal(err)
	}
	log := tail(c, n)
	if len(log) < 2 || !slices.Equal(log[len(log)-2:], []string{"00E60000 Lc 0: 9000", "00440000 Lc 0: 9000"}) {
		t.Errorf("the last commands are %v", log)
	}
	// Until the card is opened again nothing is read from what was there before.
	if _, err := r.PINTries(); !errors.Is(err, ErrNotSelected) {
		t.Error(err)
	}
	cycles := c.PowerCycles()
	if err := r.Reopen(); err != nil || c.PowerCycles() != cycles+1 {
		t.Fatal(err)
	}
	slots, err := r.KeySlots()
	if err != nil || !slots[0].Empty() || !slots[1].Empty() || !slots[2].Empty() {
		t.Errorf("%+v, %v", slots, err)
	}
	if got, err := r.FactoryCertificate(); err != nil || !bytes.Equal(got, certificate) {
		t.Error("the certificate of the factory changed", err)
	}
	if c.OffList() != 0 {
		t.Errorf("%d commands outside of the model", c.OffList())
	}
}

// The bytes of a try, and the value a second time by hand.
func TestTheBytesOfATry(t *testing.T) {
	for ref, want := range map[PINRef]string{PINSignature: "00200081080000000000000000", PINAdmin: "00200083080000000000000000"} {
		q := &qaTransport{script: []qaStep{qaSW(0x69, 0x82)}}
		r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
		if err := r.SpendTry(ref); err != nil || q.calls() != 1 || hex.EncodeToString(q.sent[0]) != want {
			t.Errorf("%s: %v, %X", ref, err, q.sent)
		}
	}
	for _, ref := range []PINRef{PINUser, 0, 9} {
		q := &qaTransport{}
		r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
		if err := r.SpendTry(ref); !errors.Is(err, ErrBadArgument) || q.calls() != 0 {
			t.Errorf("%d: %v", ref, err)
		}
	}
}

func TestTheAnswerToATry(t *testing.T) {
	for _, tc := range []struct {
		step qaStep
		err  error
		dead bool
	}{
		{qaSW(0x69, 0x82), nil, false},
		{qaSW(0x63, 0xC1), nil, false},
		{qaSW(0x69, 0x83), nil, false},
		{qaOK(), ErrSpentValueTaken, false},
		{qaStep{err: errors.New("lost")}, ErrSessionDead, true},
	} {
		r := &ResetSession{s: qaSession(t, &qaTransport{script: []qaStep{tc.step}}, Options{}, resetList), want: 1}
		if err := r.SpendTry(PINAdmin); !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) || r.s.Dead() != tc.dead {
			t.Errorf("%X: %v", tc.step.resp, err)
		}
	}
	// Any other answer is an error, and not a try that was spent.
	for _, sw := range []int{0x6A80, 0x6700, 0x6985, 0x6F00} {
		r := &ResetSession{s: qaSession(t, &qaTransport{script: []qaStep{qaWord(sw)}}, Options{}, resetList), want: 1}
		if err := r.SpendTry(PINAdmin); err == nil {
			t.Errorf("%04X is taken as a spent try", sw)
		}
	}
}

func TestASwitchedOffApplication(t *testing.T) {
	for _, word := range []uint16{0x6285, 0x6985} {
		c := resetCard(openpgpcardtest.Options{OffAnswer: word})
		c.SetTries(0, 0, 0)
		r := openReset(t, c.Transport())
		if err := r.s.terminateForTest(); err != nil {
			t.Fatal(err)
		}
		_ = r.Close()

		r = openReset(t, c.Transport())
		n := len(c.Log())
		if !r.Off() || r.Identity() != (Identity{}) {
			t.Fatalf("%04X: off %v, %+v", word, r.Off(), r.Identity())
		}
		_, e1 := r.PINTries()
		_, e2 := r.KeySlots()
		_, e3 := r.PublicKey(SlotSignature)
		_, e4 := r.Firmware()
		_, e5 := r.FactoryCertificate()
		for _, err := range []error{e1, e2, e3, e4, e5} {
			if !errors.Is(err, ErrSwitchedOff) {
				t.Error(err)
			}
		}
		if err := r.SpendTry(PINAdmin); !errors.Is(err, ErrNotSelected) {
			t.Error(err)
		}
		if len(c.Log()) != n {
			t.Errorf("sent: %v", tail(c, n))
		}
		if err := r.Renew(); err != nil || !slices.Equal(tail(c, n), []string{"00440000 Lc 0: 9000"}) {
			t.Errorf("%v: %v", err, tail(c, n))
		}
		if err := r.Reopen(); err != nil || r.Off() || r.Identity().Serial != 1 {
			t.Error(err)
		}
	}
	// Another word is no switched-off application.
	for _, word := range []int{0x6A82, 0x6999, 0x6283, 0x6F00} {
		q := &qaTransport{script: []qaStep{qaWord(word)}}
		if r, err := OpenReset(q, 1, 1, Options{}); err == nil || r != nil || q.closed != 1 {
			t.Errorf("%04X: %v", word, err)
		}
	}
}

func TestOpenResetRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		want, stated Serial
		o            Options
		err          error
	}{
		"no card named":                {0, 0, Options{}, ErrBadSerial},
		"no serial number of a card":   {maxSerial + 1, maxSerial + 1, Options{}, ErrBadSerial},
		"another card by its own word": {1, 2, Options{}, ErrWrongSerial},
		"no word of the other part":    {1, 0, Options{}, ErrWrongSerial},
		"read-only":                    {1, 1, Options{ReadOnly: true}, ErrBadOptions},
	} {
		q := &qaTransport{}
		if r, err := OpenReset(q, tc.want, tc.stated, tc.o); !errors.Is(err, tc.err) || r != nil || q.calls() != 0 || q.power != 0 || q.closed != 1 {
			t.Errorf("%s: %v, %d commands, closed %d", name, err, q.calls(), q.closed)
		}
	}
	// The application itself names another card than the one asked for.
	c := resetCard(openpgpcardtest.Options{Serial: "00000002"})
	if _, err := OpenReset(c.Transport(), 1, 1, Options{}); !errors.Is(err, ErrWrongSerial) || c.Powered() {
		t.Error(err)
	}
	if _, err := OpenReset(nil, 1, 1, Options{}); !errors.Is(err, ErrNoTransport) {
		t.Error(err)
	}
}

// A step of the reset that the card refuses leaves a session that can say where it stopped, and nothing is sent after it.
func TestARefusedStepOfTheReset(t *testing.T) {
	blocked := qaOK(0x01, 0x7F, 0x7F, 0x7F, 0, 0, 0)
	for name, tc := range map[string]struct {
		script []qaStep
		sent   int
		off    bool
	}{
		"the termination": {[]qaStep{blocked, qaWord(0x6985)}, 2, false},
		"the activation":  {[]qaStep{blocked, qaOK(), qaWord(0x6985)}, 3, true},
	} {
		q := &qaTransport{script: tc.script}
		r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
		r.s.renews = true
		err := r.Renew()
		var status *StatusError
		if !errors.As(err, &status) || status.SW != 0x6985 || q.calls() != tc.sent || r.Off() != tc.off {
			t.Errorf("%s: %v, %d commands, off %v", name, err, q.calls(), r.Off())
		}
	}
	// A lost answer: the session is dead and says nothing, not even that it is off.
	for lost := 1; lost <= 2; lost++ {
		script := append([]qaStep{blocked, qaOK()}[:lost:lost], qaStep{err: errors.New("lost")})
		q := &qaTransport{script: script}
		r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
		err := r.Renew()
		var exchange *LostError
		if !errors.As(err, &exchange) || r.Off() || q.calls() != lost+1 {
			t.Errorf("lost %d: %v, off %v", lost, err, r.Off())
		}
		if err := r.Renew(); !errors.Is(err, ErrSessionDead) || q.calls() != lost+1 {
			t.Errorf("a dead session goes on: %v", err)
		}
	}
}

// The steps that change the card get the time that a slow card needs.
func TestTheBudgetOfTheReset(t *testing.T) {
	q := &qaTransport{script: []qaStep{qaOK(0x01, 0x7F, 0x7F, 0x7F, 0, 0, 0), qaOK(), qaOK()}}
	r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
	if err := r.Renew(); err != nil {
		t.Fatal(err)
	}
	if want := []time.Duration{r.s.budget, r.s.waitBudget, r.s.waitBudget}; !slices.Equal(q.budgets, want) || r.s.budget >= r.s.waitBudget {
		t.Errorf("%v, want %v", q.budgets, want)
	}
}
