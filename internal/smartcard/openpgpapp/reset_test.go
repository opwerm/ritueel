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

// In the source, sendPermanent is used by four methods, and the table of the reset is given to a session in one place.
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
		"sendPermanent": {"Renew", "SetTouch", "SpendTry", "SwitchOn"}, "resetList": {"OpenReset"}, "renews": {"OpenReset", "exchange", "offAtFirstRead"},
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
	for _, word := range []uint16{0x6285, 0x6985, 0x9000} {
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
		_, e3 := r.Key(SlotSignature)
		_, e4 := r.Firmware()
		_, e5 := r.FactoryCertificate()
		_, e6 := r.CanRenew()
		for _, err := range []error{e1, e2, e3, e4, e5, e6} {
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
		// Only 6285 is the card's own word. After the two others a renewal is refused, because nobody read the keys, and the
		// application can only be switched on.
		guess := word != 0x6285
		if r.OffByRead() != guess {
			t.Errorf("%04X: a guess %v", word, r.OffByRead())
		}
		act := r.Renew
		if guess {
			if err := r.Renew(); !errors.Is(err, ErrOffByRead) || len(c.Log()) != n {
				t.Errorf("%04X: %v, sent %v", word, err, tail(c, n))
			}
			act = r.SwitchOn
		}
		if err := act(); err != nil || !slices.Equal(tail(c, n), []string{"00440000 Lc 0: 9000"}) {
			t.Errorf("%v: %v", err, tail(c, n))
		}
		if err := r.SwitchOn(); !errors.Is(err, ErrNotOff) || len(tail(c, n)) != 1 {
			t.Errorf("a second time: %v, %v", err, tail(c, n))
		}
		if err := r.Reopen(); err != nil || r.Off() || r.Identity().Serial != 1 {
			t.Error(err)
		}
		// The termination of this session is no guess, whatever the card answered before.
		c.SetTries(0, 0, 0)
		if err := r.s.terminateForTest(); err != nil || !r.Off() || r.OffByRead() {
			t.Errorf("%04X: after a termination: %v, off %v, a guess %v", word, err, r.Off(), r.OffByRead())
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

// An application in operation is not switched on, in any state of its PINs, and one that is switched off gets that one
// command: after the termination of the same session, and with the card's own word, too.
func TestSwitchOnSendsOneCommandAndOnlyWhenItIsOff(t *testing.T) {
	c := resetCard(openpgpcardtest.Options{})
	r := openReset(t, c.Transport())
	for _, tries := range [][3]byte{{3, 0, 3}, {3, 0, 0}, {0, 0, 0}} {
		c.SetTries(tries[0], tries[1], tries[2])
		n := len(c.Log())
		if err := r.SwitchOn(); !errors.Is(err, ErrNotOff) || len(c.Log()) != n {
			t.Errorf("%v: %v, sent %v", tries, err, tail(c, n))
		}
	}
	if err := r.s.terminateForTest(); err != nil || r.OffByRead() {
		t.Fatalf("%v, a guess %v", err, r.OffByRead())
	}
	n := len(c.Log())
	if err := r.SwitchOn(); err != nil || !slices.Equal(tail(c, n), []string{"00440000 Lc 0: 9000"}) {
		t.Errorf("%v, sent %v", err, tail(c, n))
	}
	// The card refuses it, or the answer is lost: an error each time, and nothing is sent again.
	for name, last := range map[string]qaStep{"refused": qaWord(0x6982), "lost": {err: errors.New("lost")}} {
		q := &qaTransport{script: []qaStep{qaWord(0x6985), last}}
		r, err := OpenReset(q, 1, 1, Options{})
		if err != nil || !r.OffByRead() {
			t.Fatal(err)
		}
		if err := r.SwitchOn(); err == nil || q.calls() != 2 || r.Off() != (name == "refused") {
			t.Errorf("%s: %v, %d commands, off %v", name, err, q.calls(), r.Off())
		}
	}
}

// Only the word 6985, only to the read of the application identifier that follows the selection, and only for a
// [ResetSession], says that the application is switched off. Everything else stays the error that it was.
func TestWhatTheFirstReadSays(t *testing.T) {
	identifier, err := hex.DecodeString("D276000124010304000600000001" + "0000")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		script []qaStep
		off    bool
	}{
		"6985":                       {[]qaStep{qaOK(), qaWord(0x6985)}, true},
		"6A88":                       {[]qaStep{qaOK(), qaWord(0x6A88)}, false},
		"6982":                       {[]qaStep{qaOK(), qaWord(0x6982)}, false},
		"6285":                       {[]qaStep{qaOK(), qaWord(0x6285)}, false},
		"6F00":                       {[]qaStep{qaOK(), qaWord(0x6F00)}, false},
		"9000 with no data":          {[]qaStep{qaOK(), qaOK()}, false},
		"a lost answer":              {[]qaStep{qaOK(), {err: errors.New("lost")}}, false},
		"6985 to the read after it":  {[]qaStep{qaOK(), qaOK(identifier...), qaWord(0x6985)}, false},
		"6985 to the selection only": {[]qaStep{qaWord(0x6985)}, true},
	} {
		q := &qaTransport{script: tc.script}
		r, err := OpenReset(q, 1, 1, Options{})
		if tc.off != (err == nil) || (r != nil && r.Off()) != tc.off || q.calls() != len(tc.script) || (!tc.off && q.closed != 1) {
			t.Errorf("%s: %v, %d commands", name, err, q.calls())
		}
		// A session of another kind never takes any of it for more than an error.
		q = &qaTransport{script: tc.script}
		if s, err := Open(q, 1, Options{}); err == nil || s != nil || q.calls() != len(tc.script) {
			t.Errorf("%s: Open: %v, %d commands", name, err, q.calls())
		}
	}
	// 6985 to a later read is an error, and the application stays in operation.
	for name, read := range map[string]func(*ResetSession) error{
		"6E":                    func(r *ResetSession) error { _, err := r.KeySlots(); return err },
		"C4":                    func(r *ResetSession) error { _, err := r.PINTries(); return err },
		"6E for the life cycle": func(r *ResetSession) error { _, err := r.CanRenew(); return err },
	} {
		w := &answering{Transport: resetCard(openpgpcardtest.Options{}).Transport(), answer: []byte{0x69, 0x85}}
		r := openReset(t, w)
		w.ins = 0xCA
		var status *StatusError
		if err := read(r); !errors.As(err, &status) || status.SW != 0x6985 || r.Off() {
			t.Errorf("%s: %v, off %v", name, err, r.Off())
		}
	}
}

// The key of a slot, of every kind: the whole answer, and the public key only when its algorithm is known.
func TestTheRecordOfAKey(t *testing.T) {
	c := resetCard(openpgpcardtest.Options{})
	p256 := []byte{0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	point := slices.Concat([]byte{0x86, 65, 0x04}, bytes.Repeat([]byte{7}, 64))
	c.SetOther(openpgpcardtest.Decryption, p256, point, openpgpcardtest.Key{Fingerprint: testFingerprint})
	c.SetRSA(openpgpcardtest.Authentication, openpgpcardtest.Key{Fingerprint: testFingerprint})
	r := openReset(t, c.Transport())
	known, err := r.Key(SlotSignature)
	if err != nil || known.Public.Algorithm != ECDSAP384 || !bytes.Contains(known.Answer, known.Public.Bytes) || len(known.Attributes) == 0 {
		t.Errorf("%+v, %v", known, err)
	}
	other, err := r.Key(SlotDecryption)
	if want := slices.Concat([]byte{0x7F, 0x49, 67}, point); err != nil || !bytes.Equal(other.Answer, want) || !bytes.Equal(other.Attributes, p256) || len(other.Public.Bytes) != 0 {
		t.Errorf("%+v, %v", other, err)
	}
	first, err := r.Key(SlotAuthentication)
	if err != nil || len(first.Answer) < 256 || len(first.Public.Bytes) != 0 {
		t.Errorf("%+v, %v", first, err)
	}
	c.SetRSA(openpgpcardtest.Authentication, openpgpcardtest.Key{Fingerprint: testFingerprint})
	if second, err := r.Key(SlotAuthentication); err != nil || bytes.Equal(first.Answer, second.Answer) {
		t.Errorf("another key gives the same answer, %v", err)
	}
	if _, err := r.Key(9); !errors.Is(err, ErrBadArgument) {
		t.Error(err)
	}
	// An answer that is no public key is none.
	for name, answer := range map[string][]byte{"nothing": {}, "another object": {0x5F, 0x49, 1, 0}, "an empty object": {0x7F, 0x49, 0}, "a cut object": {0x7F, 0x49, 5, 0x86}} {
		c := resetCard(openpgpcardtest.Options{})
		c.SetRSA(openpgpcardtest.Signature, openpgpcardtest.Key{})
		r := openReset(t, &answering{Transport: c.Transport(), ins: 0x47, answer: append(answer, 0x90, 0x00)})
		if k, err := r.Key(SlotSignature); !errors.Is(err, ErrUnexpectedData) || k.Answer != nil {
			t.Errorf("%s: %v, %+v", name, err, k)
		}
	}
}

// answering answers one instruction itself, in place of the card.
type answering struct {
	Transport
	ins    byte
	answer []byte
}

func (a *answering) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if command[1] == a.ins {
		return bytes.Clone(a.answer), nil
	}
	return a.Transport.Transmit(command, budget)
}

func TestWhetherTheCardCanRenew(t *testing.T) {
	for _, no := range []bool{false, true} {
		r := openReset(t, resetCard(openpgpcardtest.Options{NoLifeCycle: no}).Transport())
		if can, err := r.CanRenew(); err != nil || can == no {
			t.Errorf("%v, %v", can, err)
		}
	}
	for name, tc := range map[string]struct {
		history []byte
		can     bool
	}{
		"operational":       {[]byte{0x00, 0x73, 0x00, 0x00, 0xE0, 0x05, 0x90, 0x00}, true},
		"no such commands":  {[]byte{0x00, 0x73, 0x00, 0x00, 0xE0, 0x00, 0x90, 0x00}, false},
		"being initialised": {[]byte{0x00, 0x73, 0x00, 0x00, 0xE0, 0x03, 0x90, 0x00}, false},
		"05 elsewhere":      {[]byte{0x00, 0x05, 0x05, 0x05, 0x05, 0x00, 0x05, 0x05}, false},
		"another category":  {[]byte{0x80, 0x73, 0x00, 0x00, 0xE0, 0x05, 0x90, 0x00}, false},
		"short":             {[]byte{0x05, 0x90, 0x00}, false},
		"empty":             {nil, false},
	} {
		inner := slices.Concat([]byte{0x5F, 0x52, byte(len(tc.history))}, tc.history)
		answer := slices.Concat([]byte{0x6E, byte(len(inner))}, inner, []byte{0x90, 0x00})
		r := &ResetSession{s: qaSession(t, &qaTransport{script: []qaStep{{resp: answer}}}, Options{}, resetList), want: 1}
		if can, err := r.CanRenew(); err != nil || can != tc.can {
			t.Errorf("%s: %v, %v", name, can, err)
		}
	}
	// No historical bytes at all.
	r := &ResetSession{s: qaSession(t, &qaTransport{script: []qaStep{{resp: []byte{0x6E, 3, 0x4F, 1, 0, 0x90, 0x00}}}}, Options{}, resetList), want: 1}
	if can, err := r.CanRenew(); !errors.Is(err, ErrUnexpectedData) || can {
		t.Errorf("%v, %v", can, err)
	}
}

// Reopen takes the power from the card, and only then gives it back and selects.
func TestReopenTakesThePowerAway(t *testing.T) {
	c := resetCard(openpgpcardtest.Options{})
	w := &events{Transport: c.Transport()}
	r := openReset(t, w)
	w.seen = nil
	cycles := c.PowerCycles()
	if err := r.Reopen(); err != nil {
		t.Fatal(err)
	}
	if len(w.seen) < 3 || !slices.Equal(w.seen[:3], []string{"off", "on", "A4"}) || c.PowerCycles() != cycles+1 {
		t.Errorf("%v, %d power cycles", w.seen, c.PowerCycles()-cycles)
	}
	// When the power cannot be taken away, nothing is sent.
	w.seen, w.refuse = nil, errors.New("the power stays")
	if err := r.Reopen(); err == nil || !slices.Equal(w.seen, []string{"off"}) {
		t.Errorf("%v, %v", err, w.seen)
	}
}

// events writes down what a transport is asked for.
type events struct {
	Transport
	seen   []string
	refuse error
}

func (e *events) PowerOn(budget time.Duration) ([]byte, error) {
	e.seen = append(e.seen, "on")
	return e.Transport.PowerOn(budget)
}

func (e *events) PowerOff(budget time.Duration) error {
	e.seen = append(e.seen, "off")
	if e.refuse != nil {
		return e.refuse
	}
	return e.Transport.PowerOff(budget)
}

func (e *events) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	e.seen = append(e.seen, fmt.Sprintf("%02X", command[1]))
	return e.Transport.Transmit(command, budget)
}

// After a termination nothing is selected any more: no try goes to a switched-off application.
func TestNoTryAfterTheTermination(t *testing.T) {
	blocked := qaOK(0x01, 0x7F, 0x7F, 0x7F, 0, 0, 0)
	q := &qaTransport{script: []qaStep{blocked, qaOK(), qaWord(0x6985)}}
	r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
	r.s.renews = true
	if err := r.Renew(); err == nil || !r.Off() || q.calls() != 3 {
		t.Fatalf("%v, off %v", err, r.Off())
	}
	for _, ref := range []PINRef{PINAdmin, PINSignature} {
		if err := r.SpendTry(ref); !errors.Is(err, ErrNotSelected) || q.calls() != 3 {
			t.Errorf("%v, %d commands", err, q.calls())
		}
	}
}

func TestTheWordOfTheLastTry(t *testing.T) {
	q := &qaTransport{script: []qaStep{qaWord(0x6982), qaWord(0x63C1), qaOK(), {err: errors.New("lost")}}}
	r := &ResetSession{s: qaSession(t, q, Options{}, resetList), want: 1}
	for i, want := range []uint16{0, 0x6982, 0x63C1, 0x9000, 0} {
		if got := r.TryAnswer(); got != want {
			t.Errorf("after %d tries: %04X, want %04X", i, got, want)
		}
		_ = r.SpendTry(PINAdmin)
	}
}

// The text of a wrong serial number holds no number, whichever part finds it.
func TestNoSerialNumberInAnError(t *testing.T) {
	c := resetCard(openpgpcardtest.Options{Serial: "07654321"})
	_, e1 := OpenReset(c.Transport(), 1234567, 1234567, Options{})
	_, e2 := OpenReset(c.Transport(), 7654321, 1234567, Options{})
	_, e3 := Open(c.Transport(), 1234567, Options{})
	for _, err := range []error{e1, e2, e3} {
		if !errors.Is(err, ErrWrongSerial) || strings.ContainsAny(err.Error(), "0123456789") {
			t.Error(err)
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
		script := slices.Concat([]qaStep{blocked, qaOK()}[:lost], []qaStep{{err: errors.New("lost")}})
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
