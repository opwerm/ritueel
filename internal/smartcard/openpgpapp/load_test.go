package openpgpapp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The load of an encryption key, against the model card and against bytes written by hand from the card
// specification (sections 4.4.3.12 and 7.2.8). Neither is a real card.

// loadHead is the command up to the key: PUT DATA with the odd instruction, 3FFF, 44 bytes of data, the
// extended header list 4D with B8 00, 7F48 with the private key 92 of 32 bytes, and 5F48.
const loadHead = "00DB3FFF2C" + "4D2A" + "B800" + "7F48029220" + "5F4820"

// loadKey is a made-up private key whose 32 bytes all differ, so that a reversal shows.
func loadKey() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(0x40 + i)
	}
	return b
}

// loadWire is the command that loads loadKey, written by hand: the key is reversed.
func loadWire(t testing.TB) []byte {
	return qaHexOf(t, loadHead+"5F5E5D5C5B5A59585756555453525150"+"4F4E4D4C4B4A49484746454443424140")
}

func publicOf(t testing.TB, private []byte) []byte {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(private)
	must(t, err)
	return k.PublicKey().Bytes()
}

// loadShowsNoKey fails when a text holds a part of the private key, in either byte order.
func loadShowsNoKey(t testing.TB, what, text string) {
	t.Helper()
	reversed := loadKey()
	slices.Reverse(reversed)
	for _, k := range [][]byte{loadKey(), reversed} {
		h := hex.EncodeToString(k[:4])
		dec := fmt.Sprintf("%d %d %d %d", k[0], k[1], k[2], k[3])
		for _, form := range []string{string(k[:4]), h, strings.ToUpper(h), dec} {
			if strings.Contains(text, form) {
				t.Errorf("%s shows the key: %q", what, text)
				return
			}
		}
	}
}

// loadRecorder keeps the very slices that the session hands to the transport.
type loadRecorder struct {
	*cutTransport
	load []byte // the command that loaded, as the session holds it
	wire []byte // a copy of it, as it was sent
	all  int    // the commands that were handed over
}

func (r *loadRecorder) record(command []byte) {
	r.all++
	if len(command) > 1 && command[1] == 0xDB {
		r.load, r.wire = command, bytes.Clone(command)
	}
}

// loadTransport records each command and passes it on.
type loadTransport struct{ *loadRecorder }

func (l loadTransport) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	l.record(command)
	return l.cutTransport.Transmit(command, budget)
}

// openLoad is a session on the card, with the Admin PIN verified when admin is set.
func openLoad(t testing.TB, c *openpgpcardtest.Card, o Options, admin bool) (*Session, *loadRecorder) {
	t.Helper()
	r := &loadRecorder{cutTransport: &cutTransport{Transport: c.Transport()}}
	s, err := Open(loadTransport{r}, 1, o)
	must(t, err)
	t.Cleanup(func() { _ = s.Close() })
	if admin {
		must(t, s.VerifyPIN(PINAdmin, adminPIN(), PINOptions{}))
	}
	return s, r
}

func TestALoadedKeyDeciphersAsTheKeyInSoftware(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{Touch: func() (time.Duration, bool) { return time.Second, true }})
	s, r := openLoad(t, c, Options{}, true)
	software, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	private := apdu.NewSecret(software.Bytes())

	got, err := s.LoadDecryptionKey(private, LoadOptions{})
	must(t, err)
	if got.Algorithm != X25519 || !bytes.Equal(got.Bytes, software.PublicKey().Bytes()) {
		t.Fatalf("the public key is %v %x", got.Algorithm, got.Bytes)
	}
	if private.Len() != 32 {
		t.Error("the secret of the caller was wiped")
	}
	if !bytes.Equal(r.load, make([]byte, 49)) {
		t.Errorf("the command was not overwritten: %d bytes", len(r.load))
	}
	keys, err := s.KeySlots()
	must(t, err)
	if keys[1].Origin != KeyImported || keys[1].HasFingerprint() || !keys[0].Empty() || !keys[2].Empty() {
		t.Errorf("the slots are %+v", keys)
	}
	must(t, s.WriteKeyMetadata(SlotDecryption, testFingerprint, testTime, MetadataOptions{}))
	must(t, s.SetTouch(SlotDecryption, TouchOn, TouchOptions{}))
	must(t, s.VerifyPIN(PINUser, userPIN(), PINOptions{}))
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	shared, err := s.Decipher(other.PublicKey().Bytes())
	must(t, err)
	want, err := other.ECDH(software.PublicKey())
	must(t, err)
	if !bytes.Equal(shared, want) {
		t.Error("the card computes another shared secret")
	}

	// A loaded key was not born on the card, and the card attests none.
	must(t, s.VerifyPIN(PINSignature, userPIN(), PINOptions{}))
	var refused *StatusError
	if _, err := s.Attest(SlotDecryption); !errors.As(err, &refused) || refused.SW != 0x6985 {
		t.Errorf("an attestation of a loaded key: %v", err)
	}
	if n := c.OffList(); n != 0 {
		t.Errorf("the model refused %d commands", n)
	}
}

func TestTheBytesOfALoad(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, r := openLoad(t, c, Options{}, true)
	got, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	must(t, err)
	if !bytes.Equal(got.Bytes, publicOf(t, loadKey())) {
		t.Error("another public key")
	}
	if want := loadWire(t); !bytes.Equal(r.wire, want) {
		t.Errorf("the card gets\n %x\nwant\n %x", r.wire, want)
	}
	// The attributes are written before the load, and the key is read after it.
	var order []string
	for _, l := range c.Log() {
		if l.INS == 0xDA || l.INS == 0xDB || l.INS == 0x47 {
			order = append(order, fmt.Sprintf("%02X%02X%02X", l.INS, l.P1, l.P2))
		}
	}
	if want := []string{"DA00C2", "DB3FFF", "478100"}; !slices.Equal(order, want) {
		t.Errorf("the writes and the read are %v", order)
	}
	// A second load finds the attributes there and writes them no more.
	_, err = s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{Overwrite: &[20]byte{}})
	must(t, err)
	if n := sent(c, 0xDA); n != 1 {
		t.Errorf("%d writes of data objects", n)
	}
}

// Only the one list passes: every other slot, kind, length or beginning is refused before the transport.
func TestOnlyTheLoadOfADecryptionKeyIsOnTheList(t *testing.T) {
	data := loadWire(t)[5:]
	change := func(at int, to byte) []byte {
		b := bytes.Clone(data)
		b[at] = to
		return b
	}
	load := func(p1, p2 byte, body []byte) apdu.Command {
		return apdu.Command{INS: 0xDB, P1: p1, P2: p2}.WithSecretData(apdu.NewSecret(body))
	}
	wiped := apdu.NewSecret(data)
	wiped.Wipe()
	cases := map[string]apdu.Command{
		"the signature slot":      load(0x3F, 0xFF, change(2, 0xB6)),
		"the authentication slot": load(0x3F, 0xFF, change(2, 0xA4)),
		"the attestation slot": load(0x3F, 0xFF, qaHexOf(t, "4D2D"+"B603840181"+"7F48029220"+"5F4820"+
			strings.Repeat("11", 32))),
		"the long template": load(0x3F, 0xFF, qaHexOf(t, "4D2D"+"B803840102"+"7F48029220"+"5F4820"+
			strings.Repeat("11", 32))),
		"a public key too":        load(0x3F, 0xFF, change(7, 0x99)),
		"a key of 48 bytes":       load(0x3F, 0xFF, append(change(8, 0x30), make([]byte, 16)...)),
		"one byte short":          load(0x3F, 0xFF, data[:len(data)-1]),
		"one byte more":           load(0x3F, 0xFF, append(bytes.Clone(data), 0)),
		"other parameters":        load(0x3F, 0xFE, data),
		"a data object by 3F":     load(0x00, 0xFF, data),
		"the list in plain data":  {INS: 0xDB, P1: 0x3F, P2: 0xFF, Data: data},
		"two secrets":             apdu.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF}.WithSecretPair(apdu.NewSecret(data), apdu.NewSecret(data)),
		"the list in two secrets": apdu.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF}.WithSecretPair(apdu.NewSecret(data[:12]), apdu.NewSecret(data[12:])),
		"a wiped secret":          apdu.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF}.WithSecretData(wiped),
		"the even instruction":    apdu.Command{INS: 0xDA, P1: 0x3F, P2: 0xFF}.WithSecretData(apdu.NewSecret(data)),
	}
	for i := range len(loadHead)/2 - 5 {
		cases[fmt.Sprintf("another byte %d", i)] = load(0x3F, 0xFF, change(i, data[i]^1))
	}
	for name, cmd := range cases {
		for _, readOnly := range []bool{false, true} {
			f := &fakeTransport{}
			s := newSession(t, f, Options{ReadOnly: readOnly})
			if _, err := s.send(cmd); !errors.Is(err, ErrNotAllowed) || f.calls() != 0 || s.Dead() {
				t.Errorf("%s (read-only %v): %v, %d calls", name, readOnly, err, f.calls())
			}
		}
	}
	if r, ok := lookup(allowlist, load(0x3F, 0xFF, data), false); !ok || r.name != "load-decryption-key" {
		t.Error("the one list is not on the list")
	}
}

func TestALoadIsRefusedWithNothingWritten(t *testing.T) {
	short := apdu.NewSecret(loadKey()[:31])
	long := apdu.NewSecret(append(loadKey(), 1))
	wiped := apdu.NewSecret(loadKey())
	wiped.Wipe()
	other := testFingerprint
	other[0] ^= 1
	for _, tc := range []struct {
		name    string
		key     apdu.Secret
		options LoadOptions
		session Options
		taken   bool
		want    error
		silent  bool // nothing at all is sent
	}{
		{name: "31 bytes", key: short, want: ErrBadArgument, silent: true},
		{name: "33 bytes", key: long, want: ErrBadArgument, silent: true},
		{name: "a wiped secret", key: wiped, want: ErrBadArgument, silent: true},
		{name: "no secret", want: ErrBadArgument, silent: true},
		{name: "read-only", key: apdu.NewSecret(loadKey()), session: Options{ReadOnly: true}, want: ErrReadOnly, silent: true},
		{name: "occupied", key: apdu.NewSecret(loadKey()), taken: true, want: ErrSlotOccupied},
		{name: "another fingerprint", key: apdu.NewSecret(loadKey()), taken: true, options: LoadOptions{Overwrite: &other}, want: ErrSlotOccupied},
	} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		if tc.taken {
			c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Fingerprint: testFingerprint})
		}
		before := c.PublicKey(openpgpcardtest.Decryption)
		s, r := openLoad(t, c, tc.session, !tc.session.ReadOnly)
		sentBefore := r.all
		_, err := s.LoadDecryptionKey(tc.key, tc.options)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.silent && r.all != sentBefore {
			t.Errorf("%s: %d commands were sent", tc.name, r.all-sentBefore)
		}
		if writes(c) != 0 || sent(c, 0xDB) != 0 || before != nil && !before.Equal(c.PublicKey(openpgpcardtest.Decryption)) {
			t.Errorf("%s: something was written", tc.name)
		}
		loadShowsNoKey(t, tc.name, fmt.Sprintf("%v %+v %#v", err, err, err))
	}
}

func TestALoadOverwritesTheNamedKey(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Fingerprint: testFingerprint, Created: testTime})
	s, _ := openLoad(t, c, Options{}, true)
	named := testFingerprint
	got, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{Overwrite: &named})
	must(t, err)
	if !bytes.Equal(got.Bytes, publicOf(t, loadKey())) {
		t.Error("another public key")
	}
}

func TestALoadWithoutTheAdminPINWritesNothing(t *testing.T) {
	// With the attributes to write, the card refuses those.
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := openLoad(t, c, Options{}, false)
	var refused *StatusError
	_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	if !errors.As(err, &refused) || refused.SW != 0x6982 || sent(c, 0xDB) != 0 {
		t.Errorf("%v", err)
	}
	// With the attributes there, the card refuses the load, and the error says no more than that.
	c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Fingerprint: testFingerprint})
	s, _ = openLoad(t, c, Options{}, true)
	_, err = s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{Overwrite: &testFingerprint})
	must(t, err)
	before := c.Public(openpgpcardtest.Decryption)
	s, _ = openLoad(t, c, Options{}, false)
	// The write of the other attributes took the fingerprint with the key (M18).
	_, err = s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{Overwrite: &[20]byte{}})
	if !errors.As(err, &refused) || refused.SW != 0x6982 || refused.Op != "load-decryption-key" || strings.Contains(err.Error(), "may") {
		t.Errorf("%v", err)
	}
	if !before.(*ecdh.PublicKey).Equal(c.Public(openpgpcardtest.Decryption)) {
		t.Error("the key changed")
	}
}

// Attributes that end in FF ask for the public key too, so a load writes them without it first. The write
// deletes a key of the slot, so that key has to be named.
func TestALoadWritesTheAttributesWithoutThePublicKeyFormat(t *testing.T) {
	for _, taken := range []bool{false, true} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		s, _ := openLoad(t, c, Options{}, true)
		if taken {
			_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
			must(t, err)
		}
		c.SetX25519WithPublicKey()
		start := len(c.Log())
		if taken {
			_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
			if !errors.Is(err, ErrSlotOccupied) || sent(c, 0xDB) != 1 || c.Public(openpgpcardtest.Decryption) == nil {
				t.Fatalf("a key that was not named: %v", err)
			}
		}
		_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{Overwrite: &[20]byte{}})
		must(t, err)
		var order []string
		for _, l := range c.Log()[start:] {
			if l.INS == 0xDA || l.INS == 0xDB {
				order = append(order, fmt.Sprintf("%02X%02X%02X", l.INS, l.P1, l.P2))
			}
		}
		if want := []string{"DA00C2", "DB3FFF"}; !slices.Equal(order, want) {
			t.Errorf("taken %v: the writes are %v", taken, order)
		}
	}
}

// A card may add the byte FF by itself. The read-back accepts it, and the key is sent.
func TestALoadOnACardThatAddsThePublicKeyFormat(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{AddsFF: true})
	s, _ := openLoad(t, c, Options{}, true)
	_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	must(t, err)
	if sent(c, 0xDA) != 1 || sent(c, 0xDB) != 1 {
		t.Errorf("%d writes of attributes, %d loads", sent(c, 0xDA), sent(c, 0xDB))
	}
}

// The card refuses the load after the attributes were written: no key was written, and the old one is gone.
func TestARefusedLoadAfterTheAttributesSaysTheyWereWritten(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, r := openLoad(t, c, Options{}, true)
	r.alter = loadAnswers(0xDB, 1, func([]byte) []byte { return []byte{0x6A, 0x80} })
	_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	var refused *StatusError
	if !errors.As(err, &refused) || refused.SW != 0x6A80 || !strings.Contains(err.Error(), "attributes of the decryption key were written") ||
		strings.Contains(err.Error(), "may hold") || strings.Contains(err.Error(), "was given") {
		t.Errorf("%v", err)
	}
}

// loadAnswers changes the answers of the card to the commands of one instruction, from the nth on.
func loadAnswers(ins byte, from int, change func([]byte) []byte) func(command, answer []byte) []byte {
	n := 0
	return func(command, answer []byte) []byte {
		if command[1] != ins {
			return answer
		}
		if n++; n < from {
			return answer
		}
		return change(answer)
	}
}

func TestALoadThatDoesNotReadBackIsAnError(t *testing.T) {
	flip := func(at int) func([]byte) []byte {
		return func(answer []byte) []byte {
			b := bytes.Clone(answer)
			b[len(b)+at] ^= 1
			return b
		}
	}
	failed := func([]byte) []byte { return []byte{0x6A, 0x88} }
	// The attributes read back without the change: the answers to GET DATA 6E after the write.
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, r := openLoad(t, c, Options{}, true)
	written := attributesX25519
	r.alter = func(command, answer []byte) []byte {
		if command[1] != 0xCA || command[3] != 0x6E || sent(c, 0xDA) == 0 {
			return answer
		}
		// The object C2 is given as the card gave it before, with its lengths.
		at := bytes.Index(answer, append([]byte{0xC2, byte(len(written))}, written...))
		if at < 0 {
			t.Fatal("no attributes in the answer")
		}
		b := bytes.Clone(answer)
		b[at+len(written)+1] ^= 1
		return b
	}
	_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	if !errors.Is(err, ErrReadBack) || !strings.Contains(err.Error(), "attributes") || sent(c, 0xDB) != 0 {
		t.Errorf("attributes that do not read back: %v", err)
	}

	// Another public key.
	c = openpgpcardtest.New(openpgpcardtest.Options{})
	s, r = openLoad(t, c, Options{}, true)
	r.alter = loadAnswers(0x47, 1, flip(-3))
	_, err = s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	if !errors.Is(err, ErrReadBack) || !strings.Contains(err.Error(), "not the one given") || sent(c, 0xDB) != 1 {
		t.Errorf("another public key: %v", err)
	}
	loadShowsNoKey(t, "another public key", fmt.Sprintf("%v %#v", err, err))

	// No public key.
	c = openpgpcardtest.New(openpgpcardtest.Options{})
	s, r = openLoad(t, c, Options{}, true)
	r.alter = loadAnswers(0x47, 1, failed)
	_, err = s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	var refused *StatusError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "accepted the key") || !strings.Contains(err.Error(), "not compared") {
		t.Errorf("no public key: %v", err)
	}
}

// Every exchange of a load is lost in turn, with the command at the card and without it. The session is dead,
// the load is sent once at most, and the error says what the card may look like.
func TestALoadWithALostExchange(t *testing.T) {
	commands := 0
	{
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		s, _ := openLoad(t, c, Options{}, true)
		before := len(c.Log())
		_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
		must(t, err)
		for _, l := range c.Log()[before:] {
			if l.INS != 0xC0 {
				commands++
			}
		}
	}
	said := map[string]bool{}
	for n := 1; n <= commands; n++ {
		for _, delivered := range []bool{false, true} {
			c := openpgpcardtest.New(openpgpcardtest.Options{})
			s, r := openLoad(t, c, Options{}, true)
			r.at, r.delivered = r.n+n, delivered
			start := len(c.Log())
			_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
			name := fmt.Sprintf("command %d of %d, delivered %v", n, commands, delivered)
			var lost *LostError
			if !errors.As(err, &lost) || !errors.Is(err, ErrSessionDead) || !s.Dead() {
				t.Fatalf("%s: %v", name, err)
			}
			loadShowsNoKey(t, name, fmt.Sprintf("%v %+v %#v", err, err, err))
			if sent(c, 0xDB) > 1 {
				t.Errorf("%s: the load was sent twice", name)
			}
			attributes := slices.ContainsFunc(c.Log()[start:], func(l openpgpcardtest.Command) bool { return l.INS == 0xDA })
			loaded := sent(c, 0xDB) == 1
			text := err.Error()
			switch lost.Op {
			case "put-decryption-attributes":
				said["attributes"] = true
				if !strings.Contains(text, "attributes of the decryption key may have changed") {
					t.Errorf("%s: %s", name, text)
				}
			case "load-decryption-key":
				said["load"] = true
				if !lost.OutcomeUnknown || lost.Err != nil || strings.Contains(text, errCut.Error()) ||
					!strings.Contains(text, "may hold the key that was given") || !strings.Contains(text, "which deletes") {
					t.Errorf("%s: %s", name, text)
				}
			case "get-public-key":
				said["public"] = true
				if !loaded || !strings.Contains(text, "accepted the key") {
					t.Errorf("%s: %s", name, text)
				}
			default:
				// A read before the load: after the write of the attributes it says so.
				said["read"] = true
				if loaded || attributes != strings.Contains(text, "attributes of the decryption key were written") {
					t.Errorf("%s: %s", name, text)
				}
			}
		}
	}
	for _, step := range []string{"read", "attributes", "load", "public"} {
		if !said[step] {
			t.Errorf("no exchange of the step %q was lost", step)
		}
	}
}

// With the attributes there, a lost load leaves the old key or the new one.
func TestALostLoadOverAKeySaysSo(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := openLoad(t, c, Options{}, true)
	_, err := s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{})
	must(t, err)
	s, r := openLoad(t, c, Options{}, true)
	r.alter = loadAnswers(0xDB, 1, func([]byte) []byte { return []byte{0x65, 0x81} })
	_, err = s.LoadDecryptionKey(apdu.NewSecret(loadKey()), LoadOptions{Overwrite: &[20]byte{}})
	var refused *StatusError
	if !errors.As(err, &refused) || refused.SW != 0x6581 || !strings.Contains(err.Error(), "the one that it held") {
		t.Errorf("%v", err)
	}
}
