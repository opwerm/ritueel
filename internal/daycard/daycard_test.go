package daycard_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// Every test here works on the model card. The model is not a card: the tests show what is sent and refused, not
// what a card does.

// The PINs of the test cards. No text of the program holds either of them.
const (
	userPIN  = "zq7xw4"
	adminPIN = "vk3jhn9p"
)

var (
	created        = time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)
	oldFingerprint = [20]byte{0xAA, 0xBB}
	oldCreated     = time.Date(2025, time.March, 4, 5, 6, 7, 0, time.UTC)
)

var errCut = errors.New("test: the exchange is lost")

// wire counts the commands and loses one: the one with the number at, from 1. With delivered the card gets it, and
// only its answer is lost.
type wire struct {
	openpgpapp.Transport
	n, at     int
	delivered bool
	fault     func(command []byte) error          // nil: errCut
	alter     func(command, answer []byte) []byte // changes the answers that are not lost; nil: none
}

func (w *wire) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	w.n++
	if w.n != w.at {
		answer, err := w.Transport.Transmit(command, budget)
		if err == nil && w.alter != nil {
			answer = w.alter(command, answer)
		}
		return answer, err
	}
	err := errCut
	if w.fault != nil {
		err = w.fault(command)
	}
	if w.delivered {
		_, _ = w.Transport.Transmit(command, budget)
	}
	return nil, err
}

// newCard is a model card with the PINs of this test.
func newCard(o openpgpcardtest.Options) *openpgpcardtest.Card {
	if o.UserPIN == "" {
		o.UserPIN = userPIN
	}
	if o.AdminPIN == "" {
		o.AdminPIN = adminPIN
	}
	return openpgpcardtest.New(o)
}

// open opens the model card. The wire counts from the first command after the opening.
func open(t testing.TB, c *openpgpcardtest.Card) (*daycard.Card, *openpgpapp.Session, *wire) {
	t.Helper()
	w := &wire{Transport: c.Transport()}
	s, err := openpgpapp.Open(w, 1, openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	w.n = 0
	d := daycard.New(s)
	t.Cleanup(func() { _ = d.Done() })
	return d, s, w
}

func secret(text string) apdu.Secret { return apdu.NewSecret([]byte(text)) }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ready is a card that is checked and unlocked.
func ready(t testing.TB, c *openpgpcardtest.Card) (*daycard.Card, *openpgpapp.Session, *wire) {
	t.Helper()
	d, s, w := open(t, c)
	_, err := d.Check(1)
	must(t, err)
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	return d, s, w
}

// touches is a person who touches the card after a second.
func touches() (time.Duration, bool) { return time.Second, true }

// fingerprintOf is the OpenPGP fingerprint of a key that was born at the time of these tests.
func fingerprintOf(public *ecdsa.PublicKey) [20]byte {
	text, err := openpgp.Fingerprint(public, created)
	if err != nil {
		panic(err)
	}
	b, err := hex.DecodeString(text)
	if err != nil {
		panic(err)
	}
	return [20]byte(b)
}

// onCard is a P-384 key as the card gives it, and the zero value for nil.
func onCard(public *ecdsa.PublicKey) openpgpapp.PublicKey {
	if public == nil {
		return openpgpapp.PublicKey{}
	}
	b, err := public.Bytes()
	if err != nil {
		panic(err)
	}
	return openpgpapp.PublicKey{Algorithm: openpgpapp.ECDSAP384, Bytes: b}
}

func birth(slot openpgpapp.Slot, replaces *daycard.Replaced) daycard.Birth {
	return daycard.Birth{
		Slot: slot, Created: created, Touch: openpgpapp.TouchOn, Replaces: replaces,
		Born: func(*ecdsa.PublicKey, [20]byte) error { return nil },
	}
}

// changed counts the commands that change what the card holds, verifications the PINs that it was sent.
func changed(c *openpgpcardtest.Card) (n int) {
	for _, l := range c.Log() {
		if l.INS == 0xDA || l.INS == 0xFB || l.INS == 0x24 || (l.INS == 0x47 && l.P1 == 0x80) {
			n++
		}
	}
	return n
}

func verifications(c *openpgpcardtest.Card) (n int) {
	for _, l := range c.Log() {
		if l.INS == 0x20 {
			n++
		}
	}
	return n
}

// quiet holds that no way of printing the values shows a PIN.
func quiet(t testing.TB, values ...any) {
	t.Helper()
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			text := fmt.Sprintf(verb, v)
			for _, pin := range []string{userPIN, adminPIN} {
				if strings.Contains(text, pin) || strings.Contains(text, fmt.Sprintf("%x", pin)) {
					t.Fatalf("%s of %T shows a PIN", verb, v)
				}
			}
		}
	}
}

func TestTheWholeWork(t *testing.T) {
	c := newCard(openpgpcardtest.Options{Touch: touches})
	d, s, w := open(t, c)
	st, err := d.Check(1)
	must(t, err)
	if st.Serial != 1 || st.Firmware.String() != "5.8.0" || st.Tries.User != 3 || st.Tries.Admin != 3 {
		t.Errorf("%+v", st)
	}
	for _, slot := range st.Slots {
		if !slot.Empty() || !same(slot.Public, nil) || slot.FingerprintMismatch || slot.Touch != openpgpapp.TouchOff {
			t.Errorf("%+v", slot)
		}
	}
	if changed(c) != 0 || verifications(c) != 0 {
		t.Error("the check does more than read")
	}
	user, admin := secret(userPIN), secret(adminPIN)
	must(t, d.Unlock(user, admin))
	if admin.Len() != 0 || user.Len() == 0 {
		t.Error("the Admin PIN is wiped once the card has taken it, and the user PIN is kept")
	}
	quiet(t, d, *d)

	// The card forgets the user PIN after each signature.
	c.Exchange([]byte{0x00, 0xDA, 0x00, 0xC4, 0x01, 0x00})
	for i, slot := range []openpgpapp.Slot{openpgpapp.SlotSignature, openpgpapp.SlotAuthentication} {
		var told *ecdsa.PublicKey
		b := birth(slot, nil)
		b.Touch = []openpgpapp.TouchSetting{openpgpapp.TouchCached, openpgpapp.TouchOn}[i]
		writes := changed(c)
		b.Born = func(public *ecdsa.PublicKey, fingerprint [20]byte) error {
			told = public
			// The attributes and the generation, and nothing after them, not even a read.
			if n := changed(c) - writes; n != 2 {
				t.Errorf("%d writes before the journal", n)
			}
			if log := c.Log(); log[len(log)-1].INS != 0x47 || log[len(log)-1].P1 != 0x80 {
				t.Errorf("the last command before the journal is %+v", log[len(log)-1])
			}
			if fingerprint != fingerprintOf(public) {
				t.Error("the journal is told another fingerprint than the one of the key")
			}
			return nil
		}
		key, err := d.Bear(b)
		must(t, err)
		if key.Slot != slot || !key.Public.Equal(c.PublicKey(openpgpcardtest.Slot(slot))) || !key.Public.Equal(told) || key.Fingerprint != fingerprintOf(told) {
			t.Errorf("%s: %+v", slot, key)
		}
		leaf, err := x509.ParseCertificate(key.Attestation.Key)
		must(t, err)
		if !told.Equal(leaf.PublicKey) || !bytes.Equal(key.Attestation.Card, c.AttestationCertificate()) {
			t.Errorf("%s: the evidence is of another key", slot)
		}
		keys, err := s.KeySlots()
		must(t, err)
		touch, err := s.TouchSettings()
		must(t, err)
		if k := keys[slot-1]; k.Fingerprint != key.Fingerprint || !k.Created.Equal(created) || touch[slot-1] != b.Touch {
			t.Errorf("%s: %+v, touch %s", slot, k, touch[slot-1])
		}
		n := w.n
		signer, err := d.Signer(key)
		must(t, err)
		if w.n != n {
			t.Error("making a signer sends something")
		}
		// One signature for each primary key.
		for _, text := range []string{"the first primary", "the second primary"} {
			digest := sha512.Sum384([]byte(text))
			signature, err := signer.Sign(digest[:])
			must(t, err)
			if len(signature) != 96 || !ecdsa.Verify(told, digest[:], new(big.Int).SetBytes(signature[:48]), new(big.Int).SetBytes(signature[48:])) {
				t.Errorf("%s: the signature does not verify", slot)
			}
			if sign, _, _ := c.Verified(); sign && slot == openpgpapp.SlotSignature {
				t.Error("the card still knows the PIN, so the test shows nothing")
			}
		}
	}
	must(t, d.Done())
	must(t, d.Done())
	if user.Len() != 0 || c.Powered() || c.OffList() != 0 {
		t.Errorf("after Done: PIN %d, powered %v, %d commands off the list", user.Len(), c.Powered(), c.OffList())
	}

	// A second run finds both keys whole and refuses to go over them.
	d, _, _ = open(t, c)
	st, err = d.Check(1)
	must(t, err)
	for _, i := range []int{0, 2} {
		if same(st.Slots[i].Public, nil) || st.Slots[i].FingerprintMismatch {
			t.Errorf("a whole key: %+v", st.Slots[i])
		}
	}
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	writes := changed(c)
	if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, openpgpapp.ErrSlotOccupied) || changed(c) != writes {
		t.Error(err)
	}
}

func TestCheckRefuses(t *testing.T) {
	type options = openpgpcardtest.Options
	for name, tc := range map[string]struct {
		o     options
		tries []byte
		want  openpgpapp.Serial
		err   error
	}{
		"another card":            {want: 2, err: openpgpapp.ErrWrongSerial},
		"no card named":           {want: 0, err: openpgpapp.ErrBadSerial},
		"firmware 5.7.3":          {o: options{Firmware: [3]byte{5, 7, 3}}, want: 1, err: daycard.ErrFirmwareOld},
		"firmware 5.2.7":          {o: options{Firmware: [3]byte{5, 2, 7}}, want: 1, err: daycard.ErrFirmwareOld},
		"firmware 4.9.9":          {o: options{Firmware: [3]byte{4, 9, 9}}, want: 1, err: daycard.ErrFirmwareOld},
		"firmware 5.7.4":          {o: options{Firmware: [3]byte{5, 7, 4}}, want: 1},
		"firmware 6.0.0":          {o: options{Firmware: [3]byte{6, 0, 0}}, want: 1},
		"one try of the user":     {tries: []byte{1, 0, 3}, want: 1, err: daycard.ErrTriesLow},
		"one try of the Admin":    {tries: []byte{3, 0, 1}, want: 1, err: daycard.ErrTriesLow},
		"the user PIN is blocked": {tries: []byte{0, 0, 3}, want: 1, err: daycard.ErrTriesLow},
	} {
		c := newCard(tc.o)
		if tc.tries != nil {
			c.SetTries(tc.tries[0], tc.tries[1], tc.tries[2])
		}
		d, _, w := open(t, c)
		st, err := d.Check(tc.want)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", name, err)
		}
		if errors.Is(err, openpgpapp.ErrWrongSerial) && err.Error() != openpgpapp.ErrWrongSerial.Error() {
			t.Errorf("%s: the text shows more than that the card is another one: %v", name, err)
		}
		if changed(c) != 0 || verifications(c) != 0 {
			t.Errorf("%s: something was written", name)
		}
		if tc.want != 1 && w.n != 0 {
			t.Errorf("%s: a wrong card was asked %d things", name, w.n)
		}
		if tc.tries != nil && st.Tries.User != int(tc.tries[0]) {
			t.Errorf("%s: %+v", name, st)
		}
		// A card that failed its check is not unlocked, and gets no PIN.
		if tc.err != nil {
			if err := d.Unlock(secret(userPIN), secret(adminPIN)); !errors.Is(err, daycard.ErrOrder) || verifications(c) != 0 {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

// Two tries of a PIN are enough, for each of the two: the card is checked and unlocked.
func TestTwoTriesAreEnough(t *testing.T) {
	for name, tries := range map[string][]byte{
		"two tries of the user":  {2, 0, 3},
		"two tries of the Admin": {3, 0, 2},
		"two tries of each":      {2, 0, 2},
	} {
		c := newCard(openpgpcardtest.Options{})
		c.SetTries(tries[0], tries[1], tries[2])
		d, _, _ := open(t, c)
		if _, err := d.Check(1); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := d.Unlock(secret(userPIN), secret(adminPIN)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckSaysWhatTheSlotsHold(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated, Touch: openpgpcardtest.TouchFixed})
	c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Imported: true})
	w := c.Transport()
	s, err := openpgpapp.Open(w, 1, openpgpapp.Options{ReadOnly: true}) // the check needs no more
	must(t, err)
	d := daycard.New(s)
	defer func() { _ = d.Done() }()
	st, err := d.Check(1)
	must(t, err)
	sig, dec, aut := st.Slots[0], st.Slots[1], st.Slots[2]
	if sig.Origin != openpgpapp.KeyGenerated || sig.Fingerprint != oldFingerprint || !sig.Created.Equal(oldCreated) ||
		sig.Touch != openpgpapp.TouchFixed || !same(sig.Public, c.PublicKey(openpgpcardtest.Signature)) {
		t.Errorf("signature: %+v", sig)
	}
	// The fingerprint is not the one of this key, and that is a fact and no error.
	if !sig.FingerprintMismatch || dec.FingerprintMismatch || aut.FingerprintMismatch {
		t.Errorf("mismatches: %v, %v, %v", sig.FingerprintMismatch, dec.FingerprintMismatch, aut.FingerprintMismatch)
	}
	if dec.Origin != openpgpapp.KeyImported || !same(dec.Public, nil) {
		t.Errorf("decryption: %+v", dec)
	}
	if !aut.Empty() || !same(aut.Public, nil) {
		t.Errorf("authentication: %+v", aut)
	}
	if _, err := d.Check(1); err != nil {
		t.Errorf("a second check: %v", err)
	}
}

// A key of another kind is no fault. An Ed25519 key can be read, so it can be named and replaced.
func TestAnEd25519KeyIsReadAndReplaced(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	d, s, _ := ready(t, c)
	old, err := s.GenerateKey(openpgpapp.SlotSignature, openpgpapp.Ed25519, openpgpapp.GenerateOptions{})
	must(t, err)
	must(t, d.Done())
	d, _, _ = open(t, c)
	st, err := d.Check(1)
	must(t, err)
	if found := st.Slots[0]; found.Origin != openpgpapp.KeyGenerated || found.Public.Algorithm != openpgpapp.Ed25519 ||
		!bytes.Equal(found.Public.Bytes, old.Bytes) || found.FingerprintMismatch {
		t.Errorf("%+v", found)
	}
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	_, err = d.Bear(birth(openpgpapp.SlotSignature, &daycard.Replaced{Public: old}))
	must(t, err)
}

// An RSA key cannot be read, so nobody can say which key it is: Check gives no public key, and Bear refuses.
func TestAKeyThatCannotBeReadIsNotReplaced(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated})
	held := c.PublicKey(openpgpcardtest.Signature)
	d, _, w := open(t, c)
	w.alter = func(_, answer []byte) []byte { // the attributes of P-384 become those of RSA-2048
		return bytes.ReplaceAll(answer, []byte{0x13, 0x2B, 0x81, 0x04, 0x00, 0x22}, []byte{0x01, 0x08, 0x00, 0x00, 0x11, 0x00})
	}
	st, err := d.Check(1)
	must(t, err)
	if found := st.Slots[0]; found.Origin != openpgpapp.KeyGenerated || !same(found.Public, nil) || found.FingerprintMismatch {
		t.Errorf("%+v", found)
	}
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	_, err = d.Bear(birth(openpgpapp.SlotSignature, &daycard.Replaced{Fingerprint: oldFingerprint, Public: onCard(held)}))
	if stop := stopped(t, err); !errors.Is(err, daycard.ErrKeyUnreadable) || stop.Left != daycard.LeftUnchanged || changed(c) != 0 {
		t.Errorf("%v, %d writes", err, changed(c))
	}
	if !held.Equal(c.PublicKey(openpgpcardtest.Signature)) {
		t.Error("the key was destroyed")
	}
}

// A factory PIN is refused before the card gets either PIN, also when the card has it, and also when it is typed for
// the other one.
func TestAFactoryPINIsNeverSent(t *testing.T) {
	for name, tc := range map[string]struct {
		user, admin string
		held        bool // the card has the two PINs
	}{
		"user":               {openpgpcardtest.FactoryUserPIN, adminPIN, true},
		"Admin":              {userPIN, openpgpcardtest.FactoryAdminPIN, true},
		"both":               {openpgpcardtest.FactoryUserPIN, openpgpcardtest.FactoryAdminPIN, true},
		"Admin's as user's":  {openpgpcardtest.FactoryAdminPIN, adminPIN, false},
		"user's as Admin's":  {userPIN, openpgpcardtest.FactoryUserPIN, false},
		"both, in the wrong": {openpgpcardtest.FactoryAdminPIN, openpgpcardtest.FactoryUserPIN, false},
	} {
		o := openpgpcardtest.Options{}
		if tc.held {
			o.UserPIN, o.AdminPIN = tc.user, tc.admin
		}
		c := newCard(o)
		d, _, w := open(t, c)
		_, err := d.Check(1)
		must(t, err)
		n := w.n
		user, admin := secret(tc.user), secret(tc.admin)
		err = d.Unlock(user, admin)
		if !errors.Is(err, daycard.ErrFactoryPIN) || w.n != n {
			t.Errorf("%s: %v, %d commands", name, err, w.n-n)
		}
		if user.Len() != 0 || admin.Len() != 0 {
			t.Errorf("%s: a PIN was not wiped", name)
		}
		if strings.Contains(err.Error(), openpgpcardtest.FactoryUserPIN) {
			t.Errorf("%s: the text shows the PIN", name)
		}
		quiet(t, err)
	}
}

func TestAPINThatFailsEndsTheWork(t *testing.T) {
	for name, tc := range map[string]struct {
		user, admin string
		tries       []byte // set after the check, as by another reader
		err         error
		sent        int // the verifications
		left        [2]int
	}{
		"a wrong user PIN":           {user: "zq7xw5", admin: adminPIN, err: openpgpapp.ErrWrongPIN, sent: 1, left: [2]int{2, 3}},
		"a wrong Admin PIN":          {user: userPIN, admin: "vk3jhn9q", err: openpgpapp.ErrWrongPIN, sent: 2, left: [2]int{3, 2}},
		"a short user PIN":           {user: "zq7xw", admin: adminPIN, err: openpgpapp.ErrPINLength, left: [2]int{3, 3}},
		"no PIN":                     {err: openpgpapp.ErrPINLength, left: [2]int{3, 3}},
		"the last try of the user":   {user: userPIN, admin: adminPIN, tries: []byte{1, 0, 3}, err: openpgpapp.ErrLastTry, left: [2]int{1, 3}},
		"the last try of the Admin":  {user: userPIN, admin: adminPIN, tries: []byte{3, 0, 1}, err: openpgpapp.ErrLastTry, sent: 1, left: [2]int{3, 1}},
		"the user PIN is blocked":    {user: userPIN, admin: adminPIN, tries: []byte{0, 0, 3}, err: openpgpapp.ErrPINBlocked, left: [2]int{0, 3}},
		"the Admin PIN is exhausted": {user: userPIN, admin: adminPIN, tries: []byte{3, 0, 0}, err: openpgpapp.ErrPINBlocked, sent: 1, left: [2]int{3, 0}},
	} {
		c := newCard(openpgpcardtest.Options{})
		d, s, w := open(t, c)
		_, err := d.Check(1)
		must(t, err)
		if tc.tries != nil {
			c.SetTries(tc.tries[0], tc.tries[1], tc.tries[2])
		}
		user, admin := secret(tc.user), secret(tc.admin)
		err = d.Unlock(user, admin)
		if !errors.Is(err, tc.err) || verifications(c) != tc.sent || user.Len() != 0 || admin.Len() != 0 {
			t.Errorf("%s: %v, %d verifications", name, err, verifications(c))
		}
		quiet(t, err)
		if tries, err := s.PINTries(); err != nil || tries.User != tc.left[0] || tries.Admin != tc.left[1] {
			t.Errorf("%s: %+v, %v", name, tries, err)
		}
		// Nothing is tried again.
		n := w.n
		if err := d.Unlock(secret(userPIN), secret(adminPIN)); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("%s, again: %v", name, err)
		}
		if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("%s, a birth: %v", name, err)
		}
		if _, err := d.Check(1); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("%s, a check: %v", name, err)
		}
		if w.n != n || changed(c) != 0 {
			t.Errorf("%s: %d commands after the end", name, w.n-n)
		}
	}
}

// A reader that panics at any command of Unlock leaves no PIN in memory, and the card has ended.
func TestAPanicOfTheReaderWipesThePINs(t *testing.T) {
	panics := 0
	for at := 1; ; at++ {
		c := newCard(openpgpcardtest.Options{})
		d, _, w := open(t, c)
		_, err := d.Check(1)
		must(t, err)
		w.at = w.n + at
		w.fault = func([]byte) error { panic("test: the reader broke") }
		user, admin := secret(userPIN), secret(adminPIN)
		panicked := func() (yes bool) {
			defer func() { yes = recover() != nil }()
			must(t, d.Unlock(user, admin))
			return false
		}()
		if !panicked {
			break
		}
		panics++
		if user.Len() != 0 || admin.Len() != 0 {
			t.Errorf("command %d: %d and %d bytes are left of the PINs", at, user.Len(), admin.Len())
		}
		if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("command %d: %v", at, err)
		}
	}
	if panics < 2 {
		t.Errorf("%d panics, and there are two verifications", panics)
	}
}

func TestTheOrderOfTheCalls(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	d, _, w := open(t, c)
	if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, daycard.ErrOrder) {
		t.Error(err)
	}
	_, err := d.Check(1)
	must(t, err)
	n := w.n
	if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, daycard.ErrOrder) || w.n != n {
		t.Error(err)
	}
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	n = w.n
	if _, err := d.Check(1); !errors.Is(err, daycard.ErrOrder) || w.n != n {
		t.Error(err)
	}
	must(t, d.Done())
	if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, daycard.ErrEnded) || w.n != n {
		t.Error(err)
	}
	late := secret(userPIN)
	if err := d.Unlock(late, secret(adminPIN)); !errors.Is(err, daycard.ErrEnded) || late.Len() != 0 {
		t.Error(err)
	}
}

// stopped takes the error of a birth apart.
func stopped(t testing.TB, err error) *daycard.StopError {
	t.Helper()
	var stop *daycard.StopError
	if !errors.As(err, &stop) {
		t.Fatalf("not a StopError: %v", err)
	}
	if !strings.Contains(err.Error(), stop.Left.String()) || !strings.Contains(err.Error(), stop.Slot.String()) {
		t.Errorf("the text does not say what is left: %v", err)
	}
	quiet(t, err)
	return stop
}

func TestABirthThatIsRefusedBeforeTheCardIsWritten(t *testing.T) {
	another := newCard(openpgpcardtest.Options{})
	another.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{})
	stranger := onCard(another.PublicKey(openpgpcardtest.Authentication))
	type public = openpgpapp.PublicKey
	// names is a birth that replaces what the function says of the key in the slot.
	names := func(f func(held public) daycard.Replaced) func(*daycard.Birth, public) {
		return func(b *daycard.Birth, held public) { r := f(held); b.Replaces = &r }
	}
	plain := func(f func(*daycard.Birth)) func(*daycard.Birth, public) {
		return func(b *daycard.Birth, _ public) { f(b) }
	}
	old := &openpgpcardtest.Key{Fingerprint: oldFingerprint}
	for name, tc := range map[string]struct {
		change func(*daycard.Birth, public)
		key    *openpgpcardtest.Key
		touch  byte
		err    error
	}{
		"the decryption slot": {change: plain(func(b *daycard.Birth) { b.Slot = openpgpapp.SlotDecryption }), err: openpgpapp.ErrBadArgument},
		"no slot":             {change: plain(func(b *daycard.Birth) { b.Slot = 0 }), err: openpgpapp.ErrBadArgument},
		"no time":             {change: plain(func(b *daycard.Birth) { b.Created = time.Time{} }), err: openpgpapp.ErrBadArgument},
		"a time after 2106": {change: plain(func(b *daycard.Birth) { b.Created = time.Date(2107, 1, 1, 0, 0, 0, 0, time.UTC) }),
			err: openpgpapp.ErrBadArgument},
		"half a second":      {change: plain(func(b *daycard.Birth) { b.Created = created.Add(time.Second / 2) }), err: openpgpapp.ErrBadArgument},
		"no touch setting":   {change: plain(func(b *daycard.Birth) { b.Touch = 0 }), err: openpgpapp.ErrBadArgument},
		"a fixed touch":      {change: plain(func(b *daycard.Birth) { b.Touch = openpgpapp.TouchFixed }), err: openpgpapp.ErrBadArgument},
		"no journal":         {change: plain(func(b *daycard.Birth) { b.Born = nil }), err: openpgpapp.ErrBadArgument},
		"a key, and no name": {key: old, err: openpgpapp.ErrSlotOccupied},
		"a half-born key":    {key: &openpgpcardtest.Key{}, err: openpgpapp.ErrSlotOccupied},
		"another fingerprint": {key: old, err: openpgpapp.ErrSlotOccupied,
			change: names(func(held public) daycard.Replaced {
				return daycard.Replaced{Fingerprint: [20]byte{0x01}, Public: held}
			})},
		"a fingerprint of zeros": {key: old, err: openpgpapp.ErrSlotOccupied,
			change: names(func(held public) daycard.Replaced { return daycard.Replaced{Public: held} })},
		"the fingerprint only": {key: old, err: openpgpapp.ErrBadArgument,
			change: names(func(public) daycard.Replaced { return daycard.Replaced{Fingerprint: oldFingerprint} })},
		"both members": {key: old, err: openpgpapp.ErrBadArgument,
			change: names(func(held public) daycard.Replaced {
				return daycard.Replaced{Fingerprint: oldFingerprint, Public: held, DestroyKeyInNoJournal: &held}
			})},
		"an empty key in no journal": {key: old, err: openpgpapp.ErrBadArgument,
			change: names(func(public) daycard.Replaced {
				return daycard.Replaced{Fingerprint: oldFingerprint, DestroyKeyInNoJournal: &public{}}
			})},
		"another public key": {key: old, err: daycard.ErrOtherKey,
			change: names(func(public) daycard.Replaced {
				return daycard.Replaced{Fingerprint: oldFingerprint, Public: stranger}
			})},
		"another public key in no journal": {key: old, err: daycard.ErrOtherKey,
			change: names(func(public) daycard.Replaced {
				return daycard.Replaced{Fingerprint: oldFingerprint, DestroyKeyInNoJournal: &stranger}
			})},
		"the same bytes of another kind": {key: old, err: daycard.ErrOtherKey,
			change: names(func(held public) daycard.Replaced {
				held.Algorithm = openpgpapp.Ed25519
				return daycard.Replaced{Fingerprint: oldFingerprint, Public: held}
			})},
		"a key named for an empty slot": {err: daycard.ErrSlotEmpty,
			change: names(func(public) daycard.Replaced { return daycard.Replaced{Public: stranger} })},
		"a setting that is fixed": {key: &openpgpcardtest.Key{Fingerprint: oldFingerprint, Touch: openpgpcardtest.TouchFixed}, err: daycard.ErrTouchFixed,
			change: names(func(held public) daycard.Replaced {
				return daycard.Replaced{Fingerprint: oldFingerprint, Public: held}
			})},
		"an empty slot that is fixed": {touch: openpgpcardtest.TouchCachedFixed, err: daycard.ErrTouchFixed},
	} {
		c := newCard(openpgpcardtest.Options{})
		if tc.key != nil {
			c.SetKey(openpgpcardtest.Authentication, *tc.key)
		} else {
			c.SetTouch(openpgpcardtest.Authentication, tc.touch)
		}
		held := c.PublicKey(openpgpcardtest.Authentication)
		d, _, w := ready(t, c)
		b := birth(openpgpapp.SlotAuthentication, nil)
		told := false
		b.Born = func(*ecdsa.PublicKey, [20]byte) error { told = true; return nil }
		if tc.change != nil {
			tc.change(&b, onCard(held))
		}
		_, err := d.Bear(b)
		if !errors.Is(err, tc.err) || changed(c) != 0 || told {
			t.Errorf("%s: %v, %d writes, told %v", name, err, changed(c), told)
		}
		if stop := stopped(t, err); stop.Left != daycard.LeftUnchanged {
			t.Errorf("%s: %s", name, stop.Left)
		}
		if now := c.PublicKey(openpgpcardtest.Authentication); (held == nil) != (now == nil) || (held != nil && !held.Equal(now)) {
			t.Errorf("%s: the slot holds another key", name)
		}
		n := w.n
		if _, err := d.Bear(birth(openpgpapp.SlotSignature, nil)); !errors.Is(err, daycard.ErrEnded) || w.n != n {
			t.Errorf("%s, the next birth: %v", name, err)
		}
	}
}

// A journal that does not take the key stops the work with nothing more written.
func TestAJournalThatFails(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	d, s, w := ready(t, c)
	full := errors.New("the disk is full")
	b := birth(openpgpapp.SlotSignature, nil)
	n := 0
	b.Born = func(*ecdsa.PublicKey, [20]byte) error { n = w.n; return full }
	_, err := d.Bear(b)
	if stop := stopped(t, err); !errors.Is(err, full) || stop.Left != daycard.LeftUnfinished || w.n != n {
		t.Errorf("%v, %d commands after it", err, w.n-n)
	}
	keys, err := s.KeySlots()
	must(t, err)
	if keys[0].Origin != openpgpapp.KeyGenerated || keys[0].HasFingerprint() {
		t.Errorf("%+v", keys[0])
	}
}

// After a birth that was not finished, the new key stands under the fingerprint of the old one. A second run that still
// means the old key does not destroy the new one.
func TestANewKeyUnderTheOldFingerprintIsNotDestroyed(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated})
	old := daycard.Replaced{Fingerprint: oldFingerprint, Public: onCard(c.PublicKey(openpgpcardtest.Signature))}
	d, _, _ := ready(t, c)
	b := birth(openpgpapp.SlotSignature, &old)
	var journalled *ecdsa.PublicKey
	b.Born = func(public *ecdsa.PublicKey, _ [20]byte) error { journalled = public; return errCut }
	_, err := d.Bear(b)
	_ = stopped(t, err)
	must(t, d.Done())

	d, _, _ = open(t, c)
	st, err := d.Check(1)
	must(t, err)
	if found := st.Slots[0]; found.Fingerprint != oldFingerprint || !same(found.Public, journalled) || !found.FingerprintMismatch {
		t.Fatalf("the slot is not the one that this test is about: %+v", found)
	}
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	writes := changed(c)
	_, err = d.Bear(birth(openpgpapp.SlotSignature, &old))
	if stop := stopped(t, err); !errors.Is(err, daycard.ErrOtherKey) || stop.Left != daycard.LeftUnchanged || changed(c) != writes {
		t.Errorf("%v, %d writes", err, changed(c)-writes)
	}
	if !journalled.Equal(c.PublicKey(openpgpcardtest.Signature)) {
		t.Fatal("the new key was destroyed")
	}
	_ = d.Done()

	// Named by its own public key, it is replaced.
	d, _, _ = ready(t, c)
	key, err := d.Bear(birth(openpgpapp.SlotSignature, &daycard.Replaced{Fingerprint: oldFingerprint, Public: onCard(journalled)}))
	must(t, err)
	if key.Public.Equal(journalled) {
		t.Error("the key was not replaced")
	}
}

// swapped shows, after the birth, a slot with a fingerprint that is neither none nor the one from before, or with a
// key that was loaded, or it does so only at the write of the fingerprint.
type swapped struct {
	*openpgpapp.Session
	born, imported, late bool
}

func (s *swapped) GenerateKey(slot openpgpapp.Slot, a openpgpapp.Algorithm, o openpgpapp.GenerateOptions) (openpgpapp.PublicKey, error) {
	s.born = true
	return s.Session.GenerateKey(slot, a, o)
}

func (s *swapped) KeySlots() ([3]openpgpapp.KeySlot, error) {
	keys, err := s.Session.KeySlots()
	switch {
	case !s.born || s.late:
	case s.imported:
		keys[0].Origin = openpgpapp.KeyImported
	default:
		keys[0].Fingerprint = [20]byte{0xEE}
	}
	return keys, err
}

func (s *swapped) WriteKeyMetadata(slot openpgpapp.Slot, fingerprint [20]byte, at time.Time, o openpgpapp.MetadataOptions) error {
	if s.late {
		return openpgpapp.ErrOtherFingerprint
	}
	return s.Session.WriteKeyMetadata(slot, fingerprint, at, o)
}

func TestAnotherKeyAfterTheBirthIsNotRenamed(t *testing.T) {
	for name, tc := range map[string]struct {
		session swapped
		point   bool // the slot gives another public key when it is read again
		err     error
	}{
		"another public key":              {point: true, session: swapped{late: true}, err: daycard.ErrNotTheNewKey},
		"another fingerprint":             {err: daycard.ErrNotTheNewKey},
		"a key that was loaded":           {session: swapped{imported: true}, err: daycard.ErrNotTheNewKey},
		"another fingerprint at the last": {session: swapped{late: true}, err: openpgpapp.ErrOtherFingerprint},
	} {
		c := newCard(openpgpcardtest.Options{})
		w := &wire{Transport: c.Transport()}
		s, err := openpgpapp.Open(w, 1, openpgpapp.Options{})
		must(t, err)
		w.alter = func(command, answer []byte) []byte {
			if tc.point && bytes.HasPrefix(command, []byte{0x00, 0x47, 0x81}) {
				answer[len(answer)-3] ^= 1
			}
			return answer
		}
		session := tc.session
		session.Session = s
		d := daycard.New(&session)
		_, err = d.Check(1)
		must(t, err)
		must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
		b, told := birth(openpgpapp.SlotSignature, nil), 0
		b.Born = func(*ecdsa.PublicKey, [20]byte) error { told++; return nil }
		_, err = d.Bear(b)
		if stop := stopped(t, err); !errors.Is(err, tc.err) || stop.Left != daycard.LeftAnotherKey || told != 1 {
			t.Errorf("%s: %v, told %d times", name, err, told)
		}
		if n := changed(c); n != 2 { // the attributes and the generation
			t.Errorf("%s: %d writes", name, n)
		}
		_ = d.Done()
	}
}

// Whatever fits the signer of the packets fits here.
var _ interface {
	Sign(digest []byte) ([]byte, error)
} = (*daycard.Signer)(nil)

var aDigest = sha512.Sum384([]byte("a message"))

// signer is an unlocked card with a new key in a slot, and the signer of that key.
func signer(t testing.TB, slot openpgpapp.Slot) (*openpgpcardtest.Card, *daycard.Card, *wire, *daycard.Signer, daycard.Key) {
	t.Helper()
	c := newCard(openpgpcardtest.Options{Touch: touches})
	d, _, w := ready(t, c)
	key, err := d.Bear(birth(slot, nil))
	must(t, err)
	sign, err := d.Signer(key)
	must(t, err)
	return c, d, w, sign, key
}

func TestOnlyAKeyThatWasBornHereSigns(t *testing.T) {
	c, d, w, _, key := signer(t, openpgpapp.SlotSignature)
	_, _, _, _, foreign := signer(t, openpgpapp.SlotSignature)
	n := w.n
	for name, k := range map[string]daycard.Key{
		"none":                     {},
		"no public key":            {Slot: openpgpapp.SlotSignature},
		"the key of another card":  foreign,
		"another slot":             {Slot: openpgpapp.SlotAuthentication, Public: key.Public},
		"the decryption slot":      {Slot: openpgpapp.SlotDecryption, Public: key.Public},
		"a slot that is not there": {Slot: 9, Public: key.Public},
	} {
		if s, err := d.Signer(k); !errors.Is(err, daycard.ErrNotBornHere) || s != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if w.n != n {
		t.Errorf("%d commands", w.n-n)
	}
	if _, err := d.Signer(key); err != nil {
		t.Errorf("a refusal ended the card: %v", err)
	}
	must(t, d.Done())

	// A key that an earlier work made is not used in a later one.
	d, _, _ = open(t, c)
	if _, err := d.Signer(key); !errors.Is(err, daycard.ErrOrder) {
		t.Error(err)
	}
	_, err := d.Check(1)
	must(t, err)
	must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
	if _, err := d.Signer(key); !errors.Is(err, daycard.ErrNotBornHere) {
		t.Error(err)
	}
	must(t, d.Done())
	if _, err := d.Signer(key); !errors.Is(err, daycard.ErrEnded) {
		t.Error(err)
	}
}

// Every failure of a signature returns no signature and ends the card, and a PIN that is refused is sent once.
func TestASignatureThatFailsEndsTheCard(t *testing.T) {
	for _, slot := range bothSlots {
		for name, tc := range map[string]struct {
			digest []byte
			before func(*testing.T, *openpgpcardtest.Card, *daycard.Card, *wire, daycard.Key)
			err    error
			pins   int // the verifications
			tries  int // of the user PIN, after it
		}{
			"no digest":      {err: openpgpapp.ErrBadArgument, tries: 3},
			"a short digest": {digest: aDigest[:47], err: openpgpapp.ErrBadArgument, tries: 3},
			"a long digest":  {digest: append(aDigest[:], 0), err: openpgpapp.ErrBadArgument, tries: 3},
			"another PIN now": {digest: aDigest[:], err: openpgpapp.ErrWrongPIN, pins: 1, tries: 2,
				before: func(_ *testing.T, c *openpgpcardtest.Card, _ *daycard.Card, _ *wire, _ daycard.Key) {
					c.Exchange(append([]byte{0x00, 0x24, 0x00, 0x81, byte(len(userPIN) + 6)}, userPIN+"mm4nn5"...))
				}},
			"the last try": {digest: aDigest[:], err: openpgpapp.ErrLastTry, tries: 1,
				before: func(_ *testing.T, c *openpgpcardtest.Card, _ *daycard.Card, _ *wire, _ daycard.Key) {
					c.SetTries(1, 0, 3)
				}},
			"a signature that is not of the key": {digest: aDigest[:], err: daycard.ErrBadSignature, pins: 1, tries: 3,
				before: func(_ *testing.T, _ *openpgpcardtest.Card, _ *daycard.Card, w *wire, _ daycard.Key) {
					w.alter = func(command, answer []byte) []byte {
						if command[1] == 0x2A || command[1] == 0x88 {
							answer[len(answer)-3] ^= 1
						}
						return answer
					}
				}},
			"a key that was replaced since": {digest: aDigest[:], err: daycard.ErrNotBornHere, pins: 1, tries: 3,
				before: func(t *testing.T, _ *openpgpcardtest.Card, d *daycard.Card, _ *wire, key daycard.Key) {
					_, err := d.Bear(birth(key.Slot, &daycard.Replaced{Fingerprint: key.Fingerprint, Public: onCard(key.Public)}))
					must(t, err)
				}},
		} {
			name = slot.String() + ", " + name
			c, d, w, sign, key := signer(t, slot)
			pins := verifications(c)
			if tc.before != nil {
				tc.before(t, c, d, w, key)
			}
			signature, err := sign.Sign(tc.digest)
			if !errors.Is(err, tc.err) || signature != nil || verifications(c)-pins != tc.pins {
				t.Errorf("%s: %v, %d bytes, %d verifications", name, err, len(signature), verifications(c)-pins)
			}
			quiet(t, err, sign, *sign)
			n := w.n
			if _, err := sign.Sign(aDigest[:]); !errors.Is(err, daycard.ErrEnded) || w.n != n {
				t.Errorf("%s, again: %v, %d commands", name, err, w.n-n)
			}
			if _, err := d.Bear(birth(slot, nil)); !errors.Is(err, daycard.ErrEnded) || w.n != n {
				t.Errorf("%s, a birth after it: %v", name, err)
			}
			_ = d.Done()
			_, s, _ := open(t, c)
			if tries, err := s.PINTries(); err != nil || tries.User != tc.tries {
				t.Errorf("%s: %+v, %v", name, tries, err)
			}
		}
	}
}

// A missed touch is a refusal after the PIN, with either word. A wrong PIN is not one, and neither is a 6982 to a
// read before the signing command.
func TestAMissedTouchIsARefusalAfterThePIN(t *testing.T) {
	for _, slot := range bothSlots {
		for name, tc := range map[string]struct {
			before   func(*openpgpcardtest.Card, *wire)
			missed   bool
			security bool // a missed touch answers 6982
			refused  bool
			status   uint16
		}{
			"nobody touches, 6600": {missed: true, refused: true, status: 0x6600},
			"nobody touches, 6982": {missed: true, security: true, refused: true, status: 0x6982},
			"another PIN now": {status: 0x6982, before: func(c *openpgpcardtest.Card, _ *wire) {
				c.Exchange(append([]byte{0x00, 0x24, 0x00, 0x81, byte(len(userPIN) + 6)}, userPIN+"mm4nn5"...))
			}},
			"a read that is refused": {status: 0x6982, before: func(_ *openpgpcardtest.Card, w *wire) {
				signing := false
				w.alter = func(command, answer []byte) []byte {
					signing = signing || command[1] == 0x20
					if signing && command[1] == 0xCA {
						return []byte{0x69, 0x82}
					}
					return answer
				}
			}},
		} {
			missed := false
			c := newCard(openpgpcardtest.Options{
				Touch:                 func() (time.Duration, bool) { return time.Second, !missed },
				MissedTouchAsSecurity: tc.security,
			})
			d, _, w := ready(t, c)
			key, err := d.Bear(birth(slot, nil))
			must(t, err)
			sign, err := d.Signer(key)
			must(t, err)
			missed = tc.missed
			if tc.before != nil {
				tc.before(c, w)
			}
			signature, err := sign.Sign(aDigest[:])
			if err == nil || signature != nil || errors.Is(err, daycard.ErrRefusedAfterPIN) != tc.refused {
				t.Errorf("%s, %s: %v, %d bytes", slot, name, err, len(signature))
			}
			var status *openpgpapp.StatusError
			if !errors.As(err, &status) || status.SW != tc.status {
				t.Errorf("%s, %s: the status is lost: %v", slot, name, err)
			}
		}
	}
}

// run is a whole work with one card that may be stopped: two births, each with its signatures. It returns the keys
// that the journal was told of, the number of births that ended well, and the first error.
func run(d *daycard.Card, births ...daycard.Birth) (journal []*ecdsa.PublicKey, whole int, err error) {
	if _, err := d.Check(1); err != nil {
		return nil, 0, err
	}
	if err := d.Unlock(secret(userPIN), secret(adminPIN)); err != nil {
		return nil, 0, err
	}
	for _, b := range births {
		b.Born = func(public *ecdsa.PublicKey, _ [20]byte) error {
			journal = append(journal, public)
			return nil
		}
		key, err := d.Bear(b)
		if err != nil {
			return journal, whole, err
		}
		whole++
		sign, err := d.Signer(key)
		if err != nil {
			return journal, whole, err
		}
		for range 2 {
			if _, err := sign.Sign(aDigest[:]); err != nil {
				return journal, whole, err
			}
		}
	}
	return journal, whole, nil
}

var bothSlots = [2]openpgpapp.Slot{openpgpapp.SlotSignature, openpgpapp.SlotAuthentication}

// start is a card for a run, the two births, and the key that each slot holds before it: none, or an old one that the
// births replace.
func start(replaced bool) (c *openpgpcardtest.Card, births [2]daycard.Birth, held [2]*ecdsa.PublicKey) {
	c = newCard(openpgpcardtest.Options{Touch: touches})
	for i, slot := range bothSlots {
		births[i] = birth(slot, nil)
		if replaced {
			c.SetKey(openpgpcardtest.Slot(slot), openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated})
			held[i] = c.PublicKey(openpgpcardtest.Slot(slot))
			births[i].Replaces = &daycard.Replaced{Fingerprint: oldFingerprint, Public: onCard(held[i])}
		}
	}
	return c, births, held
}

// same compares what the card gives with a P-384 key, or with nothing for nil.
func same(a openpgpapp.PublicKey, b *ecdsa.PublicKey) bool {
	want := onCard(b)
	return a.Algorithm == want.Algorithm && bytes.Equal(a.Bytes, want.Bytes)
}

// The work is stopped at every command, once with the command lost and once with only its answer lost, on a card with
// empty slots and on one whose keys are replaced. The error says what the slot holds, a second run finds that, and it
// makes a key there only when the caller names the key that the slot holds.
func TestAStopAtEveryCommand(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		c, births, _ := start(replaced)
		d, _, w := open(t, c)
		_, _, err := run(d, births[:]...)
		must(t, err)
		commands := w.n
		seen, signing, unjournalled, disguised := map[daycard.Left]int{}, 0, 0, 0
		for i := range 2 * commands {
			at, delivered := i/2+1, i%2 == 1
			name := fmt.Sprintf("replaced %v, command %d, delivered %v", replaced, at, delivered)
			c, births, held := start(replaced)
			d, _, w := open(t, c)
			w.at, w.delivered = at, delivered
			// A transport that puts the command into its error, which none may do.
			w.fault = func(command []byte) error { return fmt.Errorf("%w: %s %x", errCut, command, command) }
			journal, whole, err := run(d, births[:]...)
			if !errors.Is(err, errCut) || !errors.Is(err, openpgpapp.ErrSessionDead) {
				t.Fatalf("%s: %v", name, err)
			}
			quiet(t, err)
			if _, err := d.Bear(births[1]); err == nil || w.n != at {
				t.Fatalf("%s: the work went on: %v", name, err)
			}
			_ = d.Done()

			// What is known of each slot: a birth that ended well left a whole key, and a birth that stopped says it in
			// its error. Without a StopError the work stopped before the first birth or at a signature.
			left := [2]daycard.Left{daycard.LeftUnchanged, daycard.LeftUnchanged}
			for i := range whole {
				left[i] = daycard.LeftUnattested
			}
			at0 := max(whole-1, 0) // the slot that the work stopped at
			var stop *daycard.StopError
			if errors.As(err, &stop) {
				if at0 = whole; stop.Slot != bothSlots[at0] {
					t.Fatalf("%s: the error names the %s slot", name, stop.Slot)
				}
				left[at0] = stop.Left
				_ = stopped(t, err)
				seen[stop.Left]++
			} else if whole > 0 {
				signing++
			}

			// What a second run finds.
			d, _, _ = open(t, c)
			st, err := d.Check(1)
			if err != nil {
				t.Fatalf("%s, the second run: %v", name, err)
			}
			for i, slot := range bothSlots {
				found := st.Slots[slot-1]
				if !same(found.Public, c.PublicKey(openpgpcardtest.Slot(slot))) {
					t.Errorf("%s: the check does not find the key of the %s slot", name, slot)
				}
				told := len(journal) > i
				switch left[i] {
				case daycard.LeftUnchanged:
					if told || !same(found.Public, held[i]) {
						t.Errorf("%s: the %s slot changed", name, slot)
					}
				case daycard.LeftUnsure:
					if told {
						t.Errorf("%s: the %s key is in the journal and the error does not say so", name, slot)
					}
					if !same(found.Public, nil) && !same(found.Public, held[i]) {
						unjournalled++
					}
				default:
					if !told || !same(found.Public, journal[i]) {
						t.Errorf("%s: the %s slot does not hold the key of the journal", name, slot)
						continue
					}
					own := found.Fingerprint == fingerprintOf(journal[i]) && found.Created.Equal(created)
					if own == found.FingerprintMismatch {
						t.Errorf("%s: the %s slot: %+v", name, slot, found)
					}
					if found.Fingerprint == oldFingerprint {
						disguised++
					}
					if left[i] == daycard.LeftUnattested && (!own || found.Touch != openpgpapp.TouchOn) {
						t.Errorf("%s: the %s key is not whole: %+v", name, slot, found)
					}
				}
			}

			// A key is made there again only over the key that is named. The name comes from the journal, or from the
			// bundle for the old key, and a key that is in neither has a member of its own.
			slot := bothSlots[at0]
			found := st.Slots[slot-1]
			if found.Origin != openpgpapp.KeyAbsent {
				must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
				if _, err := d.Bear(birth(slot, nil)); !errors.Is(err, openpgpapp.ErrSlotOccupied) {
					t.Fatalf("%s, nothing named: %v", name, err)
				}
				_ = d.Done()
				isOld := held[at0] != nil && same(found.Public, held[at0])
				if held[at0] != nil && !isOld { // the caller still means the old key, whatever the slot shows
					d, _, _ = ready(t, c)
					writes := changed(c)
					_, err := d.Bear(birth(slot, &daycard.Replaced{Fingerprint: found.Fingerprint, Public: onCard(held[at0])}))
					if !errors.Is(err, daycard.ErrOtherKey) || changed(c) != writes || !same(found.Public, c.PublicKey(openpgpcardtest.Slot(slot))) {
						t.Fatalf("%s, the old key named: %v", name, err)
					}
					_ = d.Done()
				}
				named := daycard.Replaced{Fingerprint: found.Fingerprint}
				switch {
				case isOld:
					named.Public = onCard(held[at0])
				case len(journal) > at0:
					named.Public = onCard(journal[at0])
				default:
					named.DestroyKeyInNoJournal = &found.Public
				}
				d, _, _ = ready(t, c)
				key, err := d.Bear(birth(slot, &named))
				if err != nil || same(found.Public, key.Public) {
					t.Fatalf("%s, named: %v", name, err)
				}
			} else {
				must(t, d.Unlock(secret(userPIN), secret(adminPIN)))
				if _, err := d.Bear(birth(slot, nil)); err != nil {
					t.Fatalf("%s, an empty slot: %v", name, err)
				}
			}
			_ = d.Done()
			if c.OffList() != 0 {
				t.Fatalf("%s: %d commands off the list", name, c.OffList())
			}
		}
		t.Logf("replaced %v: %d commands; stops %v; %d at a signature; %d keys in no journal; %d keys under the old fingerprint",
			replaced, commands, seen, signing, unjournalled, disguised)
		for _, l := range []daycard.Left{daycard.LeftUnsure, daycard.LeftUnchanged, daycard.LeftUnfinished, daycard.LeftUnattested} {
			if seen[l] == 0 {
				t.Errorf("no stop left the state %q", l)
			}
		}
		// A key is in no journal only when the answer to its own generation was lost: once for each slot.
		if unjournalled != len(bothSlots) || (disguised > 0) != replaced || signing == 0 {
			t.Errorf("%d keys in no journal, %d under the old fingerprint, %d stops at a signature", unjournalled, disguised, signing)
		}
	}
}
