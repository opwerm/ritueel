//go:build realcard

package usbreader_test

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// loadedFingerprint is the same for the key that the trial loads. That key is known by its public key, which is the same on
// every card, and not by this.
var loadedFingerprint = [20]byte([]byte("ritueel-test-dec-002"))

// The first trial of the reset on a real card, up to the point where both PINs are blocked. It never switches the GPG part
// off or on: no step of this file sends TERMINATE DF or ACTIVATE FILE. A person runs it by hand, one step at a time and in
// this order, on a spare test card with nothing of value on it, and stops at the first surprise:
//
//	RITUEEL_TEST_CARD_PORT=<port> RITUEEL_TEST_CARD_SERIAL=<serial> RITUEEL_TEST_CARD_RESET_STEP=<step> \
//	  go test -tags realcard -count=1 -v -timeout 15m -run TestRealCardResetTrial ./internal/smartcard/usbreader
//
//	step                                                         what it costs
//	1    read the card once and show what decides a reset        nothing
//	key  load a test key into the decryption place               the test key that is there
//	2    read it twice, and again after it was taken out         nothing
//	3    one wrong try of the Admin PIN, then the right PIN      nothing that the right PIN does not give back
//	4    the same for the user PIN                               the same
//	5    block the Admin PIN, and sign with the user PIN         the Admin PIN, until the GPG part is emptied
//	6    take the card out, and read it                          nothing
//	7    block the user PIN, take the card out, and read it      the use of every GPG key on the card
//
// The steps key, 3, 4, 5 and 7 send something, and need RITUEEL_TEST_CARD_ALLOW_WRITES=yes. Steps 5 and 7 cannot be undone,
// and they need the serial number a second time, in RITUEEL_TEST_CARD_GIVE_UP_GPG. After step 5 only a reset of the GPG part
// helps the card. Step 5 makes two signatures, one before the block and one after it, so the signature counter of the card
// goes up by two.
//
// The card has its factory PINs, and the keys that TestWritingRealCard left. Before a step sends anything it looks at all
// three places (trialReady): a place with a key that is not of these tests stops it. So an RSA key of another program can be
// on the card for the steps 1, 2 and 6 only. The key that the step key loads is not made on the card, because a reset has to
// read the public half of such a key too. The output shows no serial number, no fingerprint and no key.
//
// What to do after a stop, when the reason is understood. The output says how many tries are left.
//
//	1, 2, 6  nothing was sent that changes the card: run the step again.
//	key      run it again. It loads the same key, over the one that is there or into the empty place.
//	3, 4     with two or three tries left, run it again: it begins with the right PIN, which gives all of them back. With
//	         one try left it does not begin, because a mistake would block the PIN: give the right PIN once in another
//	         program, such as gpg --card-edit. For the Admin PIN, going on with step 5 is the other way.
//	5        run it again: it goes on from the tries that are left. To go back instead, run step 3 while two are left. With no
//	         try left nothing goes back, and a run only makes its last checks. A run that goes on makes one signature.
//	7        run it again: it goes on from the tries that are left. To go back instead, run step 4 while two are left.
func TestRealCardResetTrial(t *testing.T) {
	c := usbreader.Choice{Port: os.Getenv("RITUEEL_TEST_CARD_PORT"), Serial: os.Getenv("RITUEEL_TEST_CARD_SERIAL")}
	if c.Port == "" || c.Serial == "" {
		t.Fatal("RITUEEL_TEST_CARD_PORT and RITUEEL_TEST_CARD_SERIAL name the test card: both are required")
	}
	step := os.Getenv("RITUEEL_TEST_CARD_RESET_STEP")
	if slices.Contains([]string{"key", "3", "4", "5", "7"}, step) && os.Getenv("RITUEEL_TEST_CARD_ALLOW_WRITES") != "yes" {
		t.Fatal("RITUEEL_TEST_CARD_ALLOW_WRITES=yes is required: this step writes a key, or spends tries of a PIN")
	}
	if (step == "5" || step == "7") && os.Getenv("RITUEEL_TEST_CARD_GIVE_UP_GPG") != c.Serial {
		t.Fatal("RITUEEL_TEST_CARD_GIVE_UP_GPG must hold the serial number again: this step cannot be undone")
	}
	switch step {
	case "1":
		info, p := trialLook(t, c)
		showTrial(t, info, p)
		if err := daycard.JudgeReset(info, p); err != nil {
			t.Errorf("this card would be refused: %v", err)
		}
	case "key":
		trialLoad(t, c)
	case "2":
		trialTwice(t, c)
	case "3":
		trialOneTry(t, c, step, openpgpapp.PINAdmin)
	case "4":
		trialOneTry(t, c, step, openpgpapp.PINSignature)
	case "5":
		trialBlockAdmin(t, c)
	case "6":
		trialReplug(t, c)
		_, p := trialLook(t, c)
		trialState(t, p, daycard.PartAdminBlocked)
	case "7":
		trialBlockUser(t, c)
	default:
		t.Fatal("RITUEEL_TEST_CARD_RESET_STEP names one step, 1 to 7 or key: nothing was opened")
	}
}

// trialOpen opens the card for a reset. The work of package daycard is used for its reading alone: no step calls Empty.
func trialOpen(t *testing.T, c usbreader.Choice) (mgmtapp.Info, *openpgpapp.ResetSession, *daycard.Reset) {
	t.Helper()
	info, s, err := usbreader.OpenForReset(c, openpgpapp.Options{})
	if err != nil {
		t.Fatalf("the card was not opened: %v", err)
	}
	r := daycard.NewReset(s, info)
	t.Cleanup(func() { _ = r.Done() }) // after a failure; a step that goes on closes the work itself
	return info, s, r
}

// trialLook reads the GPG part as a reset would show it, and gives the card back.
func trialLook(t *testing.T, c usbreader.Choice) (mgmtapp.Info, daycard.Part) {
	t.Helper()
	info, _, r := trialOpen(t, c)
	p, err := r.Look()
	if err != nil {
		shown := info
		shown.Serial = 0
		t.Fatalf("the GPG part cannot be read: %v; the card says %+v", err, shown)
	}
	if err := r.Done(); err != nil {
		t.Fatal(err)
	}
	return info, p
}

// showTrial prints what a reset decides by, without what names the card or a key.
func showTrial(t *testing.T, info mgmtapp.Info, p daycard.Part) {
	t.Helper()
	info.Serial = 0
	t.Logf("device information: %+v", info)
	t.Logf("both applications name the firmware %s; switched off: %v; it can be switched off and on: %v", p.Firmware, p.Off, p.Renewable)
	t.Logf("tries: %+v; certificate of the factory: %d bytes", p.Tries, len(p.FactoryCertificate))
	for _, k := range p.Keys {
		t.Logf("%s place: %s, attributes %X, fingerprint written: %v, time written: %v, compared by its public key: %v, kind known: %v",
			k.Slot, k.Origin, k.Attributes, k.HasFingerprint(), !k.Created.IsZero(), k.Digest != [32]byte{}, len(k.Public.Bytes) != 0)
	}
	t.Logf("in words: %s", p.Words())
}

func trialState(t *testing.T, p daycard.Part, want daycard.PartState) {
	t.Helper()
	t.Logf("tries: %+v; in words: %s", p.Tries, p.Words())
	if p.State() != want {
		t.Fatalf("the part is %q, and it has to be %q: stop here", p.State(), want)
	}
}

// trialReplug waits until the card was taken out and put back. It looks at the list of the USB ports only, which opens
// nothing.
func trialReplug(t *testing.T, c usbreader.Choice) {
	t.Helper()
	there := func() bool {
		ports, err := usbreader.List()
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ports, c.Port)
	}
	wait := func(want bool) {
		for range 240 { // two minutes
			if there() == want {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal("nothing happened in two minutes: stop here")
	}
	wait(true)
	t.Log("TAKE THE CARD OUT NOW")
	wait(false)
	t.Log("PUT THE CARD BACK INTO THE SAME PORT")
	wait(true)
	time.Sleep(2 * time.Second) // the card starts, and the system gives the right to open it
}

// The step key: an imported key in the decryption place.
func trialLoad(t *testing.T, c usbreader.Choice) {
	trialIsTestCard(t, c, "key")
	trialFactoryPIN(t, c, openpgpapp.PINAdmin, func(s *openpgpapp.Session) {
		const place = 1 // of testSlots
		touch, err := s.TouchSettings()
		if err != nil || touch[place] != openpgpapp.TouchOff {
			t.Fatalf("nothing was written: the touch setting of the decryption place is %v, and it has to be off (%v)", touch[place], err)
		}
		private := loadedKey()
		secret := apdu.NewSecret(private[:])
		defer secret.Wipe()
		public, err := s.LoadDecryptionKey(secret, openpgpapp.LoadOptions{Overwrite: occupied(t, s)[place]})
		if err != nil {
			t.Fatalf("the card did not take the key: %v", err)
		}
		keys, err := s.KeySlots()
		if err != nil {
			t.Fatal(err)
		}
		o := openpgpapp.MetadataOptions{Replaces: keys[place].Fingerprint}
		if err := s.WriteKeyMetadata(openpgpapp.SlotDecryption, loadedFingerprint, testCreated, o); err != nil {
			t.Fatal(err)
		}
		userPIN := apdu.NewSecret([]byte("123456"))
		defer userPIN.Wipe()
		if err := s.VerifyPIN(openpgpapp.PINUser, userPIN, openpgpapp.PINOptions{}); err != nil {
			t.Fatalf("the factory PIN is required: %v", err)
		}
		checkECDH(t, s, openpgpapp.X25519, public.Bytes)
	})
	info, p := trialLook(t, c)
	showTrial(t, info, p)
	if p.Keys[1].Origin != openpgpapp.KeyImported || !isLoadedKey(p.Keys[1].Public) {
		t.Fatal("stop here: the decryption place does not show the imported key")
	}
}

// Step 2. Two readings that differ would make every reset stop with [daycard.ErrPartChanged].
func trialTwice(t *testing.T, c usbreader.Choice) {
	_, _, r := trialOpen(t, c)
	first, err := r.Look()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(first.Keys[:], func(k daycard.PartKey) bool { return k.Origin == openpgpapp.KeyImported }) {
		t.Fatal("no place holds an imported key, and this step has to read one: run the step key first")
	}
	second, err := r.Look()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Done(); err != nil {
		t.Fatal(err)
	}
	_, third := trialLook(t, c)
	trialReplug(t, c)
	_, fourth := trialLook(t, c)
	for name, p := range map[string]daycard.Part{"in one session": second, "in a second session": third, "after it was taken out": fourth} {
		if !reflect.DeepEqual(first, p) {
			t.Errorf("read again %s, the part is not the same", name)
		}
	}
}

// trialIsTestCard holds the card to what a step that sends something needs, with reads alone: no refusal of a reset, no key
// that is not of these tests in any place, and counters from which the step begins or goes on. It returns the reading.
func trialIsTestCard(t *testing.T, c usbreader.Choice, step string) daycard.Part {
	t.Helper()
	info, p := trialLook(t, c)
	if err := errors.Join(daycard.JudgeReset(info, p), trialReady(step, p)); err != nil {
		t.Fatalf("nothing was sent: %v", err)
	}
	t.Logf("the step begins with the tries %+v", p.Tries)
	return p
}

// trialFactoryPIN verifies a factory PIN in a session of the usual kind, which gives the PIN all of its tries back, and does
// then what the caller wants in that session.
func trialFactoryPIN(t *testing.T, c usbreader.Choice, ref openpgpapp.PINRef, then func(*openpgpapp.Session)) {
	t.Helper()
	text := "123456"
	if ref == openpgpapp.PINAdmin {
		text = "12345678"
	}
	pin := apdu.NewSecret([]byte(text))
	defer pin.Wipe()
	s, err := usbreader.Open(c, openpgpapp.Options{})
	if err != nil {
		t.Fatalf("the card was not opened: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := s.VerifyPIN(ref, pin, openpgpapp.PINOptions{}); err != nil {
		t.Fatalf("the factory PIN is required: %v", err)
	}
	if then != nil {
		then(s)
	}
}

// trialSpend spends one try, shows the word of the card and the time, and holds the card to this: the counter of the one PIN
// is now at left, and no other counter moved.
func trialSpend(t *testing.T, s *openpgpapp.ResetSession, ref openpgpapp.PINRef, left int) {
	t.Helper()
	want, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	if ref == openpgpapp.PINAdmin {
		want.Admin = left
	} else {
		want.User = left
	}
	start := time.Now()
	spent := s.SpendTry(ref)
	took := time.Since(start).Round(time.Millisecond)
	after, err := s.PINTries()
	t.Logf("a wrong value for the %s: the card answers %04X after %s, and the tries are %+v", ref, s.TryAnswer(), took, after)
	if errors.Join(spent, err) != nil {
		t.Fatalf("stop here: %v", errors.Join(spent, err))
	}
	if after != want {
		t.Fatalf("stop here: the tries have to be %+v", want)
	}
}

// Steps 3 and 4. The factory PIN is verified before the wrong value too, so that a card with another PIN loses one try and no
// more, and so that a run after a stop has all tries again.
func trialOneTry(t *testing.T, c usbreader.Choice, step string, ref openpgpapp.PINRef) {
	before := trialIsTestCard(t, c, step)
	if ref == openpgpapp.PINAdmin {
		before.Tries.Admin = 3
	} else {
		before.Tries.User = 3
	}
	trialFactoryPIN(t, c, ref, nil)
	_, s, r := trialOpen(t, c)
	trialSpend(t, s, ref, 2)
	if err := r.Done(); err != nil {
		t.Fatal(err)
	}
	trialFactoryPIN(t, c, ref, nil)
	_, after := trialLook(t, c)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("after the right PIN the card is not as before: the tries are %+v", after.Tries)
	}
}

// Step 5. That the keys still work with the user PIN is why a reset blocks the Admin PIN first. A run after a stop leaves out
// what comes before the tries, because the right Admin PIN would give them back.
func trialBlockAdmin(t *testing.T, c usbreader.Choice) {
	before := trialIsTestCard(t, c, "5")
	if before.Tries.Admin == 3 {
		trialFactoryPIN(t, c, openpgpapp.PINAdmin, nil)
		trialSign(t, c, before) // it works before, so a failure below comes from the block
	}
	_, s, r := trialOpen(t, c)
	for left := before.Tries.Admin - 1; left >= 0; left-- {
		trialSpend(t, s, openpgpapp.PINAdmin, left)
	}
	trialSpend(t, s, openpgpapp.PINAdmin, 0) // the word of a PIN that is blocked already
	if err := r.Done(); err != nil {
		t.Fatal(err)
	}
	trialSign(t, c, before)
	_, after := trialLook(t, c)
	trialState(t, after, daycard.PartAdminBlocked)
	if after.Tries.User != 3 || !reflect.DeepEqual(before.Keys, after.Keys) {
		t.Errorf("the keys or the user PIN changed: the tries are %+v", after.Tries)
	}
}

// trialSign makes a signature with the user PIN and verifies it with the key that was read before.
func trialSign(t *testing.T, c usbreader.Choice, p daycard.Part) {
	t.Helper()
	trialFactoryPIN(t, c, openpgpapp.PINSignature, func(s *openpgpapp.Session) {
		checkSignature(t, "signature", p.Keys[0].Public.Algorithm, p.Keys[0].Public.Bytes, s.Sign)
	})
	if t.Failed() {
		t.Fatal("stop here: the key does not sign with the user PIN")
	}
	t.Log("the key signs with the user PIN")
}

// Step 7.
func trialBlockUser(t *testing.T, c usbreader.Choice) {
	before := trialIsTestCard(t, c, "7")
	_, s, r := trialOpen(t, c)
	for left := before.Tries.User - 1; left >= 0; left-- {
		trialSpend(t, s, openpgpapp.PINSignature, left)
	}
	trialSpend(t, s, openpgpapp.PINSignature, 0)
	if err := r.Done(); err != nil {
		t.Fatal(err)
	}
	trialReplug(t, c)
	_, after := trialLook(t, c)
	trialState(t, after, daycard.PartBothBlocked)
	if !reflect.DeepEqual(before.Keys, after.Keys) {
		t.Error("the card does not list the same keys as before")
	}
}
