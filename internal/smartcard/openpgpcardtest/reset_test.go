package openpgpcardtest_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The commands of a reset, as bytes, from the card specification (sections 7.2.2, 7.2.16 and 7.2.17) and the maker's
// library: a verification with eight zero bytes, TERMINATE DF and ACTIVATE FILE.
const (
	zeroUser  = "00200081080000000000000000"
	zeroAdmin = "00200083080000000000000000"
	terminate = "00E60000"
	activate  = "00440000"
	counters  = "00CA00C400"
)

func counted(t testing.TB, c *openpgpcardtest.Card, tries string) {
	t.Helper()
	if got := want(t, c, counters, "9000"); hex.EncodeToString(got[4:]) != tries {
		t.Fatalf("the counters are %X, want %s", got[4:], tries)
	}
}

func TestReset(t *testing.T) {
	for name, tc := range map[string]struct {
		o    openpgpcardtest.Options
		off  string
		user int // the tries that are spent
	}{
		"as the maker's applet does it":  {openpgpcardtest.Options{}, "6285", 3},
		"6985 to the selection":          {openpgpcardtest.Options{OffAnswer: 0x6985}, "6985", 3},
		"other counters":                 {openpgpcardtest.Options{MaxUserTries: 5, MaxAdminTries: 1}, "6285", 5},
		"as the specification allows it": {openpgpcardtest.Options{TerminateOnAdminAlone: true}, "6285", 0},
	} {
		t.Run(name, func(t *testing.T) {
			tc.o.Resettable = true
			tc.o.KDF = []byte{0x81, 0x01, 0x03}
			tc.o.UserPIN, tc.o.AdminPIN = "zq7xw4", "vk3jhn9p"
			c := openpgpcardtest.New(tc.o)
			for s := openpgpcardtest.Signature; s <= openpgpcardtest.Authentication; s++ {
				c.SetKey(s, openpgpcardtest.Key{Fingerprint: [20]byte{1}, Created: time.Unix(1, 0), Touch: openpgpcardtest.TouchFixed})
			}
			c.PowerOn()
			want(t, c, selectApp, "9000")
			certificate := c.AttestationCertificate()

			want(t, c, activate, "9000") // in operation: nothing happens
			want(t, c, terminate, "6985")
			if c.Public(openpgpcardtest.Signature) == nil || c.Terminated() {
				t.Fatal("a card in operation lost something")
			}
			for range tc.user {
				want(t, c, zeroUser, "6982")
			}
			if tc.user > 0 {
				want(t, c, terminate, "6985") // the user PIN alone is not enough
			}
			admin := int(max(tc.o.MaxAdminTries, 1))
			if tc.o.MaxAdminTries == 0 {
				admin = 3
			}
			for range admin {
				want(t, c, zeroAdmin, "6982")
			}
			want(t, c, zeroAdmin, "6983")
			want(t, c, terminate, "9000")

			// Switched off: nothing but the selection and the activation is answered, also after a power cycle.
			for range 2 {
				for _, command := range []string{counters, "00CA006E00", "00CA00FC00", verifySign, verifyAdmin, terminate, "00F1000000"} {
					want(t, c, command, "6985")
				}
				want(t, c, selectApp, tc.off)
				c.PowerOff()
				c.PowerOn()
				want(t, c, selectApp, tc.off)
			}
			if !c.Terminated() {
				t.Fatal("the card does not say that it is off")
			}

			want(t, c, activate, "9000")
			counted(t, c, "030003")
			want(t, c, verifySign, "9000") // the factory PINs
			want(t, c, verifyAdmin, "9000")
			for s := openpgpcardtest.Signature; s <= openpgpcardtest.Authentication; s++ {
				if c.Public(s) != nil || c.Touch(s) != openpgpcardtest.TouchOff {
					t.Errorf("slot %d still holds something", s)
				}
			}
			if got := want(t, c, "00CA00F900", "9000"); !bytes.Equal(got, []byte{0x81, 1, 0}) {
				t.Errorf("the key derivation is %X", got)
			}
			if got := long(t, c, "00CA00FC00"); !bytes.Equal(got, certificate) {
				t.Error("the certificate of the factory changed")
			}
			if c.OffList() != 0 {
				t.Errorf("%d commands outside of the model", c.OffList())
			}
		})
	}
}

// The specification takes a verified Admin PIN too, and the activation works directly after the termination.
func TestAVerifiedAdminPINTerminates(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{Resettable: true, TerminateOnAdminAlone: true})
	want(t, c, terminate, "6985")
	want(t, c, verifyAdmin, "9000")
	want(t, c, terminate, "9000")
	want(t, c, activate, "9000")
	if _, _, admin := c.Verified(); admin {
		t.Error("a verification is left after the reset")
	}
	// The maker's applet does not take it.
	c = selected(t, openpgpcardtest.Options{Resettable: true})
	want(t, c, verifyAdmin, "9000")
	want(t, c, terminate, "6985")
}

func TestAnUncountedForm(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{UncountedForm: true})
	want(t, c, zeroUser, "6a80") // eight bytes, and the PIN has six
	counted(t, c, "030003")
	want(t, c, zeroAdmin, "6982")
	counted(t, c, "030002")
}

func TestAnotherProgramHoldsTheCard(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	free := c.Occupy()
	if _, err := c.Transport().PowerOn(time.Second); !errors.Is(err, openpgpcardtest.ErrOccupied) || c.PowerCycles() != 0 {
		t.Error(err)
	}
	free()
	if _, err := c.Transport().PowerOn(time.Second); err != nil {
		t.Error(err)
	}
}

func TestTheAnswerIsLostAndTheCommandIsNot(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		tr := c.Transport()
		if _, err := tr.PowerOn(time.Second); err != nil {
			t.Fatal(err)
		}
		if delivered {
			tr.UnplugAnswerAfter(1)
		} else {
			tr.UnplugAfter(1)
		}
		if _, err := tr.Transmit(unhex(t, selectApp), time.Second); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Transmit(unhex(t, zeroUser), time.Second); !errors.Is(err, openpgpcardtest.ErrUnplugged) {
			t.Fatal(err)
		}
		if user, _, _ := c.Tries(); (user == 2) != delivered || c.Powered() {
			t.Errorf("delivered %v: %d tries, powered %v", delivered, user, c.Powered())
		}
	}
}

// beside is another application that answers 9000 to everything.
type beside struct {
	got     [][]byte
	powered bool
}

func (b *beside) PowerOn() []byte { b.powered = true; return nil }
func (b *beside) PowerOff()       { b.powered = false }
func (b *beside) Exchange(command []byte) ([]byte, time.Duration) {
	b.got = append(b.got, bytes.Clone(command))
	return []byte{0x90, 0x00}, 0
}

func TestTwoApplicationsOnOneCard(t *testing.T) {
	other := &beside{}
	c := openpgpcardtest.New(openpgpcardtest.Options{Beside: other})
	c.PowerOn()
	want(t, c, selectApp, "9000")
	want(t, c, verifyAdmin, "9000")
	want(t, c, "00A4040008A000000527471117", "9000")
	want(t, c, counters, "9000")
	if len(other.got) != 2 || !other.powered {
		t.Errorf("the other application got %X", other.got)
	}
	if _, _, admin := c.Verified(); admin {
		t.Error("the other selection leaves a verification")
	}
	want(t, c, selectApp, "9000")
	counted(t, c, "030003")
	if len(other.got) != 2 {
		t.Errorf("the other application got %X", other.got)
	}
	c.PowerOff()
	if other.powered {
		t.Error("the other application has power left")
	}
}
