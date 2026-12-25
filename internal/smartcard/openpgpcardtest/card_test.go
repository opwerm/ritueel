package openpgpcardtest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The commands of these tests are written as bytes, by hand from the card specification, so that the model is
// checked without the layer that it is made to test.

const (
	selectApp   = "00A4040006D2760001240100"
	verifySign  = "0020008106313233343536"
	verifyUser  = "0020008206313233343536"
	verifyAdmin = "00200083083132333435363738"
	wrongUser   = "0020008106393939 393939"
	p384        = "06132B81040022"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// send gives the card one command and returns the data, the status word and the time.
func send(t testing.TB, c *openpgpcardtest.Card, command string) ([]byte, string, time.Duration) {
	t.Helper()
	out, wait := c.Exchange(unhex(t, command))
	if len(out) < 2 {
		t.Fatalf("%s: an answer of %d bytes", command, len(out))
	}
	return out[:len(out)-2], hex.EncodeToString(out[len(out)-2:]), wait
}

// want sends a command and holds its status word.
func want(t testing.TB, c *openpgpcardtest.Card, command, sw string) []byte {
	t.Helper()
	data, got, _ := send(t, c, command)
	if got != sw {
		t.Fatalf("%s: %s, want %s", command, got, sw)
	}
	return data
}

// selected is a card with power and the application selected.
func selected(t testing.TB, o openpgpcardtest.Options) *openpgpcardtest.Card {
	t.Helper()
	c := openpgpcardtest.New(o)
	c.PowerOn()
	want(t, c, selectApp, "9000")
	return c
}

func TestTheAnswerToResetIsWellFormed(t *testing.T) {
	atr := openpgpcardtest.New(openpgpcardtest.Options{}).PowerOn()
	// ISO/IEC 7816-3, clause 8.2.5: the check byte makes the exclusive or of T0 to TCK zero.
	var x byte
	for _, b := range atr[1:] {
		x ^= b
	}
	if len(atr) != 23 || x != 0 {
		t.Errorf("%X: %d bytes, check %02X", atr, len(atr), x)
	}
}

func TestNothingAnswersBeforeTheSelection(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	c.PowerOn()
	want(t, c, "00CA004F00", "6d00")
	want(t, c, verifySign, "6d00")
	want(t, c, "00A4040005A000000308", "6a82")
	want(t, c, "00CA004F00", "6d00")
	want(t, c, selectApp, "9000")
	if got := want(t, c, "00CA004F00", "9000"); !bytes.Equal(got, unhex(t, "D27600012401 0304 0006 00000001 0000")) {
		t.Errorf("the application identifier: %X", got)
	}
	if got := want(t, c, "00F1000000", "9000"); !bytes.Equal(got, []byte{5, 8, 0}) {
		t.Errorf("the firmware: %X", got)
	}
}

func TestPINCounters(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	tries := func(hexTries string) {
		t.Helper()
		if got := want(t, c, "00CA00C400", "9000"); hex.EncodeToString(got[4:]) != hexTries {
			t.Fatalf("the counters are %X, want %s", got[4:], hexTries)
		}
	}
	tries("030003")
	want(t, c, wrongUser, "6982")
	tries("020003")
	want(t, c, verifySign, "9000")
	tries("030003")
	for range 3 {
		want(t, c, wrongUser, "6982")
	}
	tries("000003")
	want(t, c, verifySign, "6983")
	if s, u, a := c.Verified(); s || u || a {
		t.Errorf("a blocked PIN left %v %v %v", s, u, a)
	}
	want(t, c, verifyAdmin, "9000")
	tries("000003")
}

func TestAPowerCycleEndsTheVerifications(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	want(t, c, verifySign, "9000")
	want(t, c, verifyUser, "9000")
	want(t, c, verifyAdmin, "9000")
	if s, u, a := c.Verified(); !s || !u || !a {
		t.Fatalf("%v %v %v", s, u, a)
	}
	want(t, c, "0020FF82", "9000")
	if s, u, a := c.Verified(); !s || u || !a {
		t.Fatalf("after the end of 82: %v %v %v", s, u, a)
	}
	c.PowerOff()
	c.PowerOn()
	want(t, c, selectApp, "9000")
	if s, u, a := c.Verified(); s || u || a {
		t.Fatalf("after a power cycle: %v %v %v", s, u, a)
	}
}

func TestChangeOfThePIN(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	want(t, c, "002400810C 393939 393939 363534 333231", "6982")
	want(t, c, "002400810B 313233 343536 3635343332", "6a80")
	want(t, c, "002400810C 313233 343536 363534 333231", "9000")
	want(t, c, verifySign, "6982")
	want(t, c, "0020008106 363534 333231", "9000")
}

// The whole life of a signing key: attributes, birth, what a program writes after it, signatures with their
// counter, and the attestation.
func TestLifeOfAKey(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	digest := sha512.Sum384([]byte("a message"))
	sign := "002A9E9A30" + hex.EncodeToString(digest[:]) + "00"
	want(t, c, "00DA00C1"+p384, "6982") // no Admin PIN
	want(t, c, "0047800002B60000", "6982")
	want(t, c, "0047810002B60000", "6a88")
	want(t, c, verifyAdmin, "9000")
	want(t, c, "00DA00C1"+p384, "9000")
	point, sw, wait := send(t, c, "0047800002B60000")
	if sw != "9000" || wait != openpgpcardtest.GenerateTime {
		t.Fatalf("the generation: %s after %v", sw, wait)
	}
	key := c.PublicKey(openpgpcardtest.Signature)
	raw, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(point, append(unhex(t, "7F49638661"), raw...)) {
		t.Errorf("the public key object: %X", point)
	}
	if got := want(t, c, "0047810002B60000", "9000"); !bytes.Equal(got, point) {
		t.Error("the key that is read is not the key that was made")
	}
	want(t, c, "00DA00C714"+strings.Repeat("AB", 20), "9000")
	want(t, c, "00DA00CE04656B0000", "9000")
	if got := want(t, c, "00CA00DE00", "9000"); !bytes.Equal(got, unhex(t, "01010200 0300 8101")) {
		t.Errorf("the key information: %X", got)
	}

	want(t, c, sign, "6982")
	want(t, c, verifySign, "9000")
	for range 2 {
		sig := want(t, c, sign, "9000")
		if len(sig) != 96 || !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Fatalf("a signature of %d bytes does not verify", len(sig))
		}
	}
	if got := want(t, c, "00CA007A00", "9000"); !bytes.Equal(got, unhex(t, "7A05 9303 000002")) {
		t.Errorf("the counter: %X", got)
	}
	// With the PW status byte 00 one verification is good for one signature.
	want(t, c, "00DA00C40100", "9000")
	want(t, c, sign, "9000")
	want(t, c, sign, "6982")

	want(t, c, "80FB010000", "6982")
	want(t, c, verifySign, "9000")
	if got := want(t, c, "80FB010000", "9000"); len(got) != 0 {
		t.Errorf("the attestation answers %d bytes", len(got))
	}
	want(t, c, "00A502040660045C027F2100", "9000")
	leaf := certificate(t, long(t, c, "00CA7F2100"))
	card := certificate(t, long(t, c, "00CA00FC00"))
	if err := card.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Errorf("the certificate of the card did not sign that of the key: %v", err)
	}
	if !key.Equal(leaf.PublicKey) {
		t.Error("the certificate is of another key")
	}
	if n := c.OffList(); n != 0 {
		t.Errorf("%d commands were none of the model", n)
	}
}

// long follows an answer that is cut with GET RESPONSE.
func long(t *testing.T, c *openpgpcardtest.Card, command string) []byte {
	t.Helper()
	data, sw, _ := send(t, c, command)
	for strings.HasPrefix(sw, "61") {
		if len(data)%256 != 0 {
			t.Fatalf("a part that is not full: %d bytes", len(data))
		}
		var more []byte
		more, sw, _ = send(t, c, "00C00000"+sw[2:])
		data = append(data, more...)
	}
	if sw != "9000" {
		t.Fatalf("%s: %s", command, sw)
	}
	return data
}

func certificate(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAnImportedKeyIsNotAttested(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{Imported: true})
	want(t, c, verifySign, "9000")
	want(t, c, "80FB030000", "6985")
	want(t, c, "80FB010000", "6a88")
}

func TestTouch(t *testing.T) {
	digest := strings.Repeat("22", 48)
	person, after := false, time.Second
	c := selected(t, openpgpcardtest.Options{Touch: func() (time.Duration, bool) { return after, person }})
	c.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{Touch: openpgpcardtest.TouchOn})
	want(t, c, verifyUser, "9000")
	authenticate := "0088000030" + digest + "00"
	if _, sw, wait := send(t, c, authenticate); sw != "6600" || wait != openpgpcardtest.MissedTouchTime {
		t.Errorf("a missed touch: %s after %v", sw, wait)
	}
	person = true
	if _, sw, wait := send(t, c, authenticate); sw != "9000" || wait != after+openpgpcardtest.SignTime {
		t.Errorf("a touch: %s after %v", sw, wait)
	}
	after = openpgpcardtest.MissedTouchTime
	want(t, c, authenticate, "6600")
	want(t, c, verifyAdmin, "9000")
	want(t, c, "00DA00D8020020", "9000")
	want(t, c, authenticate, "9000")
	c.SetTouch(openpgpcardtest.Authentication, openpgpcardtest.TouchFixed)
	want(t, c, "00DA00D8020020", "6985")
	if got := want(t, c, "00CA00D800", "9000"); !bytes.Equal(got, []byte{2, 0x20}) {
		t.Errorf("the touch setting: %X", got)
	}
}

// The other word that a missed touch can be.
func TestAMissedTouchAsSecurity(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{MissedTouchAsSecurity: true})
	c.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{Touch: openpgpcardtest.TouchOn})
	want(t, c, verifyUser, "9000")
	want(t, c, "0088000030"+strings.Repeat("22", 48)+"00", "6982")
}

// A command outside of the model is refused and counted, and leaves what the card holds as it was.
func TestCommandsOutsideOfTheModelAreCounted(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
	want(t, c, verifyAdmin, "9000")
	before := want(t, c, "00CA006E000000", "9000")
	for i, command := range []string{
		"00E60000", "00440000", "002C0281 06 313233 343536", "00DB3FFF 02 4D00", "002A8086 02 0000 00", "0084000008",
		"00200081", "004780000 2B70000", "00DA00C2" + p384, "00DA00D9020120", "00CA00C500", "10DA00C70100", "80CA004F00", "80FB810000",
	} {
		_, sw, _ := send(t, c, command)
		if sw == "9000" || c.OffList() != i+1 {
			t.Errorf("%s: %s, %d counted", command, sw, c.OffList())
		}
	}
	if after := want(t, c, "00CA006E000000", "9000"); !bytes.Equal(before, after) {
		t.Error("a refused command changed the card")
	}
}

func TestExtendedLengths(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	whole := want(t, c, "00CA006E 000000", "9000")
	if !bytes.Equal(whole, long(t, c, "00CA006E00")) || len(whole) <= 256 {
		t.Errorf("the two forms give different answers (%d bytes)", len(whole))
	}
	want(t, c, "00C0000000", "6985")
	short := selected(t, openpgpcardtest.Options{NoExtended: true})
	want(t, short, "00CA006E 000000", "6700")
	want(t, short, "00CA7F6600", "6a88")
	for _, malformed := range []string{"00CA", "00CA006E0102", "00DA00C4030000", "00DA00C40000", "00DA00C400000000"} {
		want(t, c, malformed, "6700")
	}
}

func TestTheLogHoldsNoData(t *testing.T) {
	c := selected(t, openpgpcardtest.Options{})
	want(t, c, verifySign, "9000")
	log := c.Log()
	if got := log[len(log)-1].String(); got != "00200081 Lc 6: 9000" {
		t.Errorf("the log: %q", got)
	}
}

func TestTransport(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{Latency: time.Second})
	r := c.ShortTransport()
	if r.ExtendedAPDU() || !c.Transport().ExtendedAPDU() {
		t.Error("the forms are mixed up")
	}
	if _, err := r.Transmit(unhex(t, selectApp), time.Minute); !errors.Is(err, openpgpcardtest.ErrMisuse) {
		t.Errorf("a command without power: %v", err)
	}
	if _, err := r.PowerOn(time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Transmit(unhex(t, selectApp), time.Second-1); !errors.Is(err, openpgpcardtest.ErrNoAnswer) {
		t.Errorf("a slow card: %v", err)
	}
	if len(c.Log()) != 1 {
		t.Error("the slow card did not carry the command out")
	}
	if _, err := r.Transmit(make([]byte, 262), time.Minute); !errors.Is(err, openpgpcardtest.ErrMisuse) {
		t.Errorf("a long command on a short reader: %v", err)
	}
	r.UnplugAfter(1)
	if _, err := r.Transmit(unhex(t, selectApp), time.Second); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := r.Transmit(unhex(t, selectApp), time.Second); !errors.Is(err, openpgpcardtest.ErrUnplugged) {
			t.Errorf("an unplugged card: %v", err)
		}
	}
	if c.Powered() || len(c.Log()) != 2 {
		t.Error("the unplugged card has power or was asked")
	}
	if err := r.Close(); err != nil || r.Closed() != 1 {
		t.Errorf("Close: %v, %d", err, r.Closed())
	}
	if _, err := r.PowerOn(time.Second); !errors.Is(err, openpgpcardtest.ErrMisuse) {
		t.Errorf("a closed reader: %v", err)
	}
}

func TestNewPanicsForASerialOfNoCard(t *testing.T) {
	for _, serial := range []string{"1", "123456789", "1234567A"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was taken", serial)
				}
			}()
			openpgpcardtest.New(openpgpcardtest.Options{Serial: serial})
		}()
	}
}
