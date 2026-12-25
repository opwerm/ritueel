package openpgpapp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The rows of the allowlist and which of them a read-only session may send, written here a second time. The
// reads of this package needed no new row. A row that is added, or that becomes a read, fails this test, and
// the person who adds it says why in the change. load-decryption-key is the load of an encryption subkey that
// was made in software onto a card (record 0008, rules 10, 11 and 13).
func TestTheRowsOfTheAllowlist(t *testing.T) {
	reads := []string{"select-application", "get-data", "get-public-key", "get-firmware-version", "select-data", "get-response"}
	others := []string{
		"verify-user", "verify-admin", "deauthenticate", "change-user-pin", "change-admin-pin", "put-key-attributes", "put-decryption-attributes", "put-pw-status",
		"put-fingerprint", "put-creation-time", "put-touch-policy",
		"put-touch-policy-permanent", "generate-key", "load-decryption-key", "compute-signature", "authenticate", "decipher", "generate-attestation",
	}
	var gotReads, gotOthers []string
	for _, r := range allowlist {
		if r.readOnly {
			gotReads = append(gotReads, r.name)
			if r.changes || r.secret || r.mayWait {
				t.Errorf("%s is a read that changes the card, holds a PIN or waits", r.name)
			}
		} else {
			gotOthers = append(gotOthers, r.name)
		}
	}
	if !slices.Equal(gotReads, reads) || !slices.Equal(gotOthers, others) {
		t.Errorf("the reads are %v and the others %v", gotReads, gotOthers)
	}
}

// Every command of the list goes to the model card, through the one function that sends, in the order of the
// life of a key. It shows that the layer and the model agree on the bytes; a real card confirms neither.
func TestTheModelTakesEveryCommandOfTheList(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, err := Open(c.Transport(), 1, Options{})
	if err != nil {
		t.Fatal(err)
	}
	digest := bytes.Repeat([]byte{0x22}, 48)
	done := map[string]bool{}
	send := func(name string, cmd apdu.Command) []byte {
		t.Helper()
		if r, ok := lookup(allowlist, cmd, false); !ok || r.name != name {
			t.Fatalf("%s is another row", name)
		}
		out, err := s.send(cmd)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		done[name] = true
		return out
	}
	pin := func(p2 byte, text string) apdu.Command {
		return apdu.Command{INS: 0x20, P2: p2}.WithSecretData(apdu.NewSecret([]byte(text)))
	}
	change := func(p2 byte, old, next string) apdu.Command {
		return apdu.Command{INS: 0x24, P2: p2}.WithSecretPair(apdu.NewSecret([]byte(old)), apdu.NewSecret([]byte(next)))
	}
	put := func(tag byte, data ...byte) apdu.Command { return apdu.Command{INS: 0xDA, P2: tag, Data: data} }

	send("select-application", apdu.Command{INS: 0xA4, P1: 4, Data: applicationID, Le: 256})
	send("get-firmware-version", apdu.Command{INS: 0xF1, Le: 256})
	send("change-user-pin", change(0x81, openpgpcardtest.FactoryUserPIN, "654321"))
	send("change-admin-pin", change(0x83, openpgpcardtest.FactoryAdminPIN, "87654321"))
	send("verify-admin", pin(0x83, "87654321"))
	send("verify-user", pin(0x81, "654321"))
	send("verify-user", pin(0x82, "654321"))
	for slot, tag := range map[Slot]byte{SlotSignature: 0xC1, SlotAuthentication: 0xC3} {
		send("put-key-attributes", put(tag, p384...))
		send("generate-key", apdu.Command{INS: 0x47, P1: 0x80, Data: map[Slot][]byte{SlotSignature: crtSignature, SlotAuthentication: crtAuthentication}[slot], Le: 256})
		send("put-fingerprint", put(0xC6+byte(slot), bytes.Repeat([]byte{byte(slot)}, 20)...))
		send("put-creation-time", put(0xCD+byte(slot), 0x65, 0x6B, 0, 0))
	}
	send("put-pw-status", put(0xC4, 1))
	send("get-public-key", apdu.Command{INS: 0x47, P1: 0x81, Data: crtSignature, Le: 256})
	for name, cmd := range map[string]struct {
		slot openpgpcardtest.Slot
		cmd  apdu.Command
	}{
		"compute-signature": {openpgpcardtest.Signature, apdu.Command{INS: 0x2A, P1: 0x9E, P2: 0x9A, Data: digest, Le: 256}},
		"authenticate":      {openpgpcardtest.Authentication, apdu.Command{INS: 0x88, Data: digest, Le: 256}},
	} {
		sig := send(name, cmd.cmd)
		if len(sig) != 96 || !ecdsa.Verify(c.PublicKey(cmd.slot), digest, new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Errorf("%s: %d bytes that do not verify", name, len(sig))
		}
	}
	send("put-touch-policy", put(0xD6, 1, 0x20))
	if _, err := s.sendPermanent(put(0xD8, 2, 0x20)); err != nil {
		t.Fatal(err)
	}
	done["put-touch-policy-permanent"] = true
	send("put-decryption-attributes", put(0xC2, attributesX25519...))
	send("load-decryption-key", apdu.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF}.WithSecretData(apdu.NewSecret(append(bytes.Clone(loadX25519), make([]byte, 32)...))))
	send("generate-key", apdu.Command{INS: 0x47, P1: 0x80, Data: crtDecryption, Le: 256})
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	send("decipher", apdu.Command{INS: 0x2A, P1: 0x80, P2: 0x86, Data: append(append([]byte(nil), cipherX25519...), peer.PublicKey().Bytes()...), Le: 256})
	send("generate-attestation", apdu.Command{CLA: 0x80, INS: 0xFB, P1: 1, Le: 256})
	send("select-data", apdu.Command{INS: 0xA5, P1: 2, P2: 4, Data: []byte{0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21}, Le: 256})
	if der := send("get-data", getData(0x7F21, 256)); len(der) <= 256 {
		t.Errorf("a certificate of %d bytes", len(der)) // it takes a GET RESPONSE
	}
	send("deauthenticate", apdu.Command{INS: 0x20, P1: 0xFF, P2: 0x83})
	for _, r := range allowlist {
		if !done[r.name] && !r.internal {
			t.Errorf("%s was not sent", r.name)
		}
	}
	if n := c.OffList(); n != 0 {
		t.Errorf("the model refused %d commands of the list", n)
	}
	keys, err := s.KeySlots()
	if err != nil {
		t.Fatal(err)
	}
	if keys[0].Fingerprint[0] != 1 || keys[2].Fingerprint[0] != 3 || keys[0].Origin != KeyGenerated || keys[1].Origin != KeyGenerated || keys[2].Created.Year() != 2023 {
		t.Errorf("the slots are %+v", keys)
	}
	if err := s.Close(); err != nil {
		t.Error(err)
	}
}

const aidHex = "D2760001240103040006000000010000"

func TestParseIdentity(t *testing.T) {
	good := qaHexOf(t, aidHex)
	id, err := parseIdentity(good)
	if err != nil || id != (Identity{Major: 3, Minor: 4, Manufacturer: 6, Serial: 1}) {
		t.Fatalf("%+v, %v", id, err)
	}
	change := func(at int, v byte) []byte {
		b := bytes.Clone(good)
		b[at] = v
		return b
	}
	for name, b := range map[string][]byte{
		"empty": nil, "short": good[:15], "long": append(bytes.Clone(good), 0),
		"another provider": change(0, 0xA0), "another application": change(5, 0x02),
		"version": change(6, 0x0A), "minor version": change(7, 0xF0),
		"serial with a letter": change(12, 0xA1), "serial with a letter below": change(10, 0x1F), "no serial": change(13, 0x00),
	} {
		id, err := parseIdentity(b)
		if !errors.Is(err, ErrUnexpectedData) || id != (Identity{}) {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
	}
}

func TestAnnouncesExtended(t *testing.T) {
	for text, want := range map[string]bool{
		"0073000080059000":     false,
		"00730000E0059000":     true,
		"0073000040059000":     true,
		"0031C573C00140059000": true, // another object before the capabilities
		"0031C5059000":         false,
		"8073000040059000":     false, // another category
		"0073 0005 9000":       false, // cut
		"0073":                 false,
		"":                     false,
		"00059000":             false,
	} {
		if got := announcesExtended(qaHexOf(t, text)); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}

// tlvHex writes one object with a short or a two-byte length, in hexadecimal.
func tlvHex(tag string, parts ...string) string {
	v := strings.Join(parts, "")
	n := len(v) / 2
	if n > 255 {
		return tag + "82" + hex.EncodeToString([]byte{byte(n >> 8), byte(n)}) + v
	}
	if n > 127 {
		return tag + "81" + hex.EncodeToString([]byte{byte(n)}) + v
	}
	return tag + hex.EncodeToString([]byte{byte(n)}) + v
}

// relatedHex is application related data written by hand: the least that the layer reads.
func relatedHex(history, limits, prints, times, info string) string {
	return tlvHex("6E", tlvHex("4F", aidHex), history, limits, tlvHex("73", prints, times, info))
}

var (
	goodHistory = tlvHex("5F52", "00730000E0059000")
	goodLimits  = tlvHex("7F66", "02020BFE", "02020BFE")
	goodPrints  = tlvHex("C5", strings.Repeat("00", 20), strings.Repeat("00", 20), strings.Repeat("CC", 20))
	goodTimes   = tlvHex("CD", "00000000", "00000001", "FFFFFFFF")
	goodInfo    = tlvHex("DE", "0100", "0201", "0302")
)

// sessionOn is a selected session whose card gives the answers in turn.
func sessionOn(t testing.TB, steps ...step) (*Session, *fakeTransport) {
	f := &fakeTransport{script: steps}
	return newSession(t, f, Options{ReadOnly: true}), f
}

func TestKeySlotsWithoutTheCardsOwnEntry(t *testing.T) {
	s, _ := sessionOn(t, ok(qaHexOf(t, relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, goodInfo))...))
	k, err := s.KeySlots()
	if err != nil {
		t.Fatal(err)
	}
	if !k[0].Empty() || k[1].Origin != KeyGenerated || k[1].Created.Unix() != 1 || k[2].Origin != KeyImported || k[2].Created.Unix() != 0xFFFFFFFF || !k[2].HasFingerprint() {
		t.Errorf("%+v", k)
	}
}

// A card that does not list its keys inside the related data is asked for the object alone, and a card that
// has it nowhere reports no key as absent.
func TestKeyInformationThatIsNotThere(t *testing.T) {
	without := ok(qaHexOf(t, relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, ""))...)
	s, _ := sessionOn(t, without, ok(1, 0, 2, 1, 3, 2))
	if k, err := s.KeySlots(); err != nil || k[0].Origin != KeyAbsent || k[2].Origin != KeyImported {
		t.Errorf("%+v, %v", k, err)
	}
	for _, refusal := range []step{sw(0x6A, 0x88), sw(0x6B, 0x00)} {
		s, _ := sessionOn(t, without, refusal)
		k, err := s.KeySlots()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range k {
			if v.Origin != KeyNotReported || v.Empty() {
				t.Errorf("%+v", v)
			}
		}
	}
	s, _ = sessionOn(t, without, sw(0x69, 0x82))
	var refused *StatusError
	if _, err := s.KeySlots(); !errors.As(err, &refused) || refused.SW != 0x6982 {
		t.Errorf("another refusal: %v", err)
	}
}

func TestKeySlotsOfAnUnexpectedForm(t *testing.T) {
	for name, text := range map[string]string{
		"empty":                    "",
		"not the object":           tlvHex("6F", "8400"),
		"bytes after it":           relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, goodInfo) + "00",
		"cut":                      strings.TrimSuffix(relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, goodInfo), "02"),
		"no historical bytes":      relatedHex("", goodLimits, goodPrints, goodTimes, goodInfo),
		"no discretionary objects": tlvHex("6E", goodHistory),
		"limits twice":             relatedHex(goodHistory, goodLimits+goodLimits, goodPrints, goodTimes, goodInfo),
		"one limit":                relatedHex(goodHistory, tlvHex("7F66", "02020BFE"), goodPrints, goodTimes, goodInfo),
		"a limit of three bytes":   relatedHex(goodHistory, tlvHex("7F66", "0203000BFE", "02020BFE"), goodPrints, goodTimes, goodInfo),
		"no fingerprints":          relatedHex(goodHistory, goodLimits, "", goodTimes, goodInfo),
		"two fingerprints":         relatedHex(goodHistory, goodLimits, tlvHex("C5", strings.Repeat("00", 40)), goodTimes, goodInfo),
		"half a fingerprint":       relatedHex(goodHistory, goodLimits, tlvHex("C5", strings.Repeat("00", 70)), goodTimes, goodInfo),
		"no times":                 relatedHex(goodHistory, goodLimits, goodPrints, "", goodInfo),
		"odd times":                relatedHex(goodHistory, goodLimits, goodPrints, tlvHex("CD", strings.Repeat("00", 13)), goodInfo),
		"key information twice":    relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, goodInfo+goodInfo),
		"key information odd":      relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, tlvHex("DE", "0100020103")),
		"a key twice":              relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, tlvHex("DE", "0100", "0101", "0200")),
		"a key missing":            relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, tlvHex("DE", "0100", "0301", "8101")),
		"an unknown state":         relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, tlvHex("DE", "0103", "0200", "0300")),
	} {
		s, _ := sessionOn(t, ok(qaHexOf(t, text)...))
		k, err := s.KeySlots()
		if !errors.Is(err, ErrUnexpectedData) || k != ([3]KeySlot{}) || s.Dead() {
			t.Errorf("%s: %+v, %v", name, k, err)
		}
	}
}

func TestCountersTouchAndFirmwareOfAnUnexpectedForm(t *testing.T) {
	for name, answer := range map[string][]byte{"empty": {}, "short": make([]byte, 6), "long": make([]byte, 8)} {
		s, _ := sessionOn(t, ok(answer...))
		if n, err := s.PINTries(); !errors.Is(err, ErrUnexpectedData) || n != (PINTries{}) {
			t.Errorf("tries, %s: %+v, %v", name, n, err)
		}
	}
	for name, answer := range map[string][]byte{"empty": {}, "one byte": {1}, "three bytes": {1, 0x20, 0}, "unknown": {5, 0x20}} {
		s, _ := sessionOn(t, ok(0, 0x20), ok(answer...))
		if v, err := s.TouchSettings(); !errors.Is(err, ErrUnexpectedData) || v != ([3]TouchSetting{}) {
			t.Errorf("touch, %s: %v, %v", name, v, err)
		}
	}
	// A card without the object says nothing, and that is not "off".
	s, _ := sessionOn(t, ok(1, 0x20), sw(0x6A, 0x88), sw(0x6B, 0x00))
	if v, err := s.TouchSettings(); err != nil || v != [3]TouchSetting{TouchOn, TouchNotReported, TouchNotReported} {
		t.Errorf("touch: %v, %v", v, err)
	}
	s, _ = sessionOn(t, sw(0x69, 0x85))
	if _, err := s.TouchSettings(); err == nil {
		t.Error("another refusal is an error")
	}
	for name, answer := range map[string][]byte{"empty": {}, "two bytes": {5, 8}, "four bytes": {5, 8, 0, 0}, "a letter": {5, 0x0A, 0}} {
		s, _ := sessionOn(t, ok(answer...))
		s.identity = Identity{Manufacturer: ManufacturerYubico, Serial: 1}
		if v, err := s.Firmware(); !errors.Is(err, ErrUnexpectedData) || v != (Firmware{}) {
			t.Errorf("firmware, %s: %v, %v", name, v, err)
		}
	}
	s, f := sessionOn(t, ok(5, 8, 0))
	s.identity = Identity{Manufacturer: 0x000F, Serial: 1}
	if _, err := s.Firmware(); !errors.Is(err, ErrNoFirmware) || f.calls() != 0 {
		t.Errorf("another maker: %v, %d calls", err, f.calls())
	}
}

// Open takes the limit of an extended command from the card only when the historical bytes announce it.
func TestOpenSetsTheExtendedLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		history, limits string
		want            int
	}{
		"both":                 {goodHistory, goodLimits, 0x0BFE - extendedOverhead},
		"no limits":            {goodHistory, "", 0},
		"not announced":        {tlvHex("5F52", "0073000080059000"), goodLimits, 0},
		"a limit of no length": {goodHistory, tlvHex("7F66", "02020000", "02020BFE"), 0},
	} {
		f := &fakeTransport{ext: true, script: []step{ok(), ok(qaHexOf(t, aidHex)...), ok(qaHexOf(t, relatedHex(tc.history, tc.limits, goodPrints, goodTimes, goodInfo))...)}}
		s, err := Open(f, 1, Options{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s.extData != tc.want {
			t.Errorf("%s: %d bytes, want %d", name, s.extData, tc.want)
		}
	}
}

// A failure of any step of Open ends with the transport closed once and no session.
func TestOpenThatFails(t *testing.T) {
	boom := errors.New("boom")
	select1, aid := ok(), ok(qaHexOf(t, aidHex)...)
	for name, tc := range map[string]struct {
		power  error
		script []step
		want   error
	}{
		"power":           {boom, nil, boom},
		"selection":       {nil, []step{sw(0x6A, 0x82)}, nil},
		"terminated":      {nil, []step{sw(0x62, 0x85)}, nil},
		"identifier":      {nil, []step{select1, ok(1, 2, 3)}, ErrUnexpectedData},
		"no identifier":   {nil, []step{select1, sw(0x6A, 0x88)}, nil},
		"related data":    {nil, []step{select1, aid, ok(1)}, ErrUnexpectedData},
		"lost on the way": {nil, []step{select1, {err: boom}}, boom},
	} {
		f := &fakeTransport{powerErr: tc.power, script: tc.script}
		s, err := Open(f, 1, Options{})
		if s != nil || err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || f.closed != 1 || len(f.script) != 0 {
			t.Errorf("%s: %v, closed %d times, %d answers left", name, err, f.closed, len(f.script))
		}
	}
}

// FuzzParseRelated: no answer of a card makes the reader of the related data panic, and an error comes with no
// part of a result.
func FuzzParseRelated(f *testing.F) {
	good := relatedHex(goodHistory, goodLimits, goodPrints, goodTimes, goodInfo)
	for _, text := range []string{"", "6E00", good, good[:len(good)-2], relatedHex(goodHistory, "", goodPrints, goodTimes, "")} {
		f.Add(qaHexOf(f, text))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseRelated(b)
		if err != nil && (r.maxCommand != 0 || r.hasKeyInformation || r.keys != ([3]KeySlot{})) {
			t.Errorf("an error with a result: %+v", r)
		}
		if err == nil && r.hasKeyInformation {
			_ = origins(r.keyInformation, &r.keys)
		}
	})
}
