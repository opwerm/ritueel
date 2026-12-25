package openpgp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
)

// The reader of the secret block takes only the bytes that the writer writes.

// secretBlock is a block of a key of one template, with its packets.
func secretBlock(t *testing.T, base string) (encKey, []byte, []packet) {
	t.Helper()
	e := encMake(t, fkNamed(t, base), adTime, adTime.Add(time.Hour))
	block, err := openpgp.EncryptionSecretBlock(e.cert, fkDigest(e.cert), e.scalar)
	if err != nil {
		t.Fatal(err)
	}
	return e, block, splitPackets(t, packetsOfBlock(t, block))
}

// joined is the block of the packets, with the bodies of the places given in change put in their place.
func joined(packets []packet, change map[int][]byte) []byte {
	var out []byte
	for i, p := range packets {
		body, ok := change[i]
		if !ok {
			body = p.Body
		}
		out = append(out, wrap(p.Tag, body)...)
	}
	return blockOf(out)
}

func mustRefuse(t testing.TB, what string, block []byte) {
	t.Helper()
	scalar, sub, primary, err := openpgp.ParseEncryptionSecretBlock(block)
	if !errors.Is(err, openpgp.ErrEncryptionSecret) || scalar != nil || sub != nil || primary != "" {
		t.Errorf("%s: %v", what, err)
	}
}

// A revocation of a user ID verifies with the primary over that user ID as a self-signature does, and is none.
func TestParseEncryptionSecretBlockRefusesARevocationAsSelfSignature(t *testing.T) {
	e, _, packets := secretBlock(t, "p384")
	cert := splitPackets(t, e.cert)
	found := false
	for i, p := range cert {
		if p.Tag != 13 || string(p.Body) != adSecond {
			continue
		}
		for _, s := range cert[i+1:] {
			if s.Tag != 2 {
				break
			}
			if s.Body[1] == 0x30 {
				found = true
				mustRefuse(t, "a certification revocation", joined(packets, map[int][]byte{1: p.Body, 2: s.Body}))
			}
		}
	}
	if !found {
		t.Fatal("the certificate holds no revocation of the retired user ID")
	}
}

// The binding is signed here again with the key of the primary, so that only its subpackets are wrong.
func TestParseEncryptionSecretBlockTakesOnlyTheBindingThatIsWritten(t *testing.T) {
	e, _, packets := secretBlock(t, "p384")
	key, ok := fkStdSigner(t, e.b).(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("the primary is not an ECDSA key")
	}
	written := splitPackets(t, e.binding.Packets())
	primaryBody := splitPackets(t, e.cert)[0].Body
	a := parseSig(t, written[1].Body)
	over := func(body []byte) []byte { return append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...) }
	build := func(change func(*sigSpec)) []byte {
		sp := sigSpec{
			Type: 0x18, Hashed: slices.Clone(a.Hashed), Unhashed: slices.Clone(a.Unhashed),
			Data: [][]byte{over(primaryBody), over(written[0].Body)}, Key: key,
		}
		change(&sp)
		return joined(packets, map[int][]byte{4: splitPackets(t, sp.build(t))[0].Body})
	}
	if _, _, _, err := openpgp.ParseEncryptionSecretBlock(build(func(*sigSpec) {})); err != nil {
		t.Fatalf("the control: %v", err)
	}
	flags := func(f ...byte) func(*sigSpec) { return func(sp *sigSpec) { sp.Hashed[1].Data = f } }
	// A back-signature that a reader parses; which key made it does not matter for a subkey that cannot sign.
	back := splitPackets(t, backSig(t, genKey(t), abSubAt, &key.PublicKey, fkEpoch, nil))[0].Body
	for what, change := range map[string]func(*sigSpec){
		"the flags 0x0D":        flags(0x0D),
		"the flags 0x2C":        flags(0x2C),
		"the flags 0x04":        flags(0x04),
		"two octets of flags":   flags(0x0C, 0x01),
		"an embedded signature": func(sp *sigSpec) { sp.Unhashed = append(sp.Unhashed, sub{Type: 32, Data: back}) },
		"an embedded signature in the hashed area": func(sp *sigSpec) {
			sp.Hashed = append(sp.Hashed, sub{Type: 32, Data: back})
		},
		"one more subpacket":          func(sp *sigSpec) { sp.Hashed = append(sp.Hashed, sub{Type: 30, Data: []byte{1}}) },
		"no expiry":                   func(sp *sigSpec) { sp.Hashed = slices.Delete(sp.Hashed, 2, 3) },
		"the flags not where written": func(sp *sigSpec) { sp.Hashed[0], sp.Hashed[1] = sp.Hashed[1], sp.Hashed[0] },
		"long lengths":                func(sp *sigSpec) { sp.LongLengths = true },
		"bytes after the numbers":     func(sp *sigSpec) { sp.Trailing = []byte{0} },
	} {
		mustRefuse(t, what, build(change))
	}
}

// The armour that other writers make is read by the reader of a foreign key, and is not the block.
func TestParseEncryptionSecretBlockTakesOnlyTheArmourThatIsWritten(t *testing.T) {
	_, block, _ := secretBlock(t, "ed25519")
	text := string(block)
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	head, crc, end := lines[0], lines[len(lines)-2], lines[len(lines)-1]
	b64 := strings.Join(lines[2:len(lines)-2], "")
	var narrow strings.Builder
	for rest := b64; len(rest) > 0; rest = rest[min(60, len(rest)):] {
		narrow.WriteString(rest[:min(60, len(rest))] + "\n")
	}
	for what, c := range map[string]string{
		"a header":              strings.Replace(text, "\n\n", "\nComment: x\n\n", 1),
		"CRLF":                  strings.ReplaceAll(text, "\n", "\r\n"),
		"no CRC line":           strings.Replace(text, crc+"\n", "", 1),
		"lines of 60":           head + "\n\n" + narrow.String() + crc + "\n" + end + "\n",
		"no last line feed":     strings.TrimSuffix(text, "\n"),
		"white space after it":  text + "\n",
		"a space at a line end": strings.Replace(text, "\n"+crc, " \n"+crc, 1),
	} {
		if c == text {
			t.Errorf("%s changes nothing", what)
		}
		mustRefuse(t, what, []byte(c))
	}
}

// Every cut of the packets, and every byte of them set to another value, which makes each inner length too long at its
// place, is refused.
func TestParseEncryptionSecretBlockRefusesEveryCutAndEveryChangedByte(t *testing.T) {
	e, block, _ := secretBlock(t, "ed25519")
	all := packetsOfBlock(t, block)
	for i := range all {
		mustRefuse(t, "cut", blockOf(all[:i]))
		changed := bytes.Clone(all)
		changed[i] = 0xFF
		if all[i] == 0xFF {
			changed[i] = 0xFE
		}
		scalar, _, _, err := openpgp.ParseEncryptionSecretBlock(blockOf(changed))
		if !errors.Is(err, openpgp.ErrEncryptionSecret) || scalar != nil {
			t.Errorf("byte %d of %d set to %#x: %v", i, len(all), changed[i], err)
		}
		if t.Failed() {
			return
		}
	}
	// the same for the lengths inside a packet, with the header of the packet right
	_, _, packets := secretBlock(t, "p384")
	for i, p := range packets {
		for n := range p.Body {
			mustRefuse(t, "a body cut", joined(packets, map[int][]byte{i: p.Body[:n]}))
			if t.Failed() {
				t.Fatalf("packet %d cut at %d", i, n)
			}
		}
	}
	noScalar(t, "the cuts", "", e.scalar, block)
}

// The seeds run as a normal test: no input makes the reader panic, and what it takes is the block that it was given.
func FuzzParseEncryptionSecretBlock(f *testing.F) {
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{})
	f.Add([]byte{0xC5, 0x00})
	f.Add([]byte{0xC5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 4})
	f.Add([]byte{0xC5, 0x08, 255, 0, 101, 0, 'G', 'N', 'U', 1, 0xCD, 0x00, 0xC2, 0x00, 0xC7, 0x00, 0xC2, 0x00})
	f.Add(append([]byte{0xC5, 0x20}, scalar...))
	f.Fuzz(func(t *testing.T, packets []byte) {
		for _, b := range [][]byte{packets, blockOf(packets)} {
			got, _, _, err := openpgp.ParseEncryptionSecretBlock(b)
			if (err == nil) != (got != nil) {
				t.Errorf("a scalar and an error, or neither: %v", err)
			}
		}
	})
}

// A user ID of the longest size that is read, on the largest primary, leaves the block well under the 16 KiB of the
// backup file, and the bound that is given before the signing holds.
func TestTheBlockOfTheLargestKeyFitsItsBound(t *testing.T) {
	b := fkNamed(t, "rsa4096")
	ent := b.entity(t)
	const address = "long@example.org"
	name := strings.Repeat("n", openpgp.MaxForeignUserIDBytes-len(" <"+address+">"))
	if err := ent.AddUserId(name, "", address, b.cfg); err != nil {
		t.Fatal(err)
	}
	long := name + " <" + address + ">"
	setPrimary(t, b, ent, long)
	var buf bytes.Buffer
	if err := ent.SerializePrivateWithoutSigning(&buf, b.cfg); err != nil {
		t.Fatal(err)
	}
	k := fkRead(t, buf.Bytes())
	before := k.Certificate()
	_, a := encIssuer(t, b, before)
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openpgp.NewEncryptionSubkey(scalar, abSubAt)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := openpgp.EncryptionSecretBlockMaxLen(before, fkDigest(before), s)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(rand.Reader, a, s, adTime)
	if err != nil {
		t.Fatal(err)
	}
	cert := abMerge(t, before, binding)
	block, err := openpgp.EncryptionSecretBlock(cert, fkDigest(cert), scalar)
	if err != nil {
		t.Fatal(err)
	}
	if got := splitPackets(t, packetsOfBlock(t, block))[1].Body; string(got) != long {
		t.Fatalf("the block holds a user ID of %d bytes", len(got))
	}
	if len(block) > bound || bound > 16<<10 || bound-len(block) > 1500 {
		t.Errorf("the block is %d bytes, the bound %d", len(block), bound)
	}
}

// setPrimary makes uid the one primary user ID of the entity.
func setPrimary(t testing.TB, b *fkBase, ent *pgp.Entity, uid string) {
	t.Helper()
	for text, id := range ent.Identities {
		primary := text == uid
		id.SelfSignature.IsPrimaryId = &primary
		if err := id.SelfSignature.SignUserId(id.UserId.Id, ent.PrimaryKey, ent.PrivateKey, b.cfg); err != nil {
			t.Fatal(err)
		}
	}
}

// The bound, taken before the ceremony, holds for the certificate that an extension and the binding make.
func TestTheSizeBoundHoldsOverAnExtension(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adMake(t, b)
		before := ak.k.Certificate()
		e := encMake(t, b, adTime, adTime.Add(time.Hour))
		bound, err := openpgp.EncryptionSecretBlockMaxLen(before, fkDigest(before), e.sub)
		if err != nil {
			t.Fatal(err)
		}
		block, err := openpgp.EncryptionSecretBlock(e.cert, fkDigest(e.cert), e.scalar)
		if err != nil || len(block) > bound || bound > 16<<10 {
			t.Errorf("the block is %d bytes, the bound %d: %v", len(block), bound, err)
		}
	})
}

// A key is its curve and its point: the KDF parameters make no other key.
func TestTheSameKeyWithOtherKDFParametersIsTheSameKey(t *testing.T) {
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := openpgp.NewEncryptionSubkey(scalar, adTime)
	if err != nil {
		t.Fatal(err)
	}
	body := splitPackets(t, s.Packet())[0].Body
	other := bytes.Clone(body)
	other[len(other)-2], other[len(other)-1] = 10, 9
	if !openpgp.SameKeyMaterial(body, other) {
		t.Error("another hash and cipher make another key")
	}
	moved := bytes.Clone(body)
	moved[len(moved)-5] ^= 1 // the last byte of the point
	if openpgp.SameKeyMaterial(body, moved) {
		t.Error("another point is the same key")
	}
	for n := 6; n < len(body); n++ {
		if openpgp.SameKeyMaterial(body, body[:n]) && n < len(body)-4 {
			t.Errorf("a body cut at %d is the same key", n)
		}
	}
}

// A certificate with the encryption subkey takes the next signing key, in one merge with it and in a later ceremony.
func TestASigningKeyIsBoundBesideAnEncryptionKey(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		e := encMake(t, b, adTime, adTime.Add(time.Hour))
		at := adTime.Add(time.Hour)
		_, a := encIssuer(t, b, e.before)
		signing := abBind(t, a, abRequest(t, b, abSubAt, nil).adopted("sign", at))
		for what, order := range map[string][]*openpgp.AdoptedBinding{"encryption first": {e.binding, signing}, "signing first": {signing, e.binding}} {
			k, err := fkReadCertificate(abMerge(t, e.before, order...))
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if n := len(k.Subkeys); n < 2 || k.Subkeys[n-2].Fingerprint != order[0].Fingerprint() || k.Subkeys[n-1].Fingerprint != order[1].Fingerprint() {
				t.Errorf("%s: the two subkeys are not at the end", what)
			}
		}
		_, later := encIssuer(t, b, e.cert)
		next := abBind(t, later, abRequest(t, b, abSubAt, nil).adopted("sign", at.Add(time.Hour)))
		if _, err := fkReadCertificate(abMerge(t, e.cert, next)); err != nil {
			t.Errorf("a later ceremony: %v", err)
		}
	})
}
