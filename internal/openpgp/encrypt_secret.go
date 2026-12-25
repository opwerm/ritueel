package openpgp

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// This file writes and reads the block that GnuPG imports to get the private half of an encryption subkey: an armoured
// PGP PRIVATE KEY BLOCK of five packets. They are the primary as a secret key packet with NO secret (GnuPG's dummy
// stub), the primary user ID, its newest self-signature, the secret subkey, not protected inside, and its binding.
//
// The block holds the scalar in clear. Every byte buffer that this file makes for it is cleared, except the block that
// is returned, which the caller clears. No error holds a byte of the block.

// ErrEncryptionSecret marks bytes that are not the block that [EncryptionSecretBlock] writes.
var ErrEncryptionSecret = errors.New("openpgp: not the secret block of an encryption subkey")

// dummyStub is what follows the public part of the primary in the block: S2K usage 255, no cipher, the GNU S2K type 101,
// no hash, the letters "GNU" and mode 1, which says that the secret is kept elsewhere.
var dummyStub = []byte{255, 0, 101, 0, 'G', 'N', 'U', 1}

const privateBlockHead = armourDashes + "BEGIN " + foreignArmourType + armourDashes + "\n\n"
const privateBlockEnd = armourDashes + "END " + foreignArmourType + armourDashes + "\n"

// EncryptionSecretBlock returns the block for the encryption subkey of the certificate cert whose private half is
// scalar. The certificate is read against the digest that the caller holds for it, as [ReadForeignCertificate] reads it,
// and it must hold the subkey with its binding, as [MergeBindings] wrote it. The caller clears the result.
//
// It refuses with an [ErrParams] a scalar that is not clamped, a revoked primary, a certificate that has no subkey of
// that scalar, and a subkey that is revoked or not bound with the key flags 0x0C. The block is read back with
// [ParseEncryptionSecretBlock] before it is returned. Nothing is returned with an error.
func EncryptionSecretBlock(cert []byte, digest HeldDigest, scalar []byte) ([]byte, error) {
	point, err := encryptionPoint(scalar)
	if err != nil {
		return nil, err
	}
	k, err := ReadForeignCertificate(cert, digest)
	if err != nil {
		return nil, err
	}
	if err := snapUsable(&k.snap); err != nil {
		return nil, err
	}
	pkts, err := certPackets(k.cert)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(pkts, func(p certPacket) bool {
		// The body without the creation time: the algorithm, the curve, the point and the KDF.
		return p.tag == tagSubkey && len(p.body) > 5 && bytes.Equal(p.body[5:], encryptionBody(time.Unix(1, 0), point)[5:])
	})
	if at < 0 {
		return nil, fail(ErrParams, "the certificate has no encryption subkey of this scalar")
	}
	sub := pkts[at]
	fp, err := foreignFingerprint(sub.body)
	if err != nil {
		return nil, err
	}
	want := hex.EncodeToString(fp)
	if !slices.ContainsFunc(k.Subkeys, func(s ForeignSubkey) bool {
		return s.Fingerprint == want && s.InCertificate && s.Bound && !s.Revoked && s.Flags == flagEncrypt
	}) {
		return nil, fail(ErrParams, "the subkey of this scalar is revoked or is not bound for encryption")
	}
	binding := newestSignature(pkts, at, sigSubkeyBinding)
	i, ok := k.snap.primaryUserID()
	if !ok {
		return nil, fail(ErrParams, "the certificate has no primary user ID")
	}
	uid := slices.IndexFunc(pkts, func(p certPacket) bool {
		return p.tag == tagUserID && bytes.Equal(p.body, k.snap.users[i].text)
	})
	if uid < 0 {
		return nil, fail(ErrParams, "the certificate has no primary user ID")
	}
	self := newestSignature(pkts, uid, 0x10, 0x11, 0x12, sigPositiveCertification)
	if binding == nil || self == nil {
		return nil, fail(ErrParams, "a signature of the block is not in the certificate")
	}

	stub := slices.Concat(k.snap.body, dummyStub)
	secret := secretSubkeyBody(sub.body, scalar)
	defer clear(secret)
	head := header(tagSecretSubkey, len(secret))
	public := slices.Concat(wrap(tagSecretKey, stub), pkts[uid].raw, self)
	packets := make([]byte, 0, len(public)+len(head)+len(secret)+len(binding))
	packets = append(packets, public...)
	packets = append(packets, head...)
	packets = append(packets, secret...)
	packets = append(packets, binding...)
	defer clear(packets)
	out := armourPrivate(packets)

	got, read, primary, err := ParseEncryptionSecretBlock(out)
	defer clear(got)
	if err != nil || !bytes.Equal(got, scalar) || read.Fingerprint() != want || primary != hex.EncodeToString(k.snap.fp) {
		clear(out)
		return nil, fail(ErrSignature, "the secret block does not read back as it was built")
	}
	return out, nil
}

// newestSignature is the signature packet of one of the types, among those that follow the component at place at, with
// the latest creation time; of two with one time, the later one in the certificate. It is nil when there is none.
func newestSignature(pkts []certPacket, at int, types ...byte) []byte {
	var out []byte
	var newest uint32
	for _, p := range pkts[at+1 : runEnd(pkts, at)] {
		a, err := splitSig(p.body)
		if err != nil || !slices.Contains(types, a.sigType) {
			continue
		}
		if c, ok := find(a.hashed, spCreationTime); ok && len(c) == 4 && binary.BigEndian.Uint32(c) >= newest {
			out, newest = p.raw, binary.BigEndian.Uint32(c)
		}
	}
	return out
}

// secretSubkeyBody is the body of the secret subkey packet: the public body, S2K usage 0, the scalar as a
// multiprecision integer and its two-octet checksum. OpenPGP stores the number of Curve25519 big-endian, so the bytes
// of RFC 7748 are written in the reverse order. The result is a new slice for the caller to clear.
func secretSubkeyBody(pub, scalar []byte) []byte {
	reversed := bytes.Clone(scalar)
	defer clear(reversed)
	slices.Reverse(reversed)
	number := secretMPI(reversed)
	defer clear(number)
	sum := secretChecksum(number)
	out := make([]byte, 0, len(pub)+1+len(number)+2)
	out = append(out, pub...)
	out = append(out, 0) // S2K usage 0: the secret is not protected inside
	out = append(out, number...)
	return append(out, byte(sum>>8), byte(sum))
}

// armourPrivate writes the packets as one armour block of type PGP PRIVATE KEY BLOCK, in the form of
// [ArmourPublicKey]. It makes no string of them, and every buffer has its final size, so that no copy is left behind.
func armourPrivate(packets []byte) []byte {
	enc := base64.StdEncoding
	text := make([]byte, enc.EncodedLen(len(packets)))
	defer clear(text)
	enc.Encode(text, packets)
	sum := crc24Of(packets)
	crc := []byte{byte(sum >> 16), byte(sum >> 8), byte(sum)}
	out := make([]byte, 0, len(privateBlockHead)+len(text)+len(text)/armourWidth+1+6+len(privateBlockEnd))
	out = append(out, privateBlockHead...)
	for rest := text; len(rest) > 0; {
		n := min(armourWidth, len(rest))
		out = append(out, rest[:n]...)
		out = append(out, '\n')
		rest = rest[n:]
	}
	out = append(out, '=')
	out = enc.AppendEncode(out, crc)
	out = append(out, '\n')
	return append(out, privateBlockEnd...)
}

// ParseEncryptionSecretBlock reads exactly what [EncryptionSecretBlock] writes and returns the scalar, which the caller
// clears, the public subkey, and the fingerprint of the primary in 40 lower-case hexadecimal digits.
//
// It accepts one armour block of a private key with the five packets of this file, each with the shortest header, and
// nothing else. The scalar must be clamped and be the private half of the public point, and the self-signature and the
// binding, with the key flags 0x0C, must verify with the primary. Anything else is an [ErrEncryptionSecret].
func ParseEncryptionSecretBlock(block []byte) (scalar []byte, sub *EncryptionSubkey, primary string, err error) {
	bad := func(what string) ([]byte, *EncryptionSubkey, string, error) {
		return nil, nil, "", fail(ErrEncryptionSecret, "%s", what)
	}
	if len(block) > MaxForeignKeyBytes {
		return bad("the block is too long")
	}
	data, err := readForeignArmour(block)
	if err != nil {
		return bad("it is not one armour block of a private key")
	}
	defer clear(data[:cap(data)])

	var bodies [5][]byte
	rest := data
	for i, tag := range [5]byte{tagSecretKey, tagUserID, tagSignature, tagSecretSubkey, tagSignature} {
		got, body, after, err := splitPacket(rest)
		if err != nil || got != tag || !bytes.HasPrefix(rest, header(tag, len(body))) {
			return bad("the packets are not the five of the block")
		}
		bodies[i], rest = body, after
	}
	if len(rest) != 0 {
		return bad("there are bytes after the binding")
	}

	pubPrimary, ok := bytes.CutSuffix(bodies[0], dummyStub)
	if !ok {
		return bad("the primary is not a stub without its secret")
	}
	if _, err := parseForeignPublic("the primary key", pubPrimary, true, true); err != nil {
		return bad("the public part of the primary does not read")
	}
	primaryFP, err := foreignFingerprint(pubPrimary)
	if err != nil {
		return bad("the public part of the primary does not read")
	}
	pk, err := agreePublic(wrap(tagPublicKey, pubPrimary), pubPrimary, primaryFP, false)
	if err != nil {
		return bad("the public part of the primary does not read")
	}

	secret := bodies[3]
	pubLen := len(encryptionBody(time.Unix(1, 0), make([]byte, EncryptionScalarLen)))
	// The point is not zero in its first octet (it is 0x40), so every subkey body has this length. Then the S2K usage,
	// the number with its two octets of length, and the checksum.
	if len(secret) != pubLen+1+2+EncryptionScalarLen+2 || secret[pubLen] != 0 {
		return bad("the secret subkey is not an unprotected key of this form")
	}
	number := secret[pubLen+1 : len(secret)-2]
	value, after, err := readMPI(number)
	if err != nil || len(after) != 0 || len(value) != EncryptionScalarLen {
		return bad("the secret is not one number of the length of a scalar")
	}
	if binary.BigEndian.Uint16(secret[len(secret)-2:]) != secretChecksum(number) {
		return bad("the checksum of the secret is wrong")
	}
	s := bytes.Clone(value)
	slices.Reverse(s)
	keep := false
	defer func() {
		if !keep {
			clear(s)
		}
	}()
	created := time.Unix(int64(binary.BigEndian.Uint32(secret[1:5])), 0).UTC()
	sub, err = NewEncryptionSubkey(s, created)
	if err != nil || !bytes.Equal(sub.k.body, secret[:pubLen]) {
		return bad("the scalar is not clamped or is not the private half of the public key")
	}

	self, err := readSignature(wrap(tagSignature, bodies[2]))
	if err != nil || pk.VerifyUserIdSignature(string(bodies[1]), pk, self) != nil {
		return bad("the self-signature does not verify with the primary")
	}
	binding, err := readSignature(wrap(tagSignature, bodies[4]))
	if err != nil || binding.SigType != packet.SigTypeSubkeyBinding || !binding.FlagsValid ||
		!binding.FlagEncryptCommunications || !binding.FlagEncryptStorage || binding.FlagSign ||
		pk.VerifyKeySignature(sub.k.pk, binding) != nil {
		return bad("the binding does not verify or is not one for encryption")
	}
	keep = true
	return s, sub, hex.EncodeToString(primaryFP), nil
}
