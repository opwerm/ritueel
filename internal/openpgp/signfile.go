package openpgp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"
)

// This file signs one file with a signing key: a subkey that a main key bound for signing. The private half is
// somewhere else, behind a [crypto.Signer]. The public key file says whether the key may sign now, and it is judged
// before anything is signed.

const sigBinary = 0x00 // a detached signature of a file (RFC 9580, section 5.2.1)

// SigningKeyCode is the reason code of a [SigningKeyRefusal].
type SigningKeyCode string

// The reasons why a key does not sign a file.
const (
	CodePublicKeyFile     SigningKeyCode = "public-key-file"
	CodeSigningKeyMissing SigningKeyCode = "signing-key-missing"
	CodeSigningKeyUnbound SigningKeyCode = "signing-key-unbound"
	CodeSigningKeyRevoked SigningKeyCode = "signing-key-revoked"
	CodeSigningKeyEnded   SigningKeyCode = "signing-key-ended"
	CodeMainKey           SigningKeyCode = "main-key"
	CodeMainKeyRevoked    SigningKeyCode = "main-key-revoked"
	CodeMainKeyEnded      SigningKeyCode = "main-key-ended"
	CodeClockBehind       SigningKeyCode = "clock-behind"
)

// SigningKeyRefusal is why [ReadSigningKey] refuses a key. Its text is fixed words: no user ID and no byte of the file.
type SigningKeyRefusal struct {
	Code   SigningKeyCode
	Detail string
	cause  error
}

func (r *SigningKeyRefusal) Error() string { return "openpgp: " + r.Detail }

// Unwrap returns the fault of the file, when the file is what was refused.
func (r *SigningKeyRefusal) Unwrap() error { return r.cause }

func refuseKey(code SigningKeyCode, detail string) error {
	return &SigningKeyRefusal{Code: code, Detail: detail}
}

// SigningKey is a signing key that may sign a file at one moment. Only [ReadSigningKey] makes one.
type SigningKey struct {
	k    *key
	main string
	at   time.Time
}

// PublicKey is a copy of the public key.
func (s *SigningKey) PublicKey() *ecdsa.PublicKey { return (&Subkey{k: s.k}).PublicKey() }

// Fingerprint is the fingerprint of the signing key, in lower-case hexadecimal.
func (s *SigningKey) Fingerprint() string { return hex.EncodeToString(s.k.fp) }

// MainKey is the fingerprint of the main key that the signing key belongs to.
func (s *SigningKey) MainKey() string { return s.main }

// At is the moment that the key was judged for, and the time that a signature carries.
func (s *SigningKey) At() time.Time { return s.at }

// ReadSigningKey finds the signing key with the fingerprint in a public key file, and refuses one that may not sign at
// the time now. The file is binary or one armour block, and holds one or more public keys.
//
// The key must be a P-384 subkey, bound by its main key for signing and nothing else, with a back-signature that
// verifies. Neither it nor its main key may be revoked or have ended. A revocation that cannot be read, or that names
// another key as its maker, counts as one: nobody here can say that it does not hold. A revocation counts whatever its
// reason and date, because a signing key that was once ended signs nothing new. A key that several main keys bind
// passes when one of them lets it sign, unless a main key has revoked it.
//
// A refusal is a *[SigningKeyRefusal].
func ReadSigningKey(file []byte, fingerprint string, now time.Time) (s *SigningKey, err error) {
	defer func() {
		if r := recover(); r != nil {
			s, err = nil, refuseFile(errFrame)
		}
	}()
	want, err := hex.DecodeString(strings.ToLower(fingerprint))
	if err != nil || len(want) != 20 {
		return nil, fail(ErrParams, "the fingerprint is not 40 hexadecimal digits")
	}
	at := now.UTC().Truncate(time.Second)
	if err := checkTime("the time of the signature", at); err != nil {
		return nil, err
	}
	keys, err := readPublicKeys(file)
	if err != nil {
		return nil, refuseFile(err)
	}
	return chooseSigningKey(keys, want, at)
}

func refuseFile(cause error) error {
	detail := "the file is not public keys that can be read"
	switch {
	case errors.Is(cause, ErrForeignArmour):
		detail = "the file is not one armour block of type " + publicArmourType
	case errors.Is(cause, ErrForeignSelfSignature):
		detail = "a main key of the file has no user ID with a valid signature of its own"
	case errors.Is(cause, ErrForeignAlgorithm), errors.Is(cause, ErrForeignVersion):
		detail = "a main key of the file is not of a kind that is read here"
	case errors.Is(cause, ErrForeignLimit):
		detail = "the file passes a limit of the reader"
	}
	return &SigningKeyRefusal{Code: CodePublicKeyFile, Detail: detail, cause: cause}
}

// publicKey is one main key of the file, with what its signatures say.
type publicKey struct {
	walk *fkWalk
	view *ForeignKey
}

func readPublicKeys(file []byte) ([]publicKey, error) {
	if len(file) == 0 || len(file) > MaxForeignKeyBytes {
		return nil, fail(ErrForeignLimit, "the file is empty or longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	data := bytes.Clone(file)
	if bytes.HasPrefix(file, []byte(armourLine)) {
		var err error
		if data, err = readKeyArmour(file, publicArmourType); err != nil {
			return nil, err
		}
	}
	parts, err := splitPublicKeys(data)
	if err != nil {
		return nil, err
	}
	keys := make([]publicKey, 0, len(parts))
	for _, part := range parts {
		w, err := walkForeign(part, true)
		if err != nil {
			return nil, err
		}
		k, err := keyFromWalk(w)
		if err != nil {
			return nil, err
		}
		keys = append(keys, publicKey{walk: w, view: k})
	}
	return keys, nil
}

// splitPublicKeys cuts the packets before each main key.
func splitPublicKeys(data []byte) ([][]byte, error) {
	var parts [][]byte
	start := 0
	for at, n := 0, 1; at < len(data); n++ {
		if n > MaxForeignPackets {
			return nil, fail(ErrForeignLimit, "the file has more than MaxForeignPackets (%d) packets", MaxForeignPackets)
		}
		tag, raw, _, _, err := splitForeignPacket(data[at:], n)
		if err != nil {
			return nil, err
		}
		if tag == tagPublicKey && at > start {
			parts, start = append(parts, data[start:at]), at
		}
		at += len(raw)
	}
	parts = append(parts, data[start:])
	if len(parts) > MaxKeyringCertificates {
		return nil, fail(ErrForeignLimit, "the file has more than MaxKeyringCertificates (%d) main keys", MaxKeyringCertificates)
	}
	return parts, nil
}

func chooseSigningKey(keys []publicKey, want []byte, at time.Time) (*SigningKey, error) {
	for _, k := range keys {
		if k.view.Primary.Fingerprint == hex.EncodeToString(want) {
			return nil, refuseKey(CodeMainKey, "the fingerprint is that of a main key, and a main key signs no file")
		}
	}
	var good *SigningKey
	var first error
	for _, k := range keys {
		i, err := k.find(want)
		if err != nil {
			return nil, err
		}
		if i < 0 {
			continue
		}
		s, err := k.judge(i, at)
		var r *SigningKeyRefusal
		if errors.As(err, &r) && r.Code == CodeSigningKeyRevoked {
			return nil, err // whatever another main key says of it
		}
		if err != nil && first == nil {
			first = err
		}
		if err == nil && good == nil {
			good = s
		}
	}
	switch {
	case good == nil && first == nil:
		return nil, refuseKey(CodeSigningKeyMissing, "no subkey of the file has the fingerprint of the signing key")
	case good == nil:
		return nil, first
	}
	for _, k := range keys {
		if _, point, err := readKeyBody(k.walk.primaryBody); err == nil && bytes.Equal(point, good.point()) {
			return nil, refuseKey(CodeMainKey, "the signing key is the same key as a main key of the file")
		}
	}
	return good, nil
}

func (s *SigningKey) point() []byte {
	_, point, _ := readKeyBody(s.k.body)
	return point
}

// find returns the place of the subkey, or -1. A subkey that stands twice under one main key has two sets of
// signatures, and which one counts is not guessed.
func (p publicKey) find(want []byte) (int, error) {
	found := -1
	for i, s := range p.walk.subs {
		if !bytes.Equal(s.fp, want) {
			continue
		}
		if found >= 0 {
			return -1, refuseFile(fail(ErrForeignForm, "the subkey stands twice under one main key"))
		}
		found = i
	}
	return found, nil
}

// judge says whether subkey i may sign at the time at. What holds for ever comes first, and a clock that may be wrong
// comes last.
func (p publicKey) judge(i int, at time.Time) (*SigningKey, error) {
	sub := p.view.Subkeys[i]
	basis := p.view.SigningBasis()
	for _, err := range []error{
		subkeyRevoked(sub), mainKeyRevoked(p.view, basis), boundToSign(sub), mainKeyEnded(basis, at), subkeyEnded(sub, at),
	} {
		if err != nil {
			return nil, err
		}
	}
	if basis.Newest.After(at) || p.view.Primary.Created.After(at) || sub.Created.After(at) {
		return nil, refuseKey(CodeClockBehind, "the public key file holds a key or a signature that is newer than the clock of this machine")
	}
	k, err := readSubkey(p.walk.subs[i].pubPacket)
	if err != nil {
		return nil, refuseKey(CodeSigningKeyUnbound, "the signing key is not an ECDSA key on P-384")
	}
	return &SigningKey{k: k, main: p.view.Primary.Fingerprint, at: at}, nil
}

func subkeyRevoked(sub ForeignSubkey) error {
	revoked := sub.Revoked || sub.UnreadableRevocations > 0 || sub.OtherRevocations > 0
	for _, s := range sub.Signatures {
		revoked = revoked || (s.Type == sigSubkeyRevoke && s.Status.Counts())
	}
	if revoked {
		return refuseKey(CodeSigningKeyRevoked, "the file holds a revocation of the signing key")
	}
	return nil
}

func mainKeyRevoked(k *ForeignKey, basis ForeignBasis) error {
	switch {
	case k.Primary.Revoked || k.UnreadableRevocations > 0 || k.OtherKeyRevocations > 0:
		return refuseKey(CodeMainKeyRevoked, "the file holds a revocation of the main key of the signing key")
	case !basis.ExpiryAny:
		return refuseKey(CodeMainKeyRevoked, "every user ID of the main key of the signing key is revoked")
	}
	return nil
}

func boundToSign(sub ForeignSubkey) error {
	switch {
	case !sub.Bound || !sub.InCertificate:
		return refuseKey(CodeSigningKeyUnbound, "no signature of the main key binds the signing key, with a back-signature of the signing key that verifies")
	case sub.WeakHash:
		return refuseKey(CodeSigningKeyUnbound, "the signature that binds the signing key is made with SHA-1")
	case sub.Flags != flagSign:
		return refuseKey(CodeSigningKeyUnbound, "the key is not bound for signing and nothing else")
	}
	return nil
}

// ended says whether an end has come. A key has ended at the instant of its end. The zero time is no end.
func ended(end, at time.Time) bool { return !end.IsZero() && !at.Before(end) }

func mainKeyEnded(basis ForeignBasis, at time.Time) error {
	switch {
	case ended(basis.ExpiryEarliest, at):
		return refuseKey(CodeMainKeyEnded, "the main key of the signing key has ended")
	case basis.ExpiryMarked:
		return refuseKey(CodeMainKeyEnded, "a signature of the main key on itself has an end of its own, which is not judged here")
	}
	return nil
}

func subkeyEnded(sub ForeignSubkey, at time.Time) error {
	if ended(sub.Expires, at) {
		return refuseKey(CodeSigningKeyEnded, "the signing key has ended")
	}
	for _, s := range sub.Signatures {
		if s.Type == sigSubkeyBinding && s.Status.Counts() && s.Created.Equal(sub.BoundAt) && ended(s.Expires, at) {
			return refuseKey(CodeSigningKeyEnded, "the signature that binds the signing key has ended")
		}
	}
	return nil
}

// SignFile makes the detached signature of what r gives, as one armour block of type PGP SIGNATURE: version 4, type
// 0x00, ECDSA on P-384 with SHA-384, the time of the key's judgement, and the two issuer subpackets of record 0009,
// rule 8. The digest is made here and s gets only the digest. Nothing is returned before the signature was read back
// and verified with the public key of the file, over what r gave.
//
// An error of r is returned as it is. A fault of the signature is an [ErrSignature], with the signer's error inside.
func SignFile(r io.Reader, s crypto.Signer, k *SigningKey) ([]byte, error) {
	if k == nil || k.k == nil || isNil(s) || isNil(r) {
		return nil, fail(ErrParams, "a file, a signer and a key that was judged are needed")
	}
	h := sha512.New384()
	if _, err := io.Copy(h, r); err != nil {
		return nil, fmt.Errorf("openpgp: the file cannot be read to its end: %w", err)
	}
	again, err := cloneHash(h)
	if err != nil {
		return nil, err
	}
	pkt, err := signHashed(h, s, k)
	if err != nil {
		return nil, err
	}
	sig, err := readBack(pkt, k.k)
	if err != nil {
		return nil, err
	}
	if sig.SigType != sigBinary || !sig.CreationTime.Equal(k.at) || k.k.pk.VerifySignature(again, sig) != nil {
		return nil, fail(ErrSignature, "the finished signature does not read back as the signature of the file")
	}
	out, err := writeSignatureArmour(sigArmourType, nil, pkt)
	if err != nil {
		return nil, fail(ErrSignature, "the armour cannot be written")
	}
	return append(out, '\n'), nil
}

// cloneHash copies the state of a hash, so that the file is read once and what is verified is what was signed.
func cloneHash(h hash.Hash) (hash.Hash, error) {
	c, ok := h.(hash.Cloner)
	if !ok {
		return nil, fail(ErrSignature, "the hash of the file cannot be copied")
	}
	return c.Clone()
}

// signHashed signs a file whose bytes h has already, and returns the signature packet.
func signHashed(h hash.Hash, s crypto.Signer, k *SigningKey) ([]byte, error) {
	sk := signKey{algo: algoECDSA, ec: k.k.ec}
	fields, covered, unhashed, err := signedBytes(sk, sigSpec{
		sigType:  sigBinary,
		hashed:   []subpacket{{typ: spCreationTime, data: u32(unixU32(k.at))}, k.k.issuerFingerprint()},
		unhashed: []subpacket{k.k.issuerKeyID()},
	})
	if err != nil {
		return nil, err
	}
	h.Write(covered)
	digest := h.Sum(nil)
	raw, err := callSigner(s, nil, bytes.Clone(digest), sk.opts())
	if err != nil {
		return nil, err
	}
	vals, err := sk.values(digest, raw)
	if err != nil {
		return nil, err
	}
	return wrap(tagSignature, signatureBody(fields, unhashed, digest, vals)), nil
}
