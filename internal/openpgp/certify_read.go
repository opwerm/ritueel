package openpgp

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"slices"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// This file reads a stored certification of another key: the one signature packet, and the file
// `vouches/openpgp-<new>-by-<signer>.pgp` of docs/reference/transitions.md. It accepts what certify.go writes and
// nothing else.

const (
	// maxOtherCertificationBody is the most bytes of the body of a certification: an RSA-4096 one is about 600.
	maxOtherCertificationBody = 1024
	// maxCertificationFile is the most bytes of a file of certifications: the key and 32 user IDs of the longest
	// size with their signatures.
	maxCertificationFile = 128 << 10
)

// ReadCertification reads one certification of the user ID userID of target by issuer. It refuses with an
// [ErrCertification]: bytes that are not one signature packet of at most 1024 bytes with the shortest new-format
// header; a signature that is not version 4, type 0x10, of the algorithm of the issuer, with SHA-384; any
// subpacket beside the creation time, the expiration time of the signature (critical) and the issuer fingerprint
// in the hashed area and the issuer key ID in the unhashed area, each once and with the shortest length; another
// issuer; a creation time before
// either key, or at or after the end of either key; an expiration time that is not 13 months; a user ID that the
// target does not have or holds revoked; and a signature that does not verify, by this package and by go-crypto.
// A revoked issuer or target, a key that certifies itself, a test key with a real one and a key that no reader made
// are refused too. It reads no
// clock: see [Certification.ValidAt]. Nothing is returned with an error.
func ReadCertification(pkt []byte, issuer, target *ForeignKey, userID string) (c *Certification, err error) {
	defer func() {
		if r := recover(); r != nil {
			c, err = nil, fail(ErrCertification, "the certification could not be read")
		}
	}()
	iss, tgt, err := certParties(issuer, target)
	if err != nil {
		return nil, fail(ErrCertification, "%v", err)
	}
	return checkCertificationOfOther(pkt, &iss, &tgt, userID, time.Time{})
}

// ReadCertificationFile reads a file that [CertificationFile] writes: the public key packet of target, then for one
// or more user IDs the user ID packet, a self-certification of it by target, and one or more certifications of it by
// issuer, each as [ReadCertification] reads it, and nothing else. The self-certification must verify with the key of
// target over that user ID, in the form that the reader of certificates writes; it need not be the newest one that
// the certificate of target holds now, so a file stays readable after target renews it. Every packet has the shortest new-format header, no user ID stands
// twice and no two certifications are over the same signed bytes. A file longer than 128 KiB is refused before it is read. Every fault is
// an [ErrCertification], and nothing is returned with it.
func ReadCertificationFile(file []byte, issuer, target *ForeignKey) (certs []*Certification, err error) {
	return readCertificationFile(file, issuer, target, false)
}

// ReadStoredCertificationFile reads a file that stands in a trust set, as [ReadCertificationFile] does, with two
// differences: the issuer and the target may be revoked since, and so may a user ID of the target, which must still
// be in its certificate. Every signature is verified all the same. Nothing that makes a certification uses it.
func ReadStoredCertificationFile(file []byte, issuer, target *ForeignKey) (certs []*Certification, err error) {
	return readCertificationFile(file, issuer, target, true)
}

func readCertificationFile(file []byte, issuer, target *ForeignKey, stored bool) (certs []*Certification, err error) {
	defer func() {
		if r := recover(); r != nil {
			certs, err = nil, fail(ErrCertification, "the file could not be read")
		}
	}()
	if len(file) == 0 || len(file) > maxCertificationFile {
		return nil, fail(ErrCertification, "the file is empty or longer than %d bytes", maxCertificationFile)
	}
	iss, tgt, err := certPartiesOf(issuer, target, stored)
	if err != nil {
		return nil, fail(ErrCertification, "%v", err)
	}
	rest := file
	next := func() (byte, []byte, []byte, error) {
		tag, body, after, err := splitPacket(rest)
		if err != nil {
			return 0, nil, nil, fail(ErrCertification, "the file is not whole packets")
		}
		raw := rest[:len(rest)-len(after)]
		if !bytes.Equal(raw, wrap(tag, body)) {
			return 0, nil, nil, fail(ErrCertification, "a packet has not the shortest header of the new format")
		}
		rest = after
		return tag, body, raw, nil
	}
	tag, body, _, err := next()
	if err != nil {
		return nil, err
	}
	if tag != tagPublicKey || !bytes.Equal(body, tgt.ident.body) {
		return nil, fail(ErrCertification, "the file does not start with the key of the target")
	}
	// seen are the user ID packets, by their whole bytes, and signed the certifications, by the bytes that they sign
	seen := map[string]bool{}
	signed := map[[sha256.Size]byte]bool{}
	for len(rest) > 0 {
		tag, text, uid, err := next()
		if err != nil {
			return nil, err
		}
		if tag != tagUserID || seen[string(uid)] {
			return nil, fail(ErrCertification, "a user ID packet is missing, or a user ID stands twice")
		}
		seen[string(uid)] = true
		tag, _, self, err := next()
		if err != nil {
			return nil, err
		}
		if tag != tagSignature || !isSelfCertification(tgt.ident.body, text, self) {
			return nil, fail(ErrCertification, "a user ID has not a self-certification of the target after it")
		}
		n := 0
		for ; len(rest) > 0; n++ {
			if tag, _, _, err := splitPacket(rest); err == nil && tag == tagUserID {
				break
			}
			tag, _, raw, err := next()
			if err != nil {
				return nil, err
			}
			if tag != tagSignature {
				return nil, fail(ErrCertification, "a packet is not a certification")
			}
			c, err := checkCertificationOfOther(raw, &iss, &tgt, string(text), time.Time{})
			if err != nil {
				return nil, err
			}
			if signed[c.tbs] {
				return nil, fail(ErrCertification, "a certification stands twice")
			}
			signed[c.tbs] = true
			c.self = bytes.Clone(self)
			certs = append(certs, c)
		}
		if n == 0 {
			return nil, fail(ErrCertification, "a user ID has no certification")
		}
	}
	if len(certs) == 0 {
		return nil, fail(ErrCertification, "the file holds no certification")
	}
	return certs, nil
}

// selfCertificationTypes are the types of a certification of a user ID.
var selfCertificationTypes = []byte{0x10, 0x11, 0x12, sigPositiveCertification}

// userIDAt is the place of the user ID packet with this text in the packets of a certificate, or -1.
func userIDAt(pkts []certPacket, text []byte) int {
	return slices.IndexFunc(pkts, func(p certPacket) bool { return p.tag == tagUserID && bytes.Equal(p.body, text) })
}

// isSelfCertification tells whether sig is a self-certification of the user ID by the primary key with this public
// key packet body: the certificate of the key, the user ID and sig alone is read by the reader of certificates, which
// writes a signature back only when it verifies with that key. The bytes that it writes must be the bytes given.
func isSelfCertification(primaryBody, text, sig []byte) bool {
	alone := slices.Concat(wrap(tagPublicKey, primaryBody), wrap(tagUserID, text), sig)
	w, err := walkForeign(alone, true)
	if err != nil {
		return false
	}
	k, err := keyFromWalk(w)
	return err == nil && bytes.Equal(k.cert, alone)
}

// newestSelfCertification is the newest self-certification of the user ID in the certificate, or nil.
func newestSelfCertification(cert, text []byte) []byte {
	pkts, err := certPackets(cert)
	if err != nil {
		return nil
	}
	at := userIDAt(pkts, text)
	if at < 0 {
		return nil
	}
	return bytes.Clone(newestSignature(pkts, at, selfCertificationTypes...))
}

// checkCertificationOfOther is the one check of a certification of another key, for [Certify] and for the readers.
// issuerEnd is zero for a reader, and the end that the issuer gets in the ceremony that signs, when it gets one.
func checkCertificationOfOther(pkt []byte, iss, tgt *certParty, userID string, issuerEnd time.Time) (*Certification, error) {
	tag, body, rest, err := splitPacket(pkt)
	if err != nil || tag != tagSignature || len(rest) != 0 {
		return nil, fail(ErrCertification, "the bytes are not one signature packet")
	}
	if len(body) > maxOtherCertificationBody {
		return nil, fail(ErrCertification, "the certification is longer than %d bytes", maxOtherCertificationBody)
	}
	if !bytes.Equal(pkt, wrap(tagSignature, body)) {
		return nil, fail(ErrCertification, "the header of the packet is not the shortest one of the new format")
	}
	if err := scanAreasOf(ErrCertification, body); err != nil {
		return nil, err
	}
	a, err := splitSig(body)
	if err != nil {
		return nil, fail(ErrCertification, "the signature is not a version 4 signature that reads to its end")
	}
	if a.sigType != sigGenericCertification || a.algo != iss.pub.algo || a.hash != hashSHA384 {
		return nil, fail(ErrCertification, "the signature is not a type 0x10 signature of the algorithm of the issuer with SHA-384")
	}
	created, expires, err := checkOtherCertificationShape(a, iss.ident)
	if err != nil {
		return nil, err
	}
	// Nothing signs the unhashed area or the lengths of its subpackets, so only the bytes that certify.go writes
	// are taken: anyone could make another packet of the same certification.
	_, id := issuerSubpackets(&iss.snap)
	if !bytes.Equal(body[len(a.fields)+2:len(body)-len(a.rest)], encodeArea([]subpacket{id})) ||
		!bytes.Equal(a.fields[6:], encodeArea(a.hashed)) {
		return nil, fail(ErrCertification, "a subpacket has not the shortest form of its length")
	}
	if err := checkCertificationTime(iss, tgt, created, issuerEnd); err != nil {
		return nil, fail(ErrCertification, "%v", err)
	}
	if end, err := certificationEnd(created); err != nil || !end.Equal(expires) {
		return nil, fail(ErrCertification, "the certification does not end %d months after it was made", certificationMonths)
	}
	if !liveUserID(&tgt.snap, userID) && (!tgt.stored || !hasUserID(&tgt.snap, userID)) {
		return nil, fail(ErrCertification, "the user ID is not a live user ID of the target")
	}
	tbs, err := tbsOfPacket(userIDData(&tgt.snap, []byte(userID)), body)
	if err != nil {
		return nil, fail(ErrCertification, "the signature fields are damaged")
	}
	digest := sha512.Sum384(tbs)
	if len(a.rest) < 2 || !bytes.Equal(a.rest[:2], digest[:2]) {
		return nil, fail(ErrCertification, "the hash tag of the signature is not the start of its digest")
	}
	if err := verifyPlanned(iss.pub, digest[:], a.rest[2:]); err != nil {
		return nil, fail(ErrCertification, "the signature does not verify with the key of the issuer over the key and the user ID of the target")
	}
	if err := readCertificationAgain(pkt, created, iss.ident, tgt.ident, userID); err != nil {
		return nil, err
	}
	self := newestSelfCertification(tgt.cert, []byte(userID))
	if self == nil {
		return nil, fail(ErrCertification, "the target has no self-certification of the user ID")
	}
	return &Certification{
		sig: bytes.Clone(pkt), text: []byte(userID), self: self,
		issuer: bytes.Clone(iss.ident.fp), target: bytes.Clone(tgt.ident.fp), targetBody: bytes.Clone(tgt.ident.body),
		created: created, expires: expires, tbs: sha256.Sum256(tbs),
	}, nil
}

// checkOtherCertificationShape holds the subpackets to the set of certify.go and returns the two times.
func checkOtherCertificationShape(a sigAreas, issuer *key) (created, expires time.Time, err error) {
	bad := func(what string) (time.Time, time.Time, error) {
		return time.Time{}, time.Time{}, fail(ErrCertification, "%s", what)
	}
	if len(a.hashed) != 3 || len(a.unhashed) != 1 {
		return bad("the areas have not exactly three subpackets and one")
	}
	for _, sp := range a.hashed {
		if sp.critical != (sp.typ == spSigExpiration) {
			return bad("a subpacket has the wrong critical bit")
		}
	}
	at, ok := find(a.hashed, spCreationTime)
	if !ok || len(at) != 4 {
		return bad("the hashed area has not one creation time of 4 bytes")
	}
	life, ok := find(a.hashed, spSigExpiration)
	if !ok || len(life) != 4 || binary.BigEndian.Uint32(life) == 0 {
		return bad("the hashed area has not one expiration time of the signature of 4 bytes that is not zero")
	}
	fp, ok := find(a.hashed, spIssuerFingerprint)
	if !ok || !bytes.Equal(fp, append([]byte{4}, issuer.fp...)) {
		return bad("the hashed area has not one issuer fingerprint that is the fingerprint of the issuer")
	}
	id, ok := find(a.unhashed, spIssuerKeyID)
	if !ok || a.unhashed[0].critical || !bytes.Equal(id, issuer.keyID) {
		return bad("the unhashed area has not exactly the issuer key ID of the issuer")
	}
	created = time.Unix(int64(binary.BigEndian.Uint32(at)), 0).UTC()
	return created, created.Add(time.Duration(binary.BigEndian.Uint32(life)) * time.Second), nil
}

// readCertificationAgain has go-crypto read the packet and verify it with the key of the issuer over the key of
// the target and the user ID.
func readCertificationAgain(pkt []byte, created time.Time, issuer, target *key, userID string) error {
	p, err := packet.Read(bytes.NewReader(pkt))
	if err != nil {
		return fail(ErrCertification, "the certification is not read by a second reader")
	}
	sig, ok := p.(*packet.Signature)
	if !ok || byte(sig.SigType) != sigGenericCertification || sig.Hash != crypto.SHA384 || !sig.CreationTime.Equal(created) ||
		sig.SigLifetimeSecs == nil || !bytes.Equal(sig.IssuerFingerprint, issuer.fp) {
		return fail(ErrCertification, "a second reader does not read the certification as it is here")
	}
	if err := issuer.pk.VerifyUserIdSignature(userID, target.pk, sig); err != nil {
		return fail(ErrCertification, "the certification does not verify with the second reader")
	}
	return nil
}
