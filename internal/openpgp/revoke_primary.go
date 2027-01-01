package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"time"
)

// This file puts the revocation of a primary, made ahead at its birth, into its certificate.

// KeyRevocationFile is what [ReadKeyRevocation] read from a revocation file. The zero value holds nothing. Nothing of
// it can be set from outside the package, and printing it shows no byte of the packet.
type KeyRevocationFile struct {
	packet  []byte
	reason  Reason
	issuer  string
	created time.Time
}

// Reason is the reason that the file holds.
func (r *KeyRevocationFile) Reason() Reason { return r.reason }

// Issuer is the fingerprint that the file names as its maker: 40 lower-case hexadecimal digits.
func (r *KeyRevocationFile) Issuer() string { return r.issuer }

// Created is the creation time of the signature, in UTC.
func (r *KeyRevocationFile) Created() time.Time { return r.created }

// SHA256 is the digest of the binary packet in 64 lower-case hexadecimal digits: what revocations of root.json holds
// for the reason.
func (r *KeyRevocationFile) SHA256() string {
	sum := sha256.Sum256(r.packet)
	return hex.EncodeToString(sum[:])
}

// Format writes the same words for every verb, so that no print shows the packet.
func (r KeyRevocationFile) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "revocation of %s (%s)", r.issuer, r.reason.Text)
}

// ReadKeyRevocation reads a revocation file of a primary as ritueel writes it: one armour block of the type
// [RevocationArmourType] that ends with a line feed, with one signature packet of the type 0x20 and nothing else. The
// header line "Comment: TEST ONLY" of a test key is read too. A binary packet and a block of the type PGP SIGNATURE
// are refused. [ReadSignatureFile] judges the block and its size before anything is parsed.
//
// The caller compares SHA256 with root.json, because a changed twin of an ECDSA signature verifies too.
//
// It verifies nothing: [MergeKeyRevocation] does, with the key of the certificate. A file that is not such a block is
// an [ErrSignatureFile], another signature an [ErrRevocation], and a reason that is not one of the four of the profile
// an [ErrRevocationReason]. Nothing is returned with an error.
func ReadKeyRevocation(armoured []byte) (*KeyRevocationFile, error) {
	head := []byte(armourDashes + "BEGIN " + RevocationArmourType + armourDashes + "\n")
	if !bytes.HasPrefix(armoured, head) || !bytes.HasSuffix(armoured, []byte("\n")) {
		return nil, fail(ErrSignatureFile, "the file is not one armour block of type %s that ends with a line feed", RevocationArmourType)
	}
	pkt, err := ReadSignatureFile(armoured)
	if err != nil {
		return nil, err
	}
	return keyRevocation(pkt)
}

// ReadStoredKeyRevocation reads the revocation of an adopted key as its key store gives it: the bare packet, with no
// armour. It verifies nothing, as [ReadKeyRevocation]. A fault is an [ErrRevocation] or an [ErrRevocationReason].
func ReadStoredKeyRevocation(packet []byte) (*KeyRevocationFile, error) {
	return keyRevocation(slices.Clone(packet))
}

// AddedKeyRevocation gives the revocation of the primary that after holds and before does not, when that is the whole
// difference: after is exactly what [MergeKeyRevocation] makes of before with that one packet. Every other difference,
// a second packet too, is an [ErrMerge] or the error of the merge.
func AddedKeyRevocation(before, after []byte) (*KeyRevocationFile, error) {
	differs := func() error { return fail(ErrMerge, "the certificate differs by more or less than one key revocation") }
	own, _, err := SplitCertifications(before)
	if err != nil {
		return nil, err
	}
	pkts, err := certPackets(own)
	if err != nil {
		return nil, differs()
	}
	// the primary key packet, after which the revocation stands
	at, n := len(pkts[0].raw), len(after)-len(before)
	if n <= 0 || !bytes.Equal(after[:at], before[:at]) || !bytes.Equal(after[at+n:], before[at:]) {
		return nil, differs()
	}
	r, err := keyRevocation(slices.Clone(after[at : at+n]))
	if err != nil {
		return nil, err
	}
	// after is before with these bytes after the primary key, which is what the merge writes: its refusals are what is
	// left to hold.
	if _, err := MergeKeyRevocation(before, r, r.reason); err != nil {
		return nil, err
	}
	return r, nil
}

// keyRevocation reads the facts of one revocation packet of a primary. It verifies nothing.
func keyRevocation(pkt []byte) (*KeyRevocationFile, error) {
	issuer, err := RevocationIssuer(pkt) // it holds the type to 0x20
	if err != nil {
		return nil, err
	}
	_, a, err := readRevocationPacket(pkt)
	if err != nil {
		return nil, err
	}
	reason, err := revocationReason(a)
	if err != nil {
		return nil, err
	}
	created, ok := find(a.hashed, spCreationTime)
	if !ok || len(created) != 4 {
		return nil, fail(ErrRevocation, "the hashed area has not one creation time of 4 bytes")
	}
	return &KeyRevocationFile{
		packet: pkt, reason: reason, issuer: issuer,
		created: time.Unix(int64(binary.BigEndian.Uint32(created)), 0).UTC(),
	}, nil
}

// MergeKeyRevocation puts the revocation of a primary into its certificate, directly after the primary key packet:
// before the direct-key signatures and the user IDs (RFC 9580, section 10.1.1), where GnuPG reads it. Every packet
// that stood stays, byte for byte and in its order, certifications of other keys too. cert is not changed. reason is
// the reason that the caller asks for: the file must hold it.
//
// It refuses with an [ErrMerge] a certificate that holds a key revocation already and a revocation that names another
// key, with an [ErrRevocationReason] an unknown reason and a reason that is not the one of the file, and with an
// [ErrRevocation] a revocation that [ReadRevocation] does not accept for the primary. The primary is one that ritueel
// made or one that an adoption takes. The certificate without the certifications of others is read with the reader
// of the package, before and after.
func MergeKeyRevocation(cert []byte, r *KeyRevocationFile, reason Reason) ([]byte, error) {
	if r == nil || len(r.packet) == 0 {
		return nil, fail(ErrParams, "there is no revocation")
	}
	if !profileReason(reason) {
		return nil, fail(ErrRevocationReason, "the reason asked for is not one of the four of the profile")
	}
	if r.reason != reason {
		return nil, fail(ErrRevocationReason, "the file holds the reason %s and %s is asked for", r.reason.Text, reason.Text)
	}
	// Whether the reader counts it or not.
	held, err := HoldsKeyRevocation(cert)
	if err != nil {
		return nil, err
	}
	if held {
		return nil, fail(ErrMerge, "the certificate holds a key revocation already")
	}
	own, _, err := SplitCertifications(cert)
	if err != nil {
		return nil, err
	}
	pkts, err := certPackets(own)
	if err != nil {
		return nil, fail(ErrMerge, "the certificate does not split into packets")
	}
	k, err := ReadForeignCertificate(own, HeldDigest{sum: sha256.Sum256(own)})
	if err != nil {
		return nil, err
	}
	primary, err := AdoptedPrimaryKey(k)
	if err != nil {
		return nil, err
	}
	if r.issuer != primary.Fingerprint() {
		return nil, fail(ErrMerge, "the revocation is of another key than the certificate")
	}
	if _, err := ReadRevocation(r.packet, primary); err != nil {
		return nil, err
	}
	// The first packet of a certificate is the primary key, here and in the certificate with the others' signatures.
	at := len(pkts[0].raw)
	res := slices.Concat(cert[:at], r.packet, cert[at:])
	after, _, err := SplitCertifications(res)
	if err != nil {
		return nil, err
	}
	if err := checkRevoked(after, reason); err != nil {
		return nil, err
	}
	return res, CertExtends(cert, res)
}

// HoldsKeyRevocation reports whether the certificate holds a signature of the type of a revocation of its primary,
// certifications of other keys aside. It verifies nothing.
func HoldsKeyRevocation(cert []byte) (bool, error) {
	own, _, err := SplitCertifications(cert)
	if err != nil {
		return false, err
	}
	pkts, err := certPackets(own)
	if err != nil {
		return false, fail(ErrMerge, "the certificate does not split into packets")
	}
	return slices.ContainsFunc(pkts, func(p certPacket) bool {
		if p.tag != tagSignature {
			return false
		}
		a, err := splitSig(p.body)
		return err == nil && a.sigType == sigKeyRevocation
	}), nil
}

// checkRevoked reads the certificate with the reader of the package and holds it to be revoked with the reason.
func checkRevoked(own []byte, reason Reason) error {
	k, err := ReadForeignCertificate(own, HeldDigest{sum: sha256.Sum256(own)})
	if err != nil {
		return fmt.Errorf("%w: the result is not a certificate that the reader writes: %w", ErrMerge, err)
	}
	if !k.Primary.Revoked || !slices.ContainsFunc(k.KeySignatures, func(s ForeignSignature) bool {
		return s.Type == sigKeyRevocation && s.Status.Counts() && s.HasReason && s.Reason == reason.Code
	}) {
		return fail(ErrMerge, "the certificate does not read as revoked with the reason %s", reason.Text)
	}
	return nil
}
