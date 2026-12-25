package openpgp

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// This file puts certifications of another key where they are stored: into the certificate of the target, or into a
// file of their own. It says nothing about where either of them is published.
//
// A certificate with a certification of another key in it is not one that [ReadForeignCertificate] or [ReadKeyring]
// reads: each holds only what the primary itself signed. So a ceremony keeps the certificate that it reads apart from
// the merged one.

// MergeCertifications puts certifications into the certificate of their target, each after the last signature of its
// user ID, those of one user ID in the order given. The certificate may hold certifications already. Every packet of
// it stays, in its order. It refuses with an [ErrCertification] a certificate that is not the whole packets of a
// public key with the shortest headers, a certification of another primary than the certificate's, a user ID that the
// certificate does not have, a certification that is given twice or that the certificate has already, and a result
// longer than [MaxForeignKeyBytes]. With no certification, or one that neither [Certify] nor a reader made, it is an
// [ErrParams]. Two certifications over the same signed bytes are one, whatever else differs. The signatures that the certificate holds already are not verified. Nothing is returned with an error.
func MergeCertifications(cert []byte, certs ...*Certification) ([]byte, error) {
	if err := checkCertifications(certs); err != nil {
		return nil, err
	}
	if len(cert) == 0 || len(cert) > MaxForeignKeyBytes {
		return nil, fail(ErrCertification, "the certificate is empty or longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	if err := checkCertificateFraming(cert); err != nil {
		return nil, fail(ErrCertification, "the certificate: %v", err)
	}
	pkts, err := certPackets(cert)
	if err != nil {
		return nil, fail(ErrCertification, "the certificate does not split into packets")
	}
	seen := signedInCertificate(pkts)
	after := make(map[int][][]byte)
	for i, c := range certs {
		if !bytes.Equal(pkts[0].body, c.targetBody) {
			return nil, fail(ErrCertification, "certification %d is of another key than the certificate", i)
		}
		at := userIDAt(pkts, c.text)
		if at < 0 {
			return nil, fail(ErrCertification, "the certificate does not have the user ID of certification %d", i)
		}
		if seen[c.tbs] {
			return nil, fail(ErrCertification, "certification %d, or another signature over the same bytes, is in the certificate already or is given twice", i)
		}
		seen[c.tbs] = true
		end := runEnd(pkts, at)
		after[end] = append(after[end], c.sig)
	}
	var out []byte
	for i := 0; i <= len(pkts); i++ {
		for _, sig := range after[i] {
			out = append(out, sig...)
		}
		if i < len(pkts) {
			out = append(out, pkts[i].raw...)
		}
	}
	if len(out) > MaxForeignKeyBytes {
		return nil, fail(ErrCertification, "the result is longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	if err := CertExtends(cert, out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkCertifications refuses no certification, a nil one and one that was not made here.
func checkCertifications(certs []*Certification) error {
	if len(certs) == 0 || slices.Contains(certs, nil) {
		return fail(ErrParams, "there is no certification, or one is nil")
	}
	for i, c := range certs {
		if len(c.sig) == 0 {
			return fail(ErrParams, "certification %d is empty: neither Certify nor a reader made it", i)
		}
	}
	return nil
}

// signedInCertificate are the digests of the bytes that the signatures on the user IDs of a certificate sign, as
// [Certification.SignedSHA256] gives them.
func signedInCertificate(pkts []certPacket) map[[sha256.Size]byte]bool {
	seen := map[[sha256.Size]byte]bool{}
	key := &fkSnapshot{body: pkts[0].body}
	for at, p := range pkts {
		if p.tag != tagUserID {
			continue
		}
		data := userIDData(key, p.body)
		for _, s := range pkts[at+1 : runEnd(pkts, at)] {
			if tbs, err := tbsOfPacket(data, s.body); s.tag == tagSignature && err == nil {
				seen[sha256.Sum256(tbs)] = true
			}
		}
	}
	return seen
}

// signedAt is the creation time of a signature packet, or zero when it has none.
func signedAt(pkt []byte) uint32 {
	_, body, _, err := splitPacket(pkt)
	if err != nil {
		return 0
	}
	a, err := splitSig(body)
	if err != nil {
		return 0
	}
	t, ok := find(a.hashed, spCreationTime)
	if !ok || len(t) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(t)
}

// CertificationFile writes certifications of one issuer over one target as a file of their own, binary
// (docs/reference/transitions.md, "The OpenPGP certification"): the public key packet of the target, then for each
// user ID, in the order given, its packet, the newest self-certification of it that the certifications carry, and its
// certifications in the order given. The self-certification is there because GnuPG leaves out a user ID without one.
// It refuses with an [ErrParams] no certification, one that neither [Certify] nor a reader made, two issuers, two
// targets and two certifications over the same signed bytes.
// [ReadCertificationFile] reads the result.
func CertificationFile(certs ...*Certification) ([]byte, error) {
	if err := checkCertifications(certs); err != nil {
		return nil, err
	}
	first := certs[0]
	out := wrap(tagPublicKey, first.targetBody)
	seen := make(map[[sha256.Size]byte]bool, len(certs))
	var texts []string
	byText := map[string][]*Certification{}
	for _, c := range certs {
		if !bytes.Equal(c.issuer, first.issuer) || !bytes.Equal(c.targetBody, first.targetBody) {
			return nil, fail(ErrParams, "a file holds the certifications of one issuer over one key")
		}
		if seen[c.tbs] {
			return nil, fail(ErrParams, "a certification, or another signature over the same bytes, is given twice")
		}
		seen[c.tbs] = true
		if byText[string(c.text)] == nil {
			texts = append(texts, string(c.text))
		}
		byText[string(c.text)] = append(byText[string(c.text)], c)
	}
	for _, text := range texts {
		group := byText[text]
		self := slices.MaxFunc(group, func(a, b *Certification) int { return cmp.Compare(signedAt(a.self), signedAt(b.self)) }).self
		out = append(out, wrap(tagUserID, []byte(text))...)
		out = append(out, self...)
		for _, c := range group {
			out = append(out, c.sig...)
		}
	}
	if len(out) > maxCertificationFile {
		return nil, fail(ErrParams, "the file is longer than %d bytes", maxCertificationFile)
	}
	return out, nil
}
