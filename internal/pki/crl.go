package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"slices"
	"time"
)

// The certificate revocation list of a root key: docs/reference/crl.md, "The profile", and record
// 0007, rule 13. It is built, signed and put together in three steps, as a certificate is, and one
// reader judges what was built. The relying party's checks of the page (the held list, the clock) are
// not here.

const (
	// CRLValidityMonths is how long a list is current: nextUpdate is this many calendar months after
	// thisUpdate (record 0006, rule 24).
	CRLValidityMonths = 25
	// MaxCRLEntries bounds the entries of one list. A root certifies an intermediate about once a
	// year and an entry ends with its certificate, so a real list holds a few; the bound keeps the
	// file far below the size that the PEM reader takes.
	MaxCRLEntries = 1000

	crlPEMLabel   = "X509 CRL"
	tagEnumerated = 0x0a
	tagCRLExts    = 0xa0 // [0] EXPLICIT
)

var (
	oidCRLNumber = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidCRLReason = asn1.ObjectIdentifier{2, 5, 29, 21}
)

// CRLReason is why a certificate was revoked: the reason codes of RFC 5280, section 5.3.1, that
// ritueel writes (record 0007, rule 13).
type CRLReason int

// The three reason codes of the page. There is no "unspecified".
const (
	CRLKeyCompromise        CRLReason = 1
	CRLSuperseded           CRLReason = 4
	CRLCessationOfOperation CRLReason = 5
)

// CRLEntry is one revoked certificate.
type CRLEntry struct {
	// Serial is the serial of the certificate, one of the profile ([CheckSerial]).
	Serial *big.Int
	// RevokedAt is the time of the ceremony that revoked it. A later list repeats it.
	RevokedAt time.Time
	Reason    CRLReason
	// NotAfter is the end of the certificate. An entry whose certificate ended before the time of the
	// list is left out. It is not written, so a list that was read has it zero.
	NotAfter time.Time
}

// CRLParams are the parameters of one list.
type CRLParams struct {
	// Root is the root certificate (DER) of the key that signs. It must be self-signed, a CA, have
	// cRLSign, and be on P-384.
	Root []byte
	// RootIssuedAgain says that this ceremony issues the root certificate again over the same key and
	// subject, so the end of Root is not compared with the ceremony time. Root may be the certificate
	// before: a list holds nothing of a certificate but its subject and its key.
	RootIssuedAgain bool
	// Sequence is the trust sequence of the ceremony: the CRL number.
	Sequence int64
	// CeremonyTime is thisUpdate.
	CeremonyTime time.Time
	// Previous is the newest list (DER) that this root signed before, and nil for its first one.
	Previous []byte
	// Entries are the revoked certificates, in any order. Every certificate of the list before is
	// given again, expired or not: none is dropped by leaving it out.
	Entries []CRLEntry
}

// CRL is a list that was read.
type CRL struct {
	DER        []byte
	Number     int64
	ThisUpdate time.Time
	NextUpdate time.Time
	// Entries are in the order of the list, which is the order of the serials.
	Entries []CRLEntry
}

// crlRoot is what the root certificate gives a list: its name, its key and its key identifier.
type crlRoot struct {
	subject  []byte
	key      *ecdsa.PublicKey
	id       []byte
	notAfter time.Time
}

// readCRLRoot reads a root certificate that may sign lists. An error wraps [ErrParams].
func readCRLRoot(der []byte) (crlRoot, error) {
	der, err := copyBytes(der)
	if err != nil {
		return crlRoot{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return crlRoot{}, failWith(ErrParams, "the root is not a certificate", err)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return crlRoot{}, fail(ErrParams, "the root certificate is not a CA certificate")
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return crlRoot{}, fail(ErrParams, "the root certificate may not sign lists: its key usage has no cRLSign")
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return crlRoot{}, fail(ErrParams, "the root certificate is not issued by itself")
	}
	_, point, err := spki(cert.PublicKey)
	if err != nil {
		return crlRoot{}, fail(ErrParams, "the key of the root certificate is not an ECDSA key on P-384")
	}
	key, err := p384(cert.PublicKey)
	if err != nil {
		return crlRoot{}, err
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 || !ecdsa.VerifyASN1(key, TBSDigest(cert.RawTBSCertificate), cert.Signature) {
		return crlRoot{}, fail(ErrParams, "the root certificate is not signed by its own key with ecdsa-with-SHA384")
	}
	id := keyIdentifier(point)
	if !bytes.Equal(cert.SubjectKeyId, id) {
		return crlRoot{}, fail(ErrParams, "the key identifier of the root certificate is not the one of RFC 7093, method 1")
	}
	return crlRoot{subject: cert.RawSubject, key: key, id: id, notAfter: cert.NotAfter}, nil
}

// checkCRLEntry judges what an entry holds in the list: its serial, date and reason.
func checkCRLEntry(e CRLEntry, thisUpdate time.Time) error {
	if err := CheckSerial(e.Serial); err != nil {
		return err
	}
	if err := checkTime("the revocation date", e.RevokedAt); err != nil {
		return err
	}
	if e.RevokedAt.After(thisUpdate) {
		return fail(ErrParams, "a revocation date is after the time of the list")
	}
	switch e.Reason {
	case CRLKeyCompromise, CRLSuperseded, CRLCessationOfOperation:
		return nil
	}
	return fail(ErrParams, "a reason code is not keyCompromise, superseded or cessationOfOperation")
}

// sortedEntries copies the entries, orders them by serial and refuses a serial that stands twice.
func sortedEntries(in []CRLEntry) ([]CRLEntry, error) {
	if len(in) > MaxCRLEntries {
		return nil, fail(ErrParams, "a list has more than %d entries", MaxCRLEntries)
	}
	out := slices.Clone(in)
	for i := range out {
		n, err := copySerial(out[i].Serial)
		if err != nil {
			return nil, err
		}
		if n == nil {
			return nil, fail(ErrParams, "no serial number")
		}
		out[i].Serial = n
	}
	slices.SortFunc(out, func(a, b CRLEntry) int { return a.Serial.Cmp(b.Serial) })
	for i := 1; i < len(out); i++ {
		if out[i].Serial.Cmp(out[i-1].Serial) == 0 {
			return nil, fail(ErrParams, "a serial number is in the list twice")
		}
	}
	return out, nil
}

// crlBody writes the TBSCertList (RFC 5280, section 5.1). It is the one place that does: [CRLTBS]
// writes a list with it, and the reader writes one again from what it read and accepts only the same
// bytes. The entries are in order and have been judged.
func crlBody(root crlRoot, number int64, thisUpdate time.Time, entries []CRLEntry) ([]byte, error) {
	next, err := AddMonths(thisUpdate, CRLValidityMonths)
	if err != nil {
		return nil, fail(ErrParams, "the next update is not a date that a list holds (the years 1 to 9999)")
	}
	aki, err := extension(oidAuthorityKeyID, false, authorityKeyIDValue(root.id))
	if err != nil {
		return nil, failWith(ErrParams, "the list cannot be written", err)
	}
	num, err := extension(oidCRLNumber, false, integer(big.NewInt(number)))
	if err != nil {
		return nil, failWith(ErrParams, "the list cannot be written", err)
	}
	parts := [][]byte{
		integer(big.NewInt(1)), // version 2
		algECDSAWithSHA384,
		root.subject,
		timeValue(thisUpdate),
		timeValue(next),
	}
	// A list with no entry has no revokedCertificates member at all (RFC 5280, section 5.1.2.6).
	if len(entries) > 0 {
		var revoked [][]byte
		for _, e := range entries {
			reason, err := extension(oidCRLReason, false, short(tagEnumerated, []byte{byte(e.Reason)}))
			if err != nil {
				return nil, failWith(ErrParams, "the list cannot be written", err)
			}
			revoked = append(revoked, shortSeq(integer(e.Serial), timeValue(e.RevokedAt), shortSeq(reason)))
		}
		list, err := seq(revoked...)
		if err != nil {
			return nil, failWith(ErrParams, "the list cannot be written", err)
		}
		parts = append(parts, list)
	}
	exts, err := tlv(tagCRLExts, shortSeq(aki, num))
	if err != nil {
		return nil, failWith(ErrParams, "the list cannot be written", err)
	}
	body, err := seq(append(parts, exts)...)
	if err != nil {
		return nil, failWith(ErrParams, "the list cannot be written", err)
	}
	return body, nil
}

// CRLTBS returns the DER TBSCertList of a list: version 2, ecdsa-with-SHA384, the subject of the
// root as the issuer, thisUpdate the ceremony time, nextUpdate 25 calendar months later, the entries
// in the order of their serials, the authority key identifier and the CRL number, both not critical,
// and nothing else. The same parameters give the same bytes.
//
// It refuses, with an error that wraps [ErrParams]: a root that may not sign lists; a time that is
// not in whole seconds, that is after the end of the root certificate (but see
// [CRLParams.RootIssuedAgain]), or before the time of the list before; a revocation date after the time of the list, or other than in the list before; a CRL
// number that is not positive, or not higher than in the list before; a serial that stands twice; a
// serial of the list before that is not given again.
//
// The start of the root certificate is not compared: the certificate is issued again at each ceremony
// that signs with the key (record 0007, rule 15), so a list that is copied on is older than it.
func CRLTBS(p CRLParams) ([]byte, error) {
	root, err := readCRLRoot(p.Root)
	if err != nil {
		return nil, err
	}
	if err := checkTime("the ceremony time", p.CeremonyTime); err != nil {
		return nil, err
	}
	thisUpdate := p.CeremonyTime.UTC()
	if thisUpdate.After(root.notAfter) && !p.RootIssuedAgain {
		return nil, fail(ErrParams, "the root certificate has expired at the ceremony time")
	}
	if p.Sequence <= 0 {
		return nil, fail(ErrParams, "the CRL number is not positive")
	}
	all, err := sortedEntries(p.Entries)
	if err != nil {
		return nil, err
	}
	for _, e := range all {
		if err := checkCRLEntry(e, thisUpdate); err != nil {
			return nil, err
		}
		if err := checkTime("the end of the certificate of an entry", e.NotAfter); err != nil {
			return nil, err
		}
	}
	if p.Previous != nil {
		if err := follows(p, root, thisUpdate, all); err != nil {
			return nil, err
		}
	}
	current := slices.DeleteFunc(all, func(e CRLEntry) bool { return e.NotAfter.Before(thisUpdate) })
	body, err := crlBody(root, p.Sequence, thisUpdate, current)
	if err != nil {
		return nil, err
	}
	// Nothing is signed that the reader would refuse.
	der, err := certificateOf(body, placeholderSignature)
	if err != nil {
		return nil, failWith(ErrParams, "the list cannot be written", err)
	}
	if _, _, err := readCRL(der, root); err != nil {
		return nil, rekind(ErrParams, "the list cannot be read back (a fault of this package)", err)
	}
	return body, nil
}

// follows refuses a list that does not come after the list before it.
func follows(p CRLParams, root crlRoot, thisUpdate time.Time, all []CRLEntry) error {
	prev, err := parseCRL(p.Previous, root)
	if err != nil {
		return rekind(ErrParams, "the list before is not a list of this root", err)
	}
	if p.Sequence <= prev.Number {
		return fail(ErrParams, "the CRL number is not higher than the number of the list before")
	}
	if thisUpdate.Before(prev.ThisUpdate) {
		return fail(ErrParams, "the ceremony time is before the list before")
	}
	for _, old := range prev.Entries {
		i, found := slices.BinarySearchFunc(all, old.Serial, func(e CRLEntry, n *big.Int) int { return e.Serial.Cmp(n) })
		if !found {
			return fail(ErrParams, "a certificate of the list before is missing from the entries")
		}
		if !all[i].RevokedAt.Equal(old.RevokedAt) {
			return fail(ErrParams, "a certificate of the list before has another revocation date")
		}
	}
	return nil
}

// SignCRL signs the list body tbs through s and returns the signature, a DER ECDSA-Sig-Value. As
// [SignRoot] does, it builds the body again from p and signs only when that body is tbs, byte for
// byte, and the key of the signer is the key of the root certificate; every refusal comes before the
// key is used.
func SignCRL(rnd io.Reader, s crypto.Signer, p CRLParams, tbs []byte) ([]byte, error) {
	root, err := copyBytes(p.Root)
	if err != nil {
		return nil, err
	}
	p.Root = root
	if tbs, err = copyBytes(tbs); err != nil {
		return nil, err
	}
	own, err := CRLTBS(p)
	if err != nil {
		return nil, err
	}
	r, err := readCRLRoot(p.Root)
	if err != nil {
		return nil, err
	}
	return signBody(rnd, s, r.key, own, tbs)
}

// AssembleCRL returns the DER CertificateList of a body and its signature, and only when the reader
// accepts it: a body that [CRLTBS] writes, signed by the key of the root certificate.
func AssembleCRL(tbs, signature, root []byte) ([]byte, error) {
	tbs, err := copyBytes(tbs)
	if err != nil {
		return nil, err
	}
	if signature, err = copyBytes(signature); err != nil {
		return nil, err
	}
	// The same three members as a certificate: a body, the algorithm and the signature.
	der, err := certificateOf(tbs, signature)
	if err != nil {
		return nil, failWith(ErrSignature, "the list cannot be written", err)
	}
	if _, err := ParseCRL(der, root); err != nil {
		return nil, err
	}
	return der, nil
}

// EncodeCRL is the file crl-<label>.pem: one X509 CRL in PEM armour, with LF line ends and Base64 in
// lines of 64 characters.
func EncodeCRL(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: crlPEMLabel, Bytes: der})
}

// ReadCRL reads a file that [EncodeCRL] wrote of a list of the root certificate, and judges it as
// [ParseCRL] does. Any other text than the one that ritueel writes, and every fault of the list,
// wrap [ErrSignature].
func ReadCRL(file, root []byte) (*CRL, error) {
	notOurs := fail(ErrSignature, "the file is not the file that ritueel writes: one X509 CRL block with LF line ends and lines of 64 characters")
	if len(file) > MaxRequestSize {
		return nil, notOurs
	}
	file, err := copyBytes(file)
	if err != nil {
		return nil, err
	}
	// The file must be the one text of its bytes, so what the standard reader would skip or
	// tolerate is refused by the comparison. (ReadPEMFile takes no label with a digit.)
	block, _ := pem.Decode(file)
	if block == nil || block.Type != crlPEMLabel || !bytes.Equal(EncodeCRL(block.Bytes), file) {
		return nil, notOurs
	}
	return ParseCRL(block.Bytes, root)
}

// ParseCRL reads a list and checks that it is one that ritueel builds for this root certificate, from
// its first byte to its last (the profile of docs/reference/crl.md, so no other extension, critical or
// not, and no other algorithm), and that the key of the root signed it. It does not judge the clock:
// an expired list is still a list. A fault of the root wraps [ErrParams], a fault of the list
// [ErrSignature].
func ParseCRL(der, root []byte) (*CRL, error) {
	r, err := readCRLRoot(root)
	if err != nil {
		return nil, err
	}
	if der, err = copyBytes(der); err != nil {
		return nil, err
	}
	return parseCRL(der, r)
}

func parseCRL(der []byte, root crlRoot) (*CRL, error) {
	crl, signature, err := readCRL(der, root)
	if err != nil {
		return nil, err
	}
	if err := checkSignatureForm(signature); err != nil {
		return nil, err
	}
	body, err := x509.ParseRevocationList(der)
	if err != nil || !ecdsa.VerifyASN1(root.key, TBSDigest(body.RawTBSRevocationList), signature) {
		return nil, fail(ErrSignature, "the signature does not verify with the key of the root")
	}
	return crl, nil
}

// readCRL judges everything of a list but its signature, which it returns.
func readCRL(der []byte, root crlRoot) (*CRL, []byte, error) {
	notOurs := func() (*CRL, []byte, error) {
		return nil, nil, fail(ErrSignature, "the bytes are not a list that ritueel builds (docs/reference/crl.md, the profile)")
	}
	if len(der) > MaxRequestSize {
		return notOurs()
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || list.Number == nil || !list.Number.IsInt64() || list.Number.Sign() <= 0 ||
		len(list.RevokedCertificateEntries) > MaxCRLEntries {
		return notOurs()
	}
	if !bytes.Equal(list.RawIssuer, root.subject) {
		return nil, nil, fail(ErrSignature, "the issuer of the list is not the subject of the root certificate")
	}
	crl := &CRL{DER: der, Number: list.Number.Int64(), ThisUpdate: list.ThisUpdate.UTC(), NextUpdate: list.NextUpdate.UTC()}
	for i, e := range list.RevokedCertificateEntries {
		entry := CRLEntry{Serial: e.SerialNumber, RevokedAt: e.RevocationTime.UTC(), Reason: CRLReason(e.ReasonCode)}
		if checkCRLEntry(entry, crl.ThisUpdate) != nil || (i > 0 && entry.Serial.Cmp(crl.Entries[i-1].Serial) <= 0) {
			return notOurs()
		}
		crl.Entries = append(crl.Entries, entry)
	}
	// Written again from what was read, the body and the whole list must be the same bytes: that
	// holds the version, the algorithm in both places, the next update, the extensions and their
	// order, and every encoding.
	body, err := crlBody(root, crl.Number, crl.ThisUpdate, crl.Entries)
	if err != nil || !bytes.Equal(body, list.RawTBSRevocationList) {
		return notOurs()
	}
	whole, err := certificateOf(body, list.Signature)
	if err != nil || !bytes.Equal(whole, der) {
		return notOurs()
	}
	return crl, list.Signature, nil
}
