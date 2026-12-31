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
	"strings"
	"time"
)

// The X.509 cross-certificate, with which an active root key vouches for an added one: record 0007,
// rules 7 and 9, and docs/reference/transitions.md, "The X.509 cross-certificate". It is built,
// signed and put together in three steps, as a certificate is, and one reader judges what was built.
// It is no trust anchor and goes into no CA bundle; where it is stored is the caller's.

// CrossValidityMonths is how long a cross-certificate lasts: 13 calendar months from the ceremony
// time (record 0007, rule 7). Each yearly ceremony of an overlap makes it again.
const CrossValidityMonths = 13

const certificatePEMLabel = "CERTIFICATE"

// CrossParams are the parameters of one cross-certificate. Both roots are given as their root
// certificates, so that a name and a key never come from two places.
type CrossParams struct {
	// Signer is the root certificate (DER) of the key that vouches. That this key is active is the
	// caller's to know.
	Signer []byte
	// SignerIssuedAgain says that this ceremony issues the certificate of the signing root again over the
	// same key and subject, so the end of Signer is not compared with the ceremony time, as for a list
	// ([CRLParams.RootIssuedAgain]).
	SignerIssuedAgain bool
	// Root is the root certificate (DER) of the added key. Its subject and its public key go into the
	// cross-certificate.
	Root []byte
	// CeremonyTime is notBefore.
	CeremonyTime time.Time
	// Serial is a new serial of the profile ([NewSerial]).
	Serial *big.Int
}

// CrossCertificate is a cross-certificate that was read.
type CrossCertificate struct {
	DER       []byte
	Serial    *big.Int
	NotBefore time.Time
	NotAfter  time.Time
}

// rootCertificate is what a root certificate gives a cross-certificate.
type rootCertificate struct {
	subject  []byte
	spki     []byte
	key      *ecdsa.PublicKey
	id       []byte
	serial   *big.Int
	notAfter time.Time
	test     bool
}

// readRootCertificate reads a certificate that is, byte for byte, a root that [RootTBS] writes and
// whose own key signed it. An error wraps [ErrParams] and names the root by what.
func readRootCertificate(what string, der []byte) (rootCertificate, error) {
	var none rootCertificate
	refuse := fail(ErrParams, "%s is not a root certificate that ritueel builds, signed by its own key", what)
	if len(der) > MaxRequestSize {
		return none, refuse
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return none, failWith(ErrParams, what+" is not a certificate", err)
	}
	info, err := readBody(cert.RawTBSCertificate, ErrParams)
	if err != nil || !info.root || checkSignatureForm(cert.Signature) != nil ||
		!ecdsa.VerifyASN1(info.key, TBSDigest(cert.RawTBSCertificate), cert.Signature) {
		return none, refuse
	}
	whole, err := certificateOf(cert.RawTBSCertificate, cert.Signature)
	if err != nil || !bytes.Equal(whole, der) {
		return none, refuse
	}
	return rootCertificate{
		subject: cert.RawSubject, spki: cert.RawSubjectPublicKeyInfo, key: info.key, id: cert.SubjectKeyId,
		serial: cert.SerialNumber, notAfter: cert.NotAfter, test: strings.HasSuffix(cert.Subject.CommonName, testMark),
	}, nil
}

// readRootPair reads the two roots and refuses a pair that no cross-certificate joins.
func readRootPair(signerDER, rootDER []byte) (signer, root rootCertificate, err error) {
	if signer, err = readRootCertificate("the signing root", signerDER); err != nil {
		return signer, root, err
	}
	if root, err = readRootCertificate("the added root", rootDER); err != nil {
		return signer, root, err
	}
	if signer.key.Equal(root.key) {
		return signer, root, fail(ErrParams, "the two roots have the same key: a key does not vouch for itself")
	}
	// A new name is a new key, and each key has its own label (record 0007, rule 4).
	same, err := SameName(signer.subject, root.subject)
	if err != nil {
		return signer, root, rekind(ErrParams, "the names of the roots", err)
	}
	if same {
		return signer, root, fail(ErrParams, "the two roots have the same name, as OpenSSL compares names")
	}
	// Record 0005, rule 26: a test root is not in one trust set with a real root.
	if signer.test != root.test {
		return signer, root, fail(ErrParams, "one root is a test root and the other is not")
	}
	return signer, root, nil
}

// checkCrossSerial refuses a serial that the issuer has used for its own root certificate.
func checkCrossSerial(serial *big.Int, signer rootCertificate) error {
	if err := CheckSerial(serial); err != nil {
		return err
	}
	if serial.Cmp(signer.serial) == 0 {
		return fail(ErrParams, "the serial number is the one of the signing root's certificate")
	}
	return nil
}

// crossEnd is notAfter of a cross-certificate that starts at notBefore.
func crossEnd(notBefore time.Time) (time.Time, error) {
	end, err := AddMonths(notBefore, CrossValidityMonths)
	if err != nil {
		return time.Time{}, fail(ErrParams, "the end of the validity is not a date that a certificate holds (the years 1 to 9999)")
	}
	return end, checkEnd(end)
}

// crossBody writes the TBSCertificate of a cross-certificate. It is the one place that does:
// [CrossTBS] writes a body with it, and the reader writes one again and accepts only the same bytes.
func crossBody(serial *big.Int, signer, root rootCertificate, notBefore time.Time) ([]byte, error) {
	notAfter, err := crossEnd(notBefore)
	if err != nil {
		return nil, err
	}
	var exts [][]byte
	for _, e := range []struct {
		id       asn1.ObjectIdentifier
		critical bool
		value    []byte
	}{
		{oidBasicConstraints, true, basicConstraintsCA},
		{oidKeyUsage, true, keyUsageValue(usageKeyCertSign, usageCRLSign)},
		{oidSubjectKeyID, false, subjectKeyIDValue(root.id)},
		{oidAuthorityKeyID, false, authorityKeyIDValue(signer.id)},
	} {
		der, err := extension(e.id, e.critical, e.value)
		if err != nil {
			return nil, failWith(ErrParams, "the body cannot be written", err)
		}
		exts = append(exts, der)
	}
	body, err := tbs(serial, signer.subject, notBefore, notAfter, root.subject, root.spki, exts)
	if err != nil {
		return nil, failWith(ErrParams, "the body cannot be written", err)
	}
	return body, nil
}

// copyCross copies the parameters that are read more than once.
func copyCross(p CrossParams) (CrossParams, error) {
	var err error
	if p.Signer, err = copyBytes(p.Signer); err != nil {
		return p, err
	}
	if p.Root, err = copyBytes(p.Root); err != nil {
		return p, err
	}
	p.Serial, err = copySerial(p.Serial)
	return p, err
}

// CrossTBS returns the DER TBSCertificate of a cross-certificate: version 3, ecdsa-with-SHA384, the
// subject of the signing root as the issuer, the subject and the key of the added root, 13 calendar
// months from the ceremony time, and four extensions in this order: basic constraints (critical, cA
// true, no path length), key usage (critical, keyCertSign and cRLSign), the subject key identifier
// and the authority key identifier. Nothing else, so no name constraints. The same parameters give
// the same bytes.
//
// It refuses, with an error that wraps [ErrParams]: a certificate that is not a root of ritueel
// signed by its own key; one key or one name for both roots; a test root with a root that is none; a
// time that is not in whole seconds, or after the end of one of the two certificates (for that of the
// signing root see [CrossParams.SignerIssuedAgain]); a serial that is
// not one of the profile, or is the signing root's own. The start of a root certificate is not
// compared, as for a list ([CRLTBS]): a ceremony issues it again.
func CrossTBS(p CrossParams) ([]byte, error) {
	p, err := copyCross(p)
	if err != nil {
		return nil, err
	}
	signer, root, err := readRootPair(p.Signer, p.Root)
	if err != nil {
		return nil, err
	}
	if err := checkTime("the ceremony time", p.CeremonyTime); err != nil {
		return nil, err
	}
	notBefore := p.CeremonyTime.UTC()
	if notBefore.After(signer.notAfter) && !p.SignerIssuedAgain {
		return nil, fail(ErrParams, "the certificate of the signing root has expired at the ceremony time")
	}
	if notBefore.After(root.notAfter) {
		return nil, fail(ErrParams, "the certificate of the added root has expired at the ceremony time")
	}
	if err := checkCrossSerial(p.Serial, signer); err != nil {
		return nil, err
	}
	notAfter, err := crossEnd(notBefore)
	if err != nil {
		return nil, err
	}
	body, err := crossBody(p.Serial, signer, root, notBefore)
	if err != nil {
		return nil, err
	}
	if err := readable(body, p.Serial, notBefore, notAfter); err != nil {
		return nil, failWith(ErrParams, "the body is not a certificate that the standard library reads (a fault of this package)", err)
	}
	return body, nil
}

// SignCross signs the body tbs with the key of the signing root and returns the signature, a DER
// ECDSA-Sig-Value. As [SignRoot] does, it builds the body again from p and signs only when that body
// is tbs, byte for byte, and the key of the signer is the key of the signing root; every refusal
// comes before the key is used.
func SignCross(rnd io.Reader, s crypto.Signer, p CrossParams, tbs []byte) ([]byte, error) {
	p, err := copyCross(p)
	if err != nil {
		return nil, err
	}
	if tbs, err = copyBytes(tbs); err != nil {
		return nil, err
	}
	own, err := CrossTBS(p)
	if err != nil {
		return nil, err
	}
	signer, err := readRootCertificate("the signing root", p.Signer)
	if err != nil {
		return nil, err
	}
	return signBody(rnd, s, signer.key, own, tbs)
}

// AssembleCross returns the DER certificate of a body and its signature, and only when [ParseCross]
// accepts it with the root certificates of the signing and of the added key.
func AssembleCross(tbs, signature, signer, root []byte) ([]byte, error) {
	tbs, err := copyBytes(tbs)
	if err != nil {
		return nil, err
	}
	if signature, err = copyBytes(signature); err != nil {
		return nil, err
	}
	der, err := certificateOf(tbs, signature)
	if err != nil {
		return nil, failWith(ErrSignature, "the cross-certificate cannot be written", err)
	}
	if _, err := ParseCross(der, signer, root); err != nil {
		return nil, err
	}
	return der, nil
}

// EncodeCross is the file of a cross-certificate: one CERTIFICATE in PEM armour, with LF line ends
// and Base64 in lines of 64 characters.
func EncodeCross(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: certificatePEMLabel, Bytes: der})
}

// ReadCross reads a file that [EncodeCross] wrote, and judges it as [ParseCross] does. Any other
// text than the one that ritueel writes wraps [ErrSignature].
func ReadCross(file, signer, root []byte) (*CrossCertificate, error) {
	notOurs := fail(ErrSignature, "the file is not the file that ritueel writes: one CERTIFICATE block with LF line ends and lines of 64 characters")
	if len(file) > MaxRequestSize {
		return nil, notOurs
	}
	file, err := copyBytes(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(file)
	if block == nil || block.Type != certificatePEMLabel || !bytes.Equal(EncodeCross(block.Bytes), file) {
		return nil, notOurs
	}
	return ParseCross(block.Bytes, signer, root)
}

// ParseCross reads a cross-certificate and checks that it is the one that ritueel builds for these
// two root certificates, from its first byte to its last, and that the key of the signing root signed
// it. The roots may be issued again since: their names and keys stay. It does not judge the clock. A
// fault of a root wraps [ErrParams], a fault of the cross-certificate [ErrSignature].
func ParseCross(der, signerDER, rootDER []byte) (*CrossCertificate, error) {
	signerDER, err := copyBytes(signerDER)
	if err != nil {
		return nil, err
	}
	if rootDER, err = copyBytes(rootDER); err != nil {
		return nil, err
	}
	if der, err = copyBytes(der); err != nil {
		return nil, err
	}
	signer, root, err := readRootPair(signerDER, rootDER)
	if err != nil {
		return nil, err
	}
	notOurs := fail(ErrSignature, "the bytes are not a cross-certificate that ritueel builds (docs/reference/transitions.md, the profile)")
	if len(der) > MaxRequestSize {
		return nil, notOurs
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, notOurs
	}
	switch {
	case !bytes.Equal(cert.RawIssuer, signer.subject):
		return nil, fail(ErrSignature, "the issuer of the cross-certificate is not the subject of the signing root")
	case !bytes.Equal(cert.RawSubject, root.subject):
		return nil, fail(ErrSignature, "the subject of the cross-certificate is not the subject of the added root")
	case !bytes.Equal(cert.RawSubjectPublicKeyInfo, root.spki):
		return nil, fail(ErrSignature, "the key of the cross-certificate is not the key of the added root")
	case checkTime("notBefore", cert.NotBefore) != nil || checkCrossSerial(cert.SerialNumber, signer) != nil:
		return nil, notOurs
	}
	// Written again from the roots, the serial and the start, the body and the whole certificate must
	// be the same bytes: that holds the validity, the algorithm, the extensions and every encoding.
	body, err := crossBody(cert.SerialNumber, signer, root, cert.NotBefore.UTC())
	if err != nil || !bytes.Equal(body, cert.RawTBSCertificate) {
		return nil, notOurs
	}
	whole, err := certificateOf(body, cert.Signature)
	if err != nil || !bytes.Equal(whole, der) {
		return nil, notOurs
	}
	if err := checkSignatureForm(cert.Signature); err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(signer.key, TBSDigest(body), cert.Signature) {
		return nil, fail(ErrSignature, "the signature does not verify with the key of the signing root")
	}
	return &CrossCertificate{DER: der, Serial: cert.SerialNumber, NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC()}, nil
}
