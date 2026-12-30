package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// The two services that ask the root for an intermediate.
const (
	proofStem = "kmsrun-proof"
	plainStem = "kmsrun-plain"
)

func serviceName(stem string) string { return stem + ".example.org" }

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }

// put writes the files into the bundle.
func put(bundle string, files map[string][]byte) error {
	for name, data := range files {
		name = filepath.Join(bundle, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func delegation(stem, more string) []byte {
	return []byte("version: 1\ntype: x509-intermediate\nroot: x509\npermitted_dns_names:\n  - " + serviceName(stem) + "\n" + more)
}

func csrFile(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// proofRequest is the request of a service whose key is the single key of the run, with its proof and its delegation.
func proofRequest(key crypto.Signer, arn string) (map[string][]byte, error) {
	// The standard library writes the extensions of a certificate, and the request asks for the same ones.
	other, err := newKey()
	if err != nil {
		return nil, err
	}
	everyIP := []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	sample := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sample"}, NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2, 0),
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{serviceName(proofStem)}, ExcludedIPRanges: everyIP,
	}
	der, err := x509.CreateCertificate(rand.Reader, sample, sample, &other.PublicKey, other)
	if err != nil {
		return nil, err
	}
	if sample, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	wanted := slices.DeleteFunc(sample.Extensions, func(e pkix.Extension) bool {
		return e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 14}) // the key identifier is not the service's to ask for
	})
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Example " + proofStem + " CA"}, SignatureAlgorithm: x509.ECDSAWithSHA384, ExtraExtensions: wanted}, key)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(csr)
	proof, err := json.Marshal(map[string]any{"handoff": 1, "type": "x509-intermediate", "request_sha256": hex.EncodeToString(sum[:]), "store": "aws-kms",
		"evidence": map[string]string{"key_arn": arn, "public_key": base64.StdEncoding.EncodeToString(spki)}})
	if err != nil {
		return nil, err
	}
	base := "requests/" + proofStem + "/" + proofStem
	return map[string][]byte{base + ".csr.pem": csrFile(csr), base + ".proof.json": proof,
		"want/delegations/" + proofStem + ".yaml": delegation(proofStem, "")}, nil
}

// plainRequest is a request with no proof, of a key that the script makes and forgets.
func plainRequest() (map[string][]byte, error) {
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Example " + plainStem + " CA"}, SignatureAlgorithm: x509.ECDSAWithSHA384}, key)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"requests/" + plainStem + "/" + plainStem + ".csr.pem": csrFile(csr),
		"want/delegations/" + plainStem + ".yaml": delegation(plainStem, "plain_request: true\ncertificates_for: both\n")}, nil
}

// rawSigner gives a signature as r and s, as the OpenPGP code takes it. It keeps the error of the service.
type rawSigner struct{ key crypto.Signer }

func (s rawSigner) Sign(digest []byte) ([]byte, error) {
	der, err := s.key.Sign(rand.Reader, digest, crypto.SHA384)
	if err != nil {
		return nil, err
	}
	var v struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &v); err != nil || len(rest) != 0 {
		return nil, errors.New("the signature is not two numbers")
	}
	out := make([]byte, 96)
	v.R.FillBytes(out[:48])
	v.S.FillBytes(out[48:])
	return out, nil
}

// releaseKeys is a public key file: a main key that the script makes and forgets, and below it the single key of the run
// as its signing key. It returns the fingerprint of the signing key too.
func releaseKeys(key crypto.Signer, now time.Time) (file []byte, signing string, err error) {
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, "", errors.New("the single key is not an ECDSA key")
	}
	mainKey, err := newKey()
	if err != nil {
		return nil, "", err
	}
	ceremony := now.UTC().Truncate(time.Second).Add(-time.Hour)
	born := ceremony.Add(-time.Hour)
	params := openpgp.PrimaryParams{Key: mainKey, CreationTime: born, CeremonyTime: ceremony, ExpiresAt: ceremony.AddDate(1, 0, 0)}
	if params.UserID, err = openpgp.UserID("Example Test", "A", "release@example.org", true); err != nil {
		return nil, "", err
	}
	cert, err := openpgp.NewPrimary(nil, params)
	if err != nil {
		return nil, "", err
	}
	primary, err := openpgp.NewPrimaryKey(&mainKey.PublicKey, born)
	if err != nil {
		return nil, "", err
	}
	sub, err := openpgp.NewSubkey(pub, born)
	if err != nil {
		return nil, "", err
	}
	back, err := openpgp.BackSign(rawSigner{key}, sub, []*openpgp.PrimaryKey{primary}, born)
	if err != nil {
		return nil, "", err
	}
	bound, err := openpgp.BindSubkey(nil, openpgp.BindParams{Primary: params, Subkey: sub.Packet(), BackSig: back[0], Capability: "sign", ExpiresAt: ceremony.AddDate(0, 6, 0)})
	if err != nil {
		return nil, "", err
	}
	file, err = openpgp.ArmourPublicKey(slices.Concat(cert, bound))
	return file, sub.Fingerprint(), err
}
