package app

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
)

// This file is what is left of a certificate root after its file was saved: the machines that trust the root need it, and
// only the person can see which ones have it. The goal of the root adds the line with [installLeft] when the file is saved,
// and shows [certificatePrint] of each certificate beside the file.

const (
	leftInstallRoot  = "install-root"
	actRootInstalled = "root-installed"
)

// installLeft is the line of "Left to do" for the root with the name.
func installLeft(root string) Left { return Left{Kind: leftInstallRoot, Root: root} }

// CertificatePrint is the fingerprint of one certificate of a root certificate file. Name is the card or the key, "" when
// the file has one certificate only.
type CertificatePrint struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// certificatePrints are the fingerprints of the certificates in the file rel of the bundle dir. The file has them in the order
// of the labels of the root keys, which is the order of the keys of company.
func certificatePrints(dir, rel string, company *ceremony.CompanyState) (out List[CertificatePrint], err error) {
	data, err := fromBundle(dir, rel)
	if err != nil {
		return nil, err
	}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		name := ""
		if company != nil && len(company.Keys) > 1 && len(out) < len(company.Keys) {
			name = company.Keys[len(out)].Card
		}
		out = append(out, certificatePrint(name, block.Bytes))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("app: the certificate file has no certificate")
	}
	return out, nil
}

// certificatePrint is the SHA-256 fingerprint of a certificate in DER form, in the form that browsers and openssl show.
func certificatePrint(name string, der []byte) CertificatePrint {
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return CertificatePrint{Name: name, Text: strings.Join(pairs, ":")}
}
