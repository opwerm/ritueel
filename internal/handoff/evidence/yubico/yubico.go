// Package yubico is the pinned set of Yubico's attestation certificates that the commands trust: the files
// that Yubico publishes, byte for byte, and which certificate of them serves which applet.
//
// The files, both fetched over HTTPS on 2026-12-24:
//
//   - pinned/yubico-ca-1.pem, "Yubico Attestation Root 1", from
//     https://developers.yubico.com/PKI/yubico-ca-1.pem, SHA-256 of the file
//     9271d914d48d05487666703586aea27d9a69ad0c8ddf8c2fc4c8734a04285887.
//   - pinned/yubico-intermediate.pem, the 15 intermediates, from
//     https://developers.yubico.com/PKI/yubico-intermediate.pem, SHA-256 of the file
//     ec0172fe38838e3de174aae4e058bb44920be47cebd8d658a0fba1634b82aee1.
//
// Only the maker's current root is pinned (record 0003, rule 18). Yubico signs the attestation
// certificates of firmware 5.7.4 and later under it. A token with an older chain (the PIV root of serial
// 263751, or the OpenPGP attestation CA) is refused.
//
// The intermediates of FIDO, the Security Domain and the YubiHSM are in the file and are trusted for
// nothing.
//
// To refresh: see "The attestation bundle" in docs/reference/cards.md. A certificate is chosen by the
// SHA-256 of its DER, so a new or changed one serves nothing until it is listed here.
package yubico

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
)

// Version is the version of the pinned set: the day the files were fetched.
const Version = "2026-12-24"

// rootKeySHA256 is the pin of the root: the SHA-256 of the DER SubjectPublicKeyInfo of "Yubico
// Attestation Root 1". A file with another key is not a refresh, it is a decision.
const rootKeySHA256 = "1f43e2b88e964a5d03b8058bbaaced68199c9256200f1bb28eaab2f82a1e06f2"

//go:embed pinned/yubico-ca-1.pem
var rootPEM []byte

//go:embed pinned/yubico-intermediate.pem
var intermediatePEM []byte

// group is the place of a certificate of the intermediates file.
type group int

const (
	groupShared group = iota + 1
	groupPIV
	groupOpenPGP
)

// wanted is each intermediate that serves, by the SHA-256 of its DER. A certificate of the file that is not
// here serves nothing.
var wanted = map[string]group{
	// Yubico Attestation Intermediate A 1 and B 1.
	"4698a1d3389c3ec60016c216250f1d0439922832d65142327436376dc2942b55": groupShared,
	"d4cc3f456fdaf4e7812a21aab1dfe9d8e27d24e2fd2d6f21c9940109f0daa754": groupShared,
	// Yubico PIV Attestation A 1, B 1 and B2 1.
	"6de693f05376f5d8ca29069261e1c8626c75d503bd2edbfd75354cad1f722870": groupPIV,
	"2d55b7998f4e42569d6d8fa382b6dc77d1dacf07358b19701163892922b17052": groupPIV,
	"0c90b7d184a36edf50a35f9be935f0c5689bfdcfe5bdd073366cafb49061a440": groupPIV,
	// Yubico OPGP Attestation A 1, B 1 and B2 1.
	"a53831d9649ab86bb1132e0a8a65eda9f7506d2b1495f76b3321960cc454c054": groupOpenPGP,
	"5decb182e9357d4a835acf988e1ea29713737ee08bce0f0ba79da8f295dd0e9f": groupOpenPGP,
	"8af24190cbd923f3a1750bd5023dfaf540cf3a5b240f000d129abf8a90a552fc": groupOpenPGP,
}

// Bundle returns the pinned set. It is made once and is immutable. An error means that the files of the
// program are not the ones this package was written for, and nothing is trusted then.
func Bundle() (*attest.Bundle, error) { return load() }

var load = sync.OnceValues(func() (*attest.Bundle, error) {
	spec, err := spec(rootPEM, intermediatePEM)
	if err != nil {
		return nil, err
	}
	return attest.NewBundle(spec)
})

// spec sorts the two files into the groups of a bundle. It refuses a root file that is not the one root
// with the pinned key, and an intermediates file that lacks a certificate of [wanted].
func spec(root, intermediates []byte) (attest.BundleSpec, error) {
	s := attest.BundleSpec{Version: Version}
	roots, err := attest.CertificatesFromPEM(root)
	if err != nil {
		return s, fmt.Errorf("yubico: the root file: %w", err)
	}
	if len(roots) != 1 {
		return s, errors.New("yubico: the root file does not hold one certificate")
	}
	c, err := x509.ParseCertificate(roots[0])
	if err != nil {
		return s, fmt.Errorf("yubico: the root: %w", err)
	}
	if digest(c.RawSubjectPublicKeyInfo) != rootKeySHA256 {
		return s, errors.New("yubico: the key of the root is not the pinned one")
	}
	s.Roots = roots

	all, err := attest.CertificatesFromPEM(intermediates)
	if err != nil {
		return s, fmt.Errorf("yubico: the intermediates file: %w", err)
	}
	found := map[string]bool{}
	for _, der := range all {
		d := digest(der)
		if found[d] {
			return s, errors.New("yubico: the intermediates file holds a certificate twice")
		}
		found[d] = true
		switch wanted[d] {
		case groupShared:
			s.SharedIntermediates = append(s.SharedIntermediates, der)
		case groupPIV:
			s.PIVIntermediates = append(s.PIVIntermediates, der)
		case groupOpenPGP:
			s.OpenPGPIntermediates = append(s.OpenPGPIntermediates, der)
		}
	}
	for d := range wanted {
		if !found[d] {
			return s, errors.New("yubico: the intermediates file lacks a certificate that this package lists")
		}
	}
	return s, nil
}

// digest is the SHA-256 of b in lower-case hexadecimal.
func digest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}
