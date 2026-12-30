package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the trust set of a company after one of its two root keys is revoked (record 0007, rules 11 and 12).
// The next root list leaves the key out, carries its stored removal authorisation and is signed by the other key. The
// CA bundle and the keyring are those before without the revoked key, byte for byte. It opens no card, asks no person
// and writes no file, and it judges what it made before it gives it out. A certificate root has no keyring.
//
// The CRL of the revoked key leaves the trust set. The other key signs its next CRL before the root list, when it has one
// or certified the revoked key (company_crl.go): a key signs its CRL at every ceremony in which it signs.
//
// The removal authorisation is what heals a host that took a list from a thief: the thief can sign a list with the same
// keys and a very high number, and a host that holds it refuses every lower number. A list that removes a key and names
// it in removals is taken all the same (record 0006, rule 53).

// CompanyRevocationIn is what [DraftCompanyRevocation] needs.
type CompanyRevocationIn struct {
	// Name and Address are the name and the release address of the company, and Test its test mark, as the birth has them.
	// CertificateOnly is a certificate root, which has no address and no keyring.
	Name, Address         string
	Test, CertificateOnly bool
	// Time is the time of the new root list, in whole seconds. Sequence is its number and LastRecordSHA256 the end of
	// the history.
	Time             time.Time
	Sequence         int64
	LastRecordSHA256 string
	// PreviousList, PreviousCABundle and PreviousKeyring are the files of the newest trust set, and Earlier and
	// DeadNumbers the history of the root lists, as trustset.Input takes them.
	PreviousList, PreviousCABundle, PreviousKeyring []byte
	Earlier                                         []history.RootList
	DeadNumbers                                     []int64
	// PreviousCRLs are the CRL files of that set by the label of their key, and PreviousVouches its vouches by their name
	// in the set. Entries are the entries that the next CRL of a key that stays must have, by the label of the key: those
	// of [NextCRLEntries], this revocation among them.
	PreviousCRLs, PreviousVouches map[string][]byte
	Entries                       map[string][]pki.CRLEntry
	// Label is the key that is revoked, and Signer the one that stays and signs.
	Label, Signer string
	// Removal is the stored removal authorisation of the revoked key, whole.
	Removal []byte
}

// CompanyRevocation is a revocation that was checked and has no signature yet.
type CompanyRevocation struct {
	in    CompanyRevocationIn
	old   *companyOld
	gone  int // the place of the revoked key in the list before
	cert  *x509.Certificate
	draft *trustset.Draft
	input []byte         // what the card signs of the root list
	crl   *revocationCRL // the CRL that it signs before the list, or nil
}

// DraftCompanyRevocation checks everything that can be checked before a key is asked.
func DraftCompanyRevocation(in CompanyRevocationIn) (*CompanyRevocation, error) {
	if in.Time.IsZero() || in.Time.Nanosecond() != 0 || len(in.Removal) == 0 {
		return nil, ownf("the input of the revocation is not whole, or its time is not in whole seconds")
	}
	old, err := readCompanyOld(CompanyRenewIn{Name: in.Name, Address: in.Address, Test: in.Test, CertificateOnly: in.CertificateOnly, Label: in.Signer,
		PreviousList: in.PreviousList, PreviousCABundle: in.PreviousCABundle, PreviousKeyring: in.PreviousKeyring})
	if err != nil {
		return nil, err
	}
	d := &CompanyRevocation{in: in, old: old}
	d.gone = slices.IndexFunc(old.list.Roots, func(r rootlist.Root) bool { return r.Label == in.Label })
	switch {
	case d.gone < 0 || d.gone == old.at:
		return nil, ownf("the newest root list does not hold the key %q beside the one that signs", in.Label)
	case len(old.list.Roots) != 2:
		return nil, ownf("the newest root list holds %d keys, and a revocation by one other key is made for two", len(old.list.Roots))
	case in.Sequence <= old.list.Sequence:
		return nil, ownf("the trust sequence is not above that of the previous list")
	}
	if d.cert, err = x509.ParseCertificate(old.certs[old.at]); err != nil {
		return nil, ownErr(err, "the certificate of %s does not parse", in.Signer)
	}
	stays, pin := old.list.Roots[old.at], old.list.Roots[d.gone].X509SPKISHA256
	if d.crl, err = in.planRevocationCRL(in.Signer, old.certs[old.at]); err != nil {
		return nil, err
	}
	var primaries map[string][]byte
	if !in.CertificateOnly {
		primaries = map[string][]byte{stays.Label: bytes.Join(old.keys[old.at], nil)}
	}
	d.draft, err = trustset.NewDraft(trustset.Input{Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256, SignedAt: in.Time,
		Roots:               []trustset.Root{{Label: stays.Label, X509SPKISHA256: stays.X509SPKISHA256, OpenPGPFingerprint: stays.OpenPGPFingerprint}},
		Certificates:        map[string][]byte{stays.Label: old.certs[old.at]},
		OpenPGPCertificates: primaries,
		Previous:            in.PreviousList, Earlier: in.Earlier, DeadNumbers: in.DeadNumbers,
		Departures: []trustset.Departure{{X509SPKISHA256: pin, Leave: trustset.LeaveRevoked, Authorisation: string(in.Removal)}}})
	if err != nil {
		return nil, ownErr(err, "the next root list cannot be made from this history")
	}
	if d.input, err = d.draft.SigningInput(d.cert); err != nil {
		return nil, ownErr(err, "the next root list cannot be signed with the certificate of %s", in.Signer)
	}
	return d, nil
}

// SetDir is the folder of the new trust set.
func (d *CompanyRevocation) SetDir() string { return trustDir + "/" + d.draft.SetName() }

// SignerSPKI is the public key of the one that signs, as a DER SubjectPublicKeyInfo.
func (d *CompanyRevocation) SignerSPKI() []byte { return bytes.Clone(d.cert.RawSubjectPublicKeyInfo) }

// Touches are what the key signs, in order: one touch of its card for each.
func (d *CompanyRevocation) Touches() []string {
	list := "the root list without key " + d.in.Label
	if d.crl == nil {
		return []string{list}
	}
	return []string{"the CRL of key " + d.in.Signer, list}
}

// revoked is the number of cross-certificates of the revoked key that the CRL revokes from this ceremony on.
func (d *CompanyRevocation) revoked() int { return d.crl.since(d.in.Time) }

// since is the number of entries of the CRL that are revoked from the time at on, the time of its ceremony. It is 0 for no CRL.
func (c *revocationCRL) since(at time.Time) (n int) {
	if c == nil {
		return 0
	}
	for _, e := range currentEntries(c.params.Entries, at) {
		if e.RevokedAt.Equal(at) {
			n++
		}
	}
	return n
}

// revocationSigner gives the key one digest, that of what, and only once.
type revocationSigner struct {
	crypto.Signer
	want []byte
	what string
	used bool
}

func (s *revocationSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.used || !bytes.Equal(digest, s.want) {
		return nil, ownf("the bytes to sign are not those of %s, so the card was not asked", s.what)
	}
	s.used = true
	return s.Signer.Sign(rnd, digest, opts)
}

// Sign asks the key for the signatures of [CompanyRevocation.Touches], and returns the files of the set and the digests of the
// signatures. They are returned only when [CompanyRevocation.Judge] accepts them. Nothing is tried again.
func (d *CompanyRevocation) Sign(ctx context.Context, key crypto.Signer) (made []CompanyFile, signed files.ListSignature, err error) {
	err = guardMake("card or key", func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if key == nil {
			return ownf("there is no key to sign with")
		}
		if pub, ok := key.Public().(*ecdsa.PublicKey); !ok || !pub.Equal(d.cert.PublicKey) {
			return ownf("the key that was given is not the key %s of the newest trust set", d.in.Signer)
		}
		if d.crl != nil {
			file, err := d.crl.sign(key)
			if err != nil {
				return err
			}
			made = append(made, CompanyFile{Path: d.SetDir() + "/" + crlFileName(d.in.Signer), Data: file})
		}
		digest := sha512.Sum384(d.input)
		signer, err := trustset.NewKeySigner(d.in.Signer, d.cert, &revocationSigner{Signer: key, want: digest[:], what: "the new root list"})
		if err != nil {
			return ownErr(err, "the signer of the root list was not made")
		}
		set, err := d.draft.Sign([]trustset.Signer{signer}, func(trustset.Signed) error { return nil })
		if err != nil {
			return ownErr(err, "the new root list was not signed: %s", causeText(err))
		}
		for _, f := range set.Files() {
			made = append(made, CompanyFile{Path: d.SetDir() + "/" + f.Name, Data: f.Data})
		}
		slices.SortFunc(made, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
		signed, err = d.Judge(made)
		return err
	})
	if err != nil {
		return nil, files.ListSignature{}, fmt.Errorf("the new trust set was not made: %w", err)
	}
	return made, signed, nil
}

// setFiles are the names of the files of the new trust set, and what they are in a refusal.
func (d *CompanyRevocation) setFiles() (names []string, what string) {
	names, what = companySetNames(d.in.CertificateOnly), "the four files of the new trust set"
	if d.in.CertificateOnly {
		what = "the three files of the new trust set of a certificate root"
	}
	if d.crl != nil {
		names, what = append(names, crlFileName(d.in.Signer)), what+" and the CRL of the key that stays"
	}
	return names, what
}

// Judge holds the files of a set to this revocation, by code that did not make them (record 0005, rule 12), and returns the digests of the
// signatures of its root list and its CRL. A set that stands on the disk after a stop is judged by it too.
func (d *CompanyRevocation) Judge(made []CompanyFile) (signed files.ListSignature, err error) {
	bad := func(member, format string, args ...any) (files.ListSignature, error) {
		return files.ListSignature{}, artifactErr("company root", member, format, args...)
	}
	data := map[string][]byte{}
	for _, f := range made {
		data[f.Path] = f.Data
	}
	dir := d.SetDir() + "/"
	list, sig, ca, ring := data[dir+trustset.RootListFile], data[dir+trustset.RootListJWSFile], data[dir+trustset.CABundleFile], data[dir+trustset.KeyringFile]
	names, what := d.setFiles()
	if len(made) != len(names) || slices.ContainsFunc(names, func(n string) bool { return data[dir+n] == nil }) {
		return bad("files", "are not %s", what)
	}
	signed.Label = d.in.Signer
	if d.crl != nil {
		if signed.CRL, err = d.crl.judge(data[dir+crlFileName(d.in.Signer)]); err != nil {
			return files.ListSignature{}, err
		}
	}
	if !bytes.Equal(list, d.draft.ListJSON()) || !bytes.Equal(ca, d.draft.CABundle()) || !bytes.Equal(ring, d.draft.Keyring()) {
		return bad("files", "are not those of this revocation")
	}
	roots := d.old.list.Roots
	stays, gone := roots[d.old.at], roots[d.gone]

	// a host that holds the list before takes the new one as the next one
	v := rootlist.Verify(rootlist.Signed{JSON: list, JWS: sig}, rootlist.HeldTrust(d.old.held), d.in.Time)
	if !v.Accepted || v.Again || v.Wayback || v.List == nil {
		return bad(trustset.RootListFile, "is refused by a host that holds the previous list: check %d, %s", v.Check, string(v.Reason))
	}
	if n := v.List; n.Sequence != d.in.Sequence || !n.SignedAt.Equal(d.in.Time) || n.LastRecordSHA256 != d.in.LastRecordSHA256 ||
		!slices.Equal(n.Roots, []rootlist.Root{stays}) || len(n.Removals) != 1 || n.Removals[0].X509SPKISHA256 != gone.X509SPKISHA256 ||
		n.Removals[0].Authorisation != string(d.in.Removal) {
		return bad(trustset.RootListFile, "is not the list before it without the key %s, with the stored authorisation of that key", d.in.Label)
	}
	// and so does one that took a list of the thief: the same keys, under the highest number there is
	thief := *d.old.held.List
	thief.Sequence = strictjson.MaxSafeInt
	if v := rootlist.Verify(rootlist.Signed{JSON: list, JWS: sig}, rootlist.HeldTrust(&rootlist.Held{List: &thief, JSON: []byte("{}")}), d.in.Time); !v.Accepted || !v.Wayback {
		return bad(trustset.RootListFile, "is refused by a host that took a list from a thief: check %d, %s", v.Check, string(v.Reason))
	}
	for _, b := range [][]byte{list, sig} {
		if ok, err := canonjson.IsCanonical(b); err != nil || !ok {
			return bad(trustset.RootListFile, "a file of the list is not in the canonical form of RFC 8785")
		}
	}
	g, err := jws.ParseGeneral(sig, rootlist.ListTyp)
	if err != nil || len(g.Signatures) != 1 || g.Signatures[0].Header.Kid != stays.X509SPKISHA256 || g.Signatures[0].Cert == nil ||
		!bytes.Equal(g.Signatures[0].Cert.Raw, d.old.certs[d.old.at]) {
		return bad(trustset.RootListJWSFile, "is not signed by the key %s alone, with the certificate that it has", d.in.Signer)
	}
	block, _ := pem.Decode(ca)
	if v := rootlist.VerifyCABundle(ca, v.List); !v.Accepted || block == nil || !bytes.Equal(block.Bytes, d.old.certs[d.old.at]) {
		return bad(trustset.CABundleFile, "does not hold the certificate of the key %s as it was, and no other", d.in.Signer)
	}
	if !d.in.CertificateOnly && !bytes.Equal(ring, bytes.Join(d.old.keys[d.old.at], nil)) {
		return bad(trustset.KeyringFile, "is not the certificate of the key %s as it was", d.in.Signer)
	}
	signed.SHA256 = digestHex(g.Signatures[0].Sig)
	return signed, nil
}
