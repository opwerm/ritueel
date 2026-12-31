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
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the trust set of a company after one key is revoked and two or more stay, as during the overlap after
// a root key was added. It is what company_revoke_make.go is for one key that stays, with two differences. Each key that
// stays signs its next CRL, when it has one or certified the revoked key, and the next root list (record 0007, rule 12),
// one card after the other. And the vouches of the keys that stay for one another are carried on as they are until they
// end, as at a renewal: a host that knows only one of the keys still comes to the other by them. A certificate root has
// no keyring, and its keys vouch for one another with the cross-certificate only.

// CompanyRevocationBySeveral is a revocation that was checked and has no signature yet.
type CompanyRevocationBySeveral struct {
	in    CompanyRevocationIn
	old   *companyOld
	stay  []int // the places of the keys that stay in the list before, in label order
	draft *trustset.Draft
	// crls are the CRLs that the keys sign, by label, and vouches the files that are carried on, by their name in the set.
	crls    map[string]*revocationCRL
	vouches map[string][]byte
}

// DraftCompanyRevocationBySeveral checks everything that can be checked before a key is asked. Every key of the newest
// list but in.Label signs, so in.Signer is empty.
func DraftCompanyRevocationBySeveral(in CompanyRevocationIn) (*CompanyRevocationBySeveral, error) {
	if in.Time.IsZero() || in.Time.Nanosecond() != 0 || len(in.Removal) == 0 || in.Signer != "" {
		return nil, ownf("the input of the revocation is not whole, or its time is not in whole seconds")
	}
	old, err := readCompanyOld(CompanyRenewIn{Name: in.Name, Address: in.Address, Test: in.Test, CertificateOnly: in.CertificateOnly, Label: in.Label,
		PreviousList: in.PreviousList, PreviousCABundle: in.PreviousCABundle, PreviousKeyring: in.PreviousKeyring})
	if err != nil {
		return nil, err
	}
	d := &CompanyRevocationBySeveral{in: in, old: old, crls: map[string]*revocationCRL{}}
	for i := range old.list.Roots {
		if i != old.at {
			d.stay = append(d.stay, i)
		}
	}
	switch {
	case len(d.stay) < 2:
		return nil, ownf("the newest root list holds %d keys, and a revocation by several keys leaves two or more", len(old.list.Roots))
	case in.Sequence <= old.list.Sequence:
		return nil, ownf("the trust sequence is not above that of the previous list")
	}
	input := trustset.Input{Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256, SignedAt: in.Time,
		Certificates: map[string][]byte{},
		Previous:     in.PreviousList, Earlier: in.Earlier, DeadNumbers: in.DeadNumbers,
		Departures: []trustset.Departure{{X509SPKISHA256: old.list.Roots[old.at].X509SPKISHA256, Leave: trustset.LeaveRevoked, Authorisation: string(in.Removal)}}}
	if !in.CertificateOnly {
		input.OpenPGPCertificates = map[string][]byte{}
	}
	for _, i := range d.stay {
		r := old.list.Roots[i]
		input.Roots = append(input.Roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
		input.Certificates[r.Label] = old.certs[i]
		if !in.CertificateOnly {
			input.OpenPGPCertificates[r.Label] = bytes.Join(old.keys[i], nil)
		}
		crl, err := in.planRevocationCRL(r.Label, old.certs[i])
		if err != nil {
			return nil, err
		}
		if crl != nil {
			d.crls[r.Label] = crl
		}
	}
	if d.vouches, err = d.vouchesThatStay(); err != nil {
		return nil, err
	}
	if d.draft, err = trustset.NewDraft(input); err != nil {
		return nil, ownErr(err, "the next root list cannot be made from this history")
	}
	if !slices.Equal(d.draft.Required(), d.Signers()) {
		return nil, ownf("the next root list is not one that each key that stays signs")
	}
	return d, nil
}

// SetDir is the folder of the new trust set.
func (d *CompanyRevocationBySeveral) SetDir() string { return trustDir + "/" + d.draft.SetName() }

// Signers are the labels of the keys that sign, in the order in which they do.
func (d *CompanyRevocationBySeveral) Signers() (labels []string) {
	for _, i := range d.stay {
		labels = append(labels, d.old.list.Roots[i].Label)
	}
	return labels
}

// SignerSPKI is the public key of the label, as a DER SubjectPublicKeyInfo, and nil for a label that does not sign.
func (d *CompanyRevocationBySeveral) SignerSPKI(label string) []byte {
	for _, i := range d.stay {
		if cert, err := x509.ParseCertificate(d.old.certs[i]); err == nil && d.old.list.Roots[i].Label == label {
			return bytes.Clone(cert.RawSubjectPublicKeyInfo)
		}
	}
	return nil
}

// revoked is the number of cross-certificates of the revoked key that the CRL of the label revokes from this ceremony on.
func (d *CompanyRevocationBySeveral) revoked(label string) int {
	return d.crls[label].since(d.in.Time)
}

// vouchesThatStay are the vouches of the set before that the new one keeps, by name: the two of each pair of keys that
// stay, or the one of a certificate root, byte for byte, when they have not ended. Those by or for the revoked key are
// not among them.
func (d *CompanyRevocationBySeveral) vouchesThatStay() (map[string][]byte, error) {
	out, known := map[string][]byte{}, map[string]bool{}
	for by, r := range d.old.list.Roots {
		for of, o := range d.old.list.Roots {
			if of == by {
				continue
			}
			vouch, cross, _ := files.CompanyVouchFiles(o.Label, r.Label)
			known[vouch], known[cross] = !d.in.CertificateOnly, true
			held := d.in.PreviousVouches
			if of == d.old.at || by == d.old.at || held[vouch] == nil && held[cross] == nil {
				continue
			}
			made, err := pki.ReadCross(held[cross], d.old.certs[by], d.old.certs[of])
			if err != nil || (held[vouch] == nil) != d.in.CertificateOnly {
				return nil, ownErr(err, "the two vouches of %s for %s in the newest trust set cannot be read", r.Label, o.Label)
			}
			// Both vouches of a pair are made at one time and end at one time.
			if made.NotAfter.After(d.in.Time) {
				out[cross] = held[cross]
				if !d.in.CertificateOnly {
					out[vouch] = held[vouch]
				}
			}
		}
	}
	for name := range d.in.PreviousVouches {
		if !known[name] {
			return nil, ownf("the newest trust set has a vouch that is not one of a key of its root list for another")
		}
	}
	return out, nil
}

// Touches are what the key of the label signs, in order: one touch of its card for each.
func (d *CompanyRevocationBySeveral) Touches(label string) []string {
	list := "the root list without key " + d.in.Label
	if d.crls[label] == nil {
		return []string{list}
	}
	return []string{"the CRL of key " + label, list}
}

// Sign asks each key for its signatures, those of [CompanyRevocationBySeveral.Touches], in the order of
// [CompanyRevocationBySeveral.Signers], and returns the files of the set and the digests of the signatures. ask gives the
// key of a label once, at the moment that it signs, so one card at a time is needed. The files are returned only when
// Judge accepts them. Nothing is tried again.
func (d *CompanyRevocationBySeveral) Sign(ctx context.Context, ask func(ctx context.Context, label string) (crypto.Signer, error)) (made []CompanyFile, signed []files.ListSignature, err error) {
	err = guardMake("card or key", func() error {
		if ask == nil {
			return ownf("there is no key to sign with")
		}
		var stopped error // Sign of the draft keeps only the text of an error, and the caller needs the error of a card
		var signers []trustset.Signer
		for _, i := range d.stay {
			label := d.old.list.Roots[i].Label
			cert, err := x509.ParseCertificate(d.old.certs[i])
			if err != nil {
				return ownErr(err, "the certificate of %s does not parse", label)
			}
			input, err := d.draft.SigningInput(cert)
			if err != nil {
				return ownErr(err, "the next root list cannot be signed with the certificate of %s", label)
			}
			digest := sha512.Sum384(input)
			signers = append(signers, listSigner{label: label, cert: cert, ask: func() (trustset.Signer, error) {
				s, crl, err := d.key(ctx, ask, label, cert, digest[:])
				stopped = err
				if crl != nil {
					made = append(made, CompanyFile{Path: d.SetDir() + "/" + crlFileName(label), Data: crl})
				}
				return s, err
			}})
		}
		set, err := d.draft.Sign(signers, func(trustset.Signed) error { return nil })
		if stopped != nil {
			return stopped
		}
		if err != nil {
			return ownErr(err, "the new root list was not signed: %s", causeText(err))
		}
		for _, f := range set.Files() {
			made = append(made, CompanyFile{Path: d.SetDir() + "/" + f.Name, Data: f.Data})
		}
		for name, vouch := range d.vouches {
			made = append(made, CompanyFile{Path: d.SetDir() + "/" + name, Data: bytes.Clone(vouch)})
		}
		slices.SortFunc(made, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
		signed, err = d.Judge(made)
		return err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the new trust set was not made: %w", err)
	}
	return made, signed, nil
}

// key asks for the key of the label, and holds it to the newest trust set. It has the key sign its CRL, when it signs one, and
// gives out the signer of the root list, which signs the one digest.
func (d *CompanyRevocationBySeveral) key(ctx context.Context, ask func(context.Context, string) (crypto.Signer, error), label string, cert *x509.Certificate, digest []byte) (s trustset.Signer, crl []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	key, err := ask(ctx, label)
	if err != nil {
		return nil, nil, err
	}
	if key == nil {
		return nil, nil, ownf("there is no key %s to sign with", label)
	}
	if pub, ok := key.Public().(*ecdsa.PublicKey); !ok || !pub.Equal(cert.PublicKey) {
		return nil, nil, ownf("the key that was given is not the key %s of the newest trust set", label)
	}
	if c := d.crls[label]; c != nil {
		if crl, err = c.sign(key); err != nil {
			return nil, nil, err
		}
	}
	if s, err = trustset.NewKeySigner(label, cert, &revocationSigner{Signer: key, want: digest, what: "the new root list"}); err != nil {
		return nil, nil, ownErr(err, "the signer of the root list was not made")
	}
	return s, crl, nil
}

// Judge holds the files of a set to this revocation, by code that did not make them (record 0005, rule 12), and returns
// the digests of the signatures of its root list and its CRLs. A set that stands on the disk after a stop is judged by it
// too.
func (d *CompanyRevocationBySeveral) Judge(made []CompanyFile) ([]files.ListSignature, error) {
	bad := func(member, format string, args ...any) ([]files.ListSignature, error) {
		return nil, artifactErr("company root", member, format, args...)
	}
	data := map[string][]byte{}
	for _, f := range made {
		name, ok := strings.CutPrefix(f.Path, d.SetDir()+"/")
		if !ok || data[name] != nil {
			return bad("files", "are not those of the new trust set")
		}
		data[name] = f.Data
	}
	list, sig, ca, ring := data[trustset.RootListFile], data[trustset.RootListJWSFile], data[trustset.CABundleFile], data[trustset.KeyringFile]
	crls := map[string]string{} // the digests of the signatures of the CRLs, by label
	if len(made) != len(companySetNames(d.in.CertificateOnly))+len(d.crls)+len(d.vouches) || list == nil || sig == nil || ca == nil || (ring == nil) != d.in.CertificateOnly {
		count := "four"
		if d.in.CertificateOnly {
			count = "three"
		}
		return bad("files", "are not the %s files of the new trust set, the CRL of each key that signs one and the vouches of the keys that stay", count)
	}
	for _, label := range d.Signers() {
		if c := d.crls[label]; c != nil {
			var err error
			if crls[label], err = c.judge(data[crlFileName(label)]); err != nil {
				return nil, err
			}
		}
	}
	for name, vouch := range d.vouches {
		if !bytes.Equal(data[name], vouch) {
			return bad(name, "is not the vouch as it was")
		}
	}
	if !bytes.Equal(list, d.draft.ListJSON()) || !bytes.Equal(ca, d.draft.CABundle()) || !bytes.Equal(ring, d.draft.Keyring()) {
		return bad("files", "are not those of this revocation")
	}
	gone := d.old.list.Roots[d.old.at]
	var stay []rootlist.Root
	var primaries []byte
	for _, i := range d.stay {
		stay = append(stay, d.old.list.Roots[i])
		if !d.in.CertificateOnly {
			primaries = append(primaries, bytes.Join(d.old.keys[i], nil)...)
		}
	}

	// a host that holds the list before takes the new one as the next one
	v := rootlist.Verify(rootlist.Signed{JSON: list, JWS: sig}, rootlist.HeldTrust(d.old.held), d.in.Time)
	if !v.Accepted || v.Again || v.Wayback || v.List == nil {
		return bad(trustset.RootListFile, "is refused by a host that holds the previous list: check %d, %s", v.Check, string(v.Reason))
	}
	if n := v.List; n.Sequence != d.in.Sequence || !n.SignedAt.Equal(d.in.Time) || n.LastRecordSHA256 != d.in.LastRecordSHA256 ||
		!slices.Equal(n.Roots, stay) || len(n.Removals) != 1 || n.Removals[0].X509SPKISHA256 != gone.X509SPKISHA256 ||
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
	if err != nil || len(g.Signatures) != len(d.stay) {
		return bad(trustset.RootListJWSFile, "has not one signature of each key that stays")
	}
	var signed []files.ListSignature
	rest := ca
	for n, i := range d.stay {
		label := d.old.list.Roots[i].Label
		if s := g.Signatures[n]; s.Header.Kid != stay[n].X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, d.old.certs[i]) {
			return bad(trustset.RootListJWSFile, "the signature %d is not by the key %s, with the certificate that it has", n+1, label)
		}
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil || !bytes.Equal(block.Bytes, d.old.certs[i]) {
			return bad(trustset.CABundleFile, "does not hold the certificate of the key %s as it was", label)
		}
		signed = append(signed, files.ListSignature{Label: label, SHA256: digestHex(g.Signatures[n].Sig), CRL: crls[label]})
	}
	if v := rootlist.VerifyCABundle(ca, v.List); !v.Accepted {
		return bad(trustset.CABundleFile, "does not fit the root list: %s", v.Detail)
	}
	if !bytes.Equal(ring, primaries) {
		return bad(trustset.KeyringFile, "does not hold the certificates of the keys that stay as they were, and no other")
	}
	return signed, nil
}
