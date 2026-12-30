package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file judges the revocation of a company's root key (docs/reference/ceremony-record.md, "The revocation of a
// company's root key"). The record has no plan and no attempt. Its trust set is held to the one before it in the chain
// of records: the root list without the one key, with the removal authorisation that the birth of the key named,
// signed by the other key, and the certificate, the primary and the CRL of that other key as they were. A certificate root
// has no primary, so its record has no fingerprint and its trust set no keyring.

// companyRevoke is one record of revoke of a company's root key.
type companyRevoke struct {
	folder, prev  string
	trustSequence int64
	key           files.RevokedKey
	root          files.PlanRoot
	// certificateOnly is the marker of the record. Its keys then have no fingerprint, which holds it to the root.json files.
	certificateOnly bool
	// signature is the digest of the signature of the root list that the record names.
	signature string
	// several are the signatures when two or more keys stay; root and signature are then empty.
	several []files.ListSignature
}

// noteCompanyRevoke keeps the record until the chain of records and every trust set are known. The key that signed
// counts for the card of the year.
func (ck *checker) noteCompanyRevoke(folder string, rec *files.Record) {
	if signed := rec.RootListSignatures(); signed != nil {
		ck.noteCompanyRevokeBySeveral(folder, rec, signed)
		return
	}
	ck.companyRevokes = append(ck.companyRevokes, &companyRevoke{folder: folder, prev: rec.PrevRecordSHA256, trustSequence: rec.TrustSequence,
		key: *rec.Revokes, root: *rec.Root, certificateOnly: rec.CertificateOnly, signature: rec.RootListSignature()})
	ck.companyUses = append(ck.companyUses, companyUse{prev: rec.PrevRecordSHA256, labels: []string{rec.Root.Label}})
}

// companyRevokesHeld holds each record of revoke of a company's root key to the chain of records.
func (ck *checker) companyRevokesHeld() error {
	for _, n := range ck.companyRevokes {
		why, err := ck.companyRevokeDiffers(n)
		if err != nil {
			return err
		}
		if why != "" {
			ck.badRecord(n.folder)("%s", why)
		}
	}
	return nil
}

// companyRevokeDiffers says what is wrong with a record of revoke of a company's root key and its trust set, or "".
func (ck *checker) companyRevokeDiffers(n *companyRevoke) (string, error) {
	if n.several != nil {
		return ck.companyRevokeBySeveralDiffers(n)
	}
	k, r := n.key, n.root
	if own, ok := ck.companyKeys[k.Label]; !ok || own.pin != k.X509SPKISHA256 || own.print != k.Fingerprint {
		return "revokes does not name the two keys of a company's label on a card", nil
	}
	if own, ok := ck.companyKeys[r.Label]; !ok || r.Label == k.Label || own.pin != r.X509 || own.print != r.OpenPGP {
		return "its root is not the two keys of another label of the company on a card", nil
	}
	if why, err := ck.companyRevokeMaterial(k, r.Test); why != "" || err != nil {
		return why, err
	}
	place, ok := ck.afterRecord(n.prev)
	if !ok {
		return "it is not on the chain of records, so what it revokes cannot be known", nil
	}
	set, _ := trustSetOf(k.TrustSet + "/" + companySetFiles(n.certificateOnly)[0])
	if w := ck.listed[set]; w == nil || w.conflict || w.closes != "" || w.prev != n.prev {
		return "another record lists a file of its trust set", nil
	}
	base := ck.setBefore(place)
	if base == "" || k.BaseSet != "trust/"+base {
		return "base_set is not the trust set before its own in the chain of records", nil
	}
	before, ok1, err := ck.companySetBytes(base, n.certificateOnly)
	if err != nil {
		return "", err
	}
	after, ok2, err := ck.companySetBytes(set, n.certificateOnly)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
		if n.certificateOnly {
			return "its trust set, or the one before it, does not have the three files of the set of a certificate root", nil
		}
		return "its trust set, or the one before it, does not have the four files of a company's set", nil
	}
	if why := companyRevokeSet(n, set, before, after); why != "" {
		return why, nil
	}
	return ck.companyRevokeCRLs(n, base, set)
}

// companyRevokeCRLs holds the CRLs of the set to those of the one before it (docs/reference/crl.md): the key that stays
// keeps its CRL as it was, and the revoked key has none any more.
func (ck *checker) companyRevokeCRLs(n *companyRevoke, base, set string) (string, error) {
	labels := []rootlist.Root{{Label: n.root.Label}, {Label: n.key.Label}}
	before, ok1, err := ck.companyCRLs(base, labels)
	if err != nil {
		return "", err
	}
	after, ok2, err := ck.companyCRLs(set, labels)
	if err != nil {
		return "", err
	}
	was, had := before[n.root.Label]
	is, has := after[n.root.Label]
	switch _, gone := after[n.key.Label]; {
	case !ok1 || !ok2:
		return "a CRL of its trust set, or of the one before it, is not a file", nil
	case gone:
		return "its trust set has a CRL of the key that it revokes", nil
	case had != has || !bytes.Equal(was, is):
		return "its trust set changes, adds or loses the CRL of " + n.root.Label + ", and a revocation signs none", nil
	}
	return "", nil
}

// companyRevokeMaterial holds the two digests of the record to those that the root.json of the key names, and the test
// mark to that of the key. A certificate root has no revocation there, and its record none.
func (ck *checker) companyRevokeMaterial(k files.RevokedKey, test bool) (string, error) {
	data, st, err := ck.rd.read("roots/" + k.Label + "/" + files.RootJSONFile)
	if err != nil {
		return "", err
	}
	if st.kind != standOK {
		return "the root.json of the key that it revokes cannot be read", nil
	}
	root, rerr := files.ReadRootJSON(data)
	switch {
	case rerr != nil:
		return "the root.json of the key that it revokes cannot be read", nil
	case root.Revocations[k.Reason] != k.RevocationSHA256:
		return "the revocation is not the one that the root.json of the key names for the reason", nil
	case root.RemovalSHA256 != k.RemovalSHA256:
		return "the removal authorisation is not the one that the root.json of the key names", nil
	case root.Test != test:
		return "the test mark of its root is not that of the company's keys", nil
	}
	return "", nil
}

// companyRevokeSet holds the files of the set to the files of the one before it.
func companyRevokeSet(n *companyRevoke, set string, before, after map[string][]byte) string {
	k, r := n.key, n.root
	held, err := rootlist.ParseHeld(before["root-list.json"])
	if err != nil {
		return "the root list of the set before it cannot be read"
	}
	list, err := rootlist.ParseList(after["root-list.json"])
	if err != nil {
		return "its root list cannot be read"
	}
	if v := rootlist.Verify(rootlist.Signed{JSON: after["root-list.json"], JWS: after["root-list.jws"]}, rootlist.HeldTrust(held), list.SignedAt); !v.Accepted || v.Again || v.Wayback {
		return fmt.Sprintf("a host that holds the list before it does not take its root list: check %d, %s", v.Check, v.Reason)
	}
	at := slices.IndexFunc(held.List.Roots, func(o rootlist.Root) bool { return o.Label == r.Label })
	gone := slices.IndexFunc(held.List.Roots, func(o rootlist.Root) bool { return o.Label == k.Label })
	number, _ := trustNumber(set)
	switch {
	case number != n.trustSequence || list.Sequence != n.trustSequence:
		return "the number of its trust set and the sequence of its root list are not its trust_sequence"
	case at < 0 || held.List.Roots[at].X509SPKISHA256 != r.X509 || held.List.Roots[at].OpenPGPFingerprint != r.OpenPGP:
		return "its root is not a key of the list before it"
	case gone < 0 || held.List.Roots[gone].X509SPKISHA256 != k.X509SPKISHA256 || held.List.Roots[gone].OpenPGPFingerprint != k.Fingerprint:
		return "the key that it revokes is not a key of the list before it"
	case !slices.Equal(list.Roots, slices.Delete(slices.Clone(held.List.Roots), gone, gone+1)):
		return "its root list is not the list before it without the one key that it revokes"
	case len(list.Removals) != 1 || list.Removals[0].X509SPKISHA256 != k.X509SPKISHA256 || files.Digest([]byte(list.Removals[0].Authorisation)) != k.RemovalSHA256:
		return "its root list does not hold the one removal of the key, with the authorisation that revokes names"
	}

	certsBefore, ok1 := bundleCerts(before["ca-bundle.pem"], held.List)
	certsAfter, ok2 := bundleCerts(after["ca-bundle.pem"], list)
	if !ok1 || !ok2 {
		return "its CA bundle, or the one before it, does not fit its root list"
	}
	var ringBefore, ringAfter [][]byte
	if !n.certificateOnly {
		ringBefore, ok1 = cutKeyring(before["keyring.gpg"])
		ringAfter, ok2 = cutKeyring(after["keyring.gpg"])
		if !ok1 || !ok2 || len(ringBefore) != len(held.List.Roots) || len(ringAfter) != len(list.Roots) {
			return "its keyring, or the one before it, does not hold one primary for each key of its root list"
		}
		ringBefore = slices.Delete(ringBefore, gone, gone+1)
	}
	certsBefore = slices.Delete(certsBefore, gone, gone+1)
	for i, o := range list.Roots {
		if !bytes.Equal(certsAfter[i].Raw, certsBefore[i].Raw) {
			return "its trust set changes the certificate of " + o.Label + ", and a revocation changes none"
		}
		if !n.certificateOnly && !bytes.Equal(ringAfter[i], ringBefore[i]) {
			return "its trust set changes the primary of " + o.Label + ", and a revocation changes none"
		}
	}

	signer := certsAfter[slices.IndexFunc(list.Roots, func(o rootlist.Root) bool { return o.Label == r.Label })]
	g, err := jws.ParseGeneral(after["root-list.jws"], rootlist.ListTyp)
	if err != nil || len(g.Signatures) != 1 || g.Signatures[0].Header.Kid != r.X509 || g.Signatures[0].Cert == nil || !bytes.Equal(g.Signatures[0].Cert.Raw, signer.Raw) {
		return "its root list is not signed by its root alone, with the certificate that the key has"
	}
	if d := sha256.Sum256(g.Signatures[0].Sig); hex.EncodeToString(d[:]) != n.signature {
		return "the root-list of its trust set is not the signature that its record names"
	}
	return ""
}
