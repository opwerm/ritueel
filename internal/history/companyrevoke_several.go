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

// This file judges the revocation of a company's root key while two or more keys stay, as during the overlap after a key
// was added. Each key that stays signed the next root list (record 0007, rule 12). A key that stays keeps its
// certificate, its primary and its CRL as they were; the vouches are not kept, because the overlap has ended.

// noteCompanyRevokeBySeveral keeps the record as [checker.noteCompanyRevoke] does. Every key that signed counts for the
// card of the year.
func (ck *checker) noteCompanyRevokeBySeveral(folder string, rec *files.Record, signed []files.ListSignature) {
	ck.companyRevokes = append(ck.companyRevokes, &companyRevoke{folder: folder, prev: rec.PrevRecordSHA256, trustSequence: rec.TrustSequence,
		key: *rec.Revokes, several: signed})
	var labels []string
	for _, s := range signed {
		labels = append(labels, s.Label)
	}
	ck.companyUses = append(ck.companyUses, companyUse{prev: rec.PrevRecordSHA256, labels: labels})
}

// companyRevokeBySeveralDiffers says what is wrong with such a record and its trust set, or "".
func (ck *checker) companyRevokeBySeveralDiffers(n *companyRevoke) (string, error) {
	k := n.key
	if own, ok := ck.companyKeys[k.Label]; !ok || own.pin != k.X509SPKISHA256 || own.print != k.Fingerprint {
		return "revokes does not name the two keys of a company's label on a card", nil
	}
	// The record has no root, so no test mark: the material is held to the mark that the key itself has.
	data, st, err := ck.rd.read("roots/" + k.Label + "/" + files.RootJSONFile)
	if err != nil {
		return "", err
	}
	root, rerr := files.ReadRootJSON(data)
	if st.kind != standOK || rerr != nil {
		return "the root.json of the key that it revokes cannot be read", nil
	}
	if why, err := ck.companyRevokeMaterial(k, root.Test); why != "" || err != nil {
		return why, err
	}
	place, ok := ck.afterRecord(n.prev)
	if !ok {
		return "it is not on the chain of records, so what it revokes cannot be known", nil
	}
	set, _ := trustSetOf(k.TrustSet + "/" + companySetFiles(false)[0])
	if w := ck.listed[set]; w == nil || w.conflict || w.closes != "" || w.prev != n.prev {
		return "another record lists a file of its trust set", nil
	}
	base := ck.setBefore(place)
	if base == "" || k.BaseSet != "trust/"+base {
		return "base_set is not the trust set before its own in the chain of records", nil
	}
	// A root key is not added to a certificate root, so both sets have a keyring.
	before, ok1, err := ck.companySetBytes(base, false)
	if err != nil {
		return "", err
	}
	after, ok2, err := ck.companySetBytes(set, false)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
		return "its trust set, or the one before it, does not have the four files of a company's set", nil
	}
	if why := companyRevokeBySeveralSet(n, set, before, after); why != "" {
		return why, nil
	}
	// The form of the record lists no CRL of the revoked key, and no vouch.
	for _, s := range n.several {
		_, _, name := files.CompanyVouchFiles("", s.Label)
		was, had, err := ck.rd.read("trust/" + base + "/" + name)
		if err != nil {
			return "", err
		}
		is, has, err := ck.rd.read("trust/" + set + "/" + name)
		if err != nil {
			return "", err
		}
		if (had.kind == standOK) != (has.kind == standOK) || !bytes.Equal(was, is) {
			return "its trust set changes, adds or loses the CRL of " + s.Label + ", and a revocation signs none", nil
		}
	}
	return "", nil
}

// companyRevokeBySeveralSet holds the files of the set to the files of the one before it.
func companyRevokeBySeveralSet(n *companyRevoke, set string, before, after map[string][]byte) string {
	k := n.key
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
	gone := slices.IndexFunc(held.List.Roots, func(o rootlist.Root) bool { return o.Label == k.Label })
	number, _ := trustNumber(set)
	switch {
	case number != n.trustSequence || list.Sequence != n.trustSequence:
		return "the number of its trust set and the sequence of its root list are not its trust_sequence"
	case gone < 0 || held.List.Roots[gone].X509SPKISHA256 != k.X509SPKISHA256 || held.List.Roots[gone].OpenPGPFingerprint != k.Fingerprint:
		return "the key that it revokes is not a key of the list before it"
	case !slices.Equal(list.Roots, slices.Delete(slices.Clone(held.List.Roots), gone, gone+1)):
		return "its root list is not the list before it without the one key that it revokes"
	case !slices.EqualFunc(n.several, list.Roots, func(s files.ListSignature, r rootlist.Root) bool { return s.Label == r.Label }):
		return "its signatures are not one of each key that stays"
	case len(list.Removals) != 1 || list.Removals[0].X509SPKISHA256 != k.X509SPKISHA256 || files.Digest([]byte(list.Removals[0].Authorisation)) != k.RemovalSHA256:
		return "its root list does not hold the one removal of the key, with the authorisation that revokes names"
	}

	certsBefore, ok1 := bundleCerts(before["ca-bundle.pem"], held.List)
	certsAfter, ok2 := bundleCerts(after["ca-bundle.pem"], list)
	if !ok1 || !ok2 {
		return "its CA bundle, or the one before it, does not fit its root list"
	}
	ringBefore, ok1 := cutKeyring(before["keyring.gpg"])
	ringAfter, ok2 := cutKeyring(after["keyring.gpg"])
	if !ok1 || !ok2 || len(ringBefore) != len(held.List.Roots) || len(ringAfter) != len(list.Roots) {
		return "its keyring, or the one before it, does not hold one primary for each key of its root list"
	}
	certsBefore, ringBefore = slices.Delete(certsBefore, gone, gone+1), slices.Delete(ringBefore, gone, gone+1)
	g, err := jws.ParseGeneral(after["root-list.jws"], rootlist.ListTyp)
	if err != nil || len(g.Signatures) != len(list.Roots) {
		return "its root list is not signed by each key that stays"
	}
	for i, o := range list.Roots {
		if !bytes.Equal(certsAfter[i].Raw, certsBefore[i].Raw) {
			return "its trust set changes the certificate of " + o.Label + ", and a revocation changes none"
		}
		if !bytes.Equal(ringAfter[i], ringBefore[i]) {
			return "its trust set changes the primary of " + o.Label + ", and a revocation changes none"
		}
		s := g.Signatures[i]
		if s.Header.Kid != o.X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, certsAfter[i].Raw) {
			return "its root list is not signed by each key that stays, in their order and with the certificates that they have"
		}
		if d := sha256.Sum256(s.Sig); hex.EncodeToString(d[:]) != n.several[i].SHA256 {
			return "the root-list signature of " + o.Label + " in its trust set is not the one that its record names"
		}
	}
	return ""
}
