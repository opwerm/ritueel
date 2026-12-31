package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file judges the CRL that a root key of a company signs at every ceremony in which it signs (record 0006, rules 24
// and 55; docs/reference/crl.md), and the vouches that a revocation carries on. What a CRL must revoke is told by the
// history: by the records of revoke and of the end of a root key, and by the cross-certificates in the trust sets that
// ceremonies listed before them.
// The set of a stopped ceremony counts too. It is not trust, but its cross-certificate is signed, and a client that trusts
// the key that signed it trusts what it certifies. It is told here with code that no ceremony uses.

// crlReasonOf are the reason codes of a CRL for the reasons of a record.
var crlReasonOf = map[string]pki.CRLReason{files.ReasonCompromised: pki.CRLKeyCompromise, files.ReasonSuperseded: pki.CRLSuperseded}

// closedCross is a cross-certificate that a closing record lists: the digest of the record before the closing one, the path
// of the file and the label of the key that signed.
type closedCross struct{ prev, path, by string }

// noteClosedCrosses keeps the cross-certificates that the closing record lists, until the chain of records is known.
func (ck *checker) noteClosedCrosses(rec *files.Record) {
	for _, a := range rec.Artifacts {
		set, ok := trustSetOf(a.Path)
		name := strings.TrimPrefix(a.Path, "trust/"+set+"/")
		if label, by, vouch := files.VouchLabels(name); ok && vouch {
			if _, cross, _ := files.CompanyVouchFiles(label, by); name == cross {
				ck.closedCrosses = append(ck.closedCrosses, closedCross{prev: rec.PrevRecordSHA256, path: a.Path, by: by})
			}
		}
	}
}

// closedEntries are the entries for the cross-certificates of the key label in the trust sets that ceremonies closed before
// the place left. gone are the entries of the revoked and the ended keys, by their pin, without a certificate: a certificate
// for such a key is revoked with it. One for a key that never came on the root list of a company is revoked from its own first second.
// One for a key that stands is not revoked.
func (ck *checker) closedEntries(label string, place int, gone map[string]pki.CRLEntry) (entries []pki.CRLEntry, why string, err error) {
	var signer *x509.Certificate
	for _, c := range ck.closedCrosses {
		if at, ok := ck.afterRecord(c.prev); c.by != label || !ok || at >= place {
			continue
		}
		if signer == nil {
			if signer, err = ck.certificateBefore(label, place); err != nil {
				return nil, "", err
			}
			if signer == nil {
				return nil, "the certificate of " + label + " before this ceremony cannot be read, so what its CRL must revoke cannot be known", nil
			}
		}
		file, st, err := ck.rd.read(c.path)
		if err != nil {
			return nil, "", err
		}
		block, _ := pem.Decode(file)
		if st.kind != standOK || block == nil {
			continue
		}
		cert, cerr := x509.ParseCertificate(block.Bytes)
		if cerr != nil || signer.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
			continue // what the key did not sign certifies nothing: the file was damaged when the attempt was closed
		}
		digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		pin := hex.EncodeToString(digest[:])
		entry, revoked := gone[pin]
		if !revoked {
			if slices.ContainsFunc(slices.Collect(maps.Values(ck.companyKeys)), func(k companyKey) bool { return k.pin == pin }) {
				continue
			}
			entry = pki.CRLEntry{RevokedAt: cert.NotBefore, Reason: pki.CRLCessationOfOperation}
		}
		entry.Serial, entry.NotAfter = cert.SerialNumber, cert.NotAfter
		entries = append(entries, entry)
	}
	return entries, "", nil
}

// certificateBefore is the certificate of the key label in the trust set that stands last before the place, or nil.
func (ck *checker) certificateBefore(label string, place int) (*x509.Certificate, error) {
	dir := "trust/" + ck.setBefore(place) + "/"
	data, _, err := ck.rd.read(dir + "root-list.json")
	if err != nil {
		return nil, err
	}
	bundle, _, err := ck.rd.read(dir + "ca-bundle.pem")
	if err != nil {
		return nil, err
	}
	list, lerr := rootlist.ParseList(data)
	if lerr != nil {
		return nil, nil
	}
	certs, ok := bundleCerts(bundle, list)
	at := rootAt(list, label)
	if !ok || at < 0 {
		return nil, nil
	}
	return certs[at], nil
}

// goneKey is a root key that left the root list: the digest of the record before the ceremony, the trust set that this
// ceremony listed, with "trust/" before it, the label and the pin of the key, and the reason code of its certificates.
type goneKey struct {
	prev, set, label, pin string
	reason                pki.CRLReason
}

// goneKeys are the root keys that were revoked, and those that ended in good order. An ended key is not a revoked key, but
// a certificate for it vouches for a retired root (record 0007), so it is revoked as one that is used no more.
func (ck *checker) goneKeys() (out []goneKey) {
	for _, r := range ck.companyRevokes {
		out = append(out, goneKey{prev: r.prev, set: r.key.TrustSet, label: r.key.Label, pin: r.key.X509SPKISHA256, reason: crlReasonOf[r.key.Reason]})
	}
	for _, n := range ck.companyRetirements {
		k := goneKey{prev: n.prev, set: "trust/" + n.set, label: n.label, reason: pki.CRLCessationOfOperation}
		for _, s := range n.plan.Signers { // held to the root list before it, like the label
			if s.Label == n.label {
				k.pin = s.X509
			}
		}
		out = append(out, k)
	}
	return out
}

// crlEntries are the certificates that a CRL of the key label must revoke when the key signs it at the place in the chain of
// records: each cross-certificate that it made for a key that was revoked by then or that ended, or that never came to be a
// root key, also one whose own time is over. why says what cannot be read, or is "".
func (ck *checker) crlEntries(label string, place int) (entries []pki.CRLEntry, why string, err error) {
	seen, revoked := map[string]bool{}, map[string]pki.CRLEntry{}
	for _, r := range ck.goneKeys() {
		gone, ok := ck.afterRecord(r.prev)
		if !ok || gone > place {
			continue
		}
		data, st, err := ck.rd.read(r.set + "/root-list.json")
		if err != nil {
			return nil, "", err
		}
		list, lerr := rootlist.ParseList(data)
		if st.kind != standOK || lerr != nil {
			return nil, "the root list with which " + r.label + " left cannot be read, so what the CRL of " + label + " must revoke cannot be known", nil
		}
		revoked[r.pin] = pki.CRLEntry{RevokedAt: list.SignedAt, Reason: r.reason}
		for _, set := range slices.Sorted(maps.Keys(ck.listed)) {
			w := ck.listed[set]
			if at, ok := ck.afterRecord(w.prev); w.conflict || w.closes != "" || !ok || at >= gone {
				continue
			}
			cross, why, err := ck.crossIn(set, r.label, label)
			if err != nil || why != "" {
				return nil, why, err
			}
			if cross == nil || seen[cross.Serial.Text(16)] {
				continue
			}
			seen[cross.Serial.Text(16)] = true
			entries = append(entries, pki.CRLEntry{Serial: cross.Serial, RevokedAt: list.SignedAt, Reason: r.reason, NotAfter: cross.NotAfter})
		}
	}
	closed, why, err := ck.closedEntries(label, place, revoked)
	if err != nil || why != "" {
		return nil, why, err
	}
	for _, e := range closed {
		if !seen[e.Serial.Text(16)] {
			seen[e.Serial.Text(16)] = true
			entries = append(entries, e)
		}
	}
	slices.SortFunc(entries, func(a, b pki.CRLEntry) int { return a.Serial.Cmp(b.Serial) })
	return entries, "", nil
}

// crossIn is the cross-certificate of the key label by the key by in the trust set, or nil when the set holds none.
func (ck *checker) crossIn(set, label, by string) (*pki.CrossCertificate, string, error) {
	_, name, _ := files.CompanyVouchFiles(label, by)
	dir := "trust/" + set + "/"
	file, st, err := ck.rd.read(dir + name)
	if err != nil || st.kind == standMissing {
		return nil, "", err
	}
	why := "the cross-certificate " + dir + name + " cannot be read"
	listJSON, listStands, err := ck.rd.read(dir + "root-list.json")
	if err != nil {
		return nil, "", err
	}
	bundle, bundleStands, err := ck.rd.read(dir + "ca-bundle.pem")
	if err != nil {
		return nil, "", err
	}
	list, lerr := rootlist.ParseList(listJSON)
	if st.kind != standOK || listStands.kind != standOK || bundleStands.kind != standOK || lerr != nil {
		return nil, why, nil
	}
	certs, ok := bundleCerts(bundle, list)
	of, from := rootAt(list, label), rootAt(list, by)
	if !ok || of < 0 || from < 0 {
		return nil, why, nil
	}
	cross, cerr := pki.ReadCross(file, certs[from].Raw, certs[of].Raw)
	if cerr != nil {
		return nil, why, nil
	}
	return cross, "", nil
}

// rootAt is the place of the label in the list, or -1.
func rootAt(list *rootlist.List, label string) int {
	return slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == label })
}

// signedCRL holds a CRL to the ceremony in which the key of the certificate root signed it: to the number of its trust set,
// to the time of its root list, and to the entries that the history says, without those of certificates that ended before
// that time. whose names the key in a finding. It returns the digest of the signature, or what is wrong.
func signedCRL(file []byte, root *x509.Certificate, whose string, sequence int64, signedAt time.Time, entries []pki.CRLEntry) (signature [sha256.Size]byte, why string) {
	crl, err := pki.ReadCRL(file, root.Raw)
	if err != nil {
		return signature, "the CRL of " + whose + " is not one that " + whose + " signed: " + err.Error()
	}
	want := slices.DeleteFunc(slices.Clone(entries), func(e pki.CRLEntry) bool { return e.NotAfter.Before(signedAt) })
	end, err := pki.AddMonths(signedAt, pki.CRLValidityMonths)
	switch {
	case crl.Number != sequence:
		return signature, "the number of the CRL of " + whose + " is not its trust_sequence"
	case err != nil || !crl.ThisUpdate.Equal(signedAt) || !crl.NextUpdate.Equal(end):
		return signature, "the CRL of " + whose + " does not start at the ceremony time and end 25 months later"
	case !slices.EqualFunc(crl.Entries, want, func(is, want pki.CRLEntry) bool {
		return is.Serial.Cmp(want.Serial) == 0 && is.RevokedAt.Equal(want.RevokedAt) && is.Reason == want.Reason
	}):
		return signature, "the CRL of " + whose + " does not revoke the cross-certificates that are still valid for the keys that were revoked or that ended, and no other certificate"
	}
	list, err := x509.ParseRevocationList(crl.DER)
	if err != nil {
		return signature, "the CRL of " + whose + " cannot be read"
	}
	return sha256.Sum256(list.Signature), ""
}

// companyRevokeCRLs holds the CRLs of the set of a revocation to the one before it and to the record. The revoked key has none
// any more. Each key that stays signed its next CRL when it had one or had certified a revoked key, and has none otherwise.
func (ck *checker) companyRevokeCRLs(n *companyRevoke, place int, base, set string, before, after map[string][]byte) (string, error) {
	held, err1 := rootlist.ParseList(before["root-list.json"])
	list, err2 := rootlist.ParseList(after["root-list.json"])
	if err1 != nil || err2 != nil {
		return "its root list, or the one before it, cannot be read", nil
	}
	certs, ok := bundleCerts(after["ca-bundle.pem"], list)
	if !ok {
		return "its CA bundle does not fit its root list", nil
	}
	was, ok1, err := ck.companyCRLs(base, held.Roots)
	if err != nil {
		return "", err
	}
	is, ok2, err := ck.companyCRLs(set, held.Roots)
	if err != nil {
		return "", err
	}
	switch {
	case !ok1 || !ok2:
		return "a CRL of its trust set, or of the one before it, is not a file", nil
	case is[n.key.Label] != nil:
		return "its trust set has a CRL of the key that it revokes", nil
	}
	for i, r := range list.Roots {
		entries, why, err := ck.crlEntries(r.Label, place)
		if err != nil || why != "" {
			return why, err
		}
		at := slices.IndexFunc(n.signed, func(s files.ListSignature) bool { return s.Label == r.Label })
		if at < 0 {
			return "its signatures are not one of each key that stays", nil
		}
		must, digest := was[r.Label] != nil || len(entries) > 0, n.signed[at].CRL
		switch {
		case must && (is[r.Label] == nil || digest == ""):
			return "the key " + r.Label + " has a CRL, or must revoke a certificate, and did not sign its next CRL", nil
		case !must && (is[r.Label] != nil || digest != ""):
			return "its trust set has a CRL of " + r.Label + ", which had none and has no certificate to revoke", nil
		case !must:
			continue
		}
		made, why := signedCRL(is[r.Label], certs[i], r.Label, n.trustSequence, list.SignedAt, entries)
		if why != "" {
			return why, nil
		}
		if hex.EncodeToString(made[:]) != digest {
			return "the CRL of " + r.Label + " in its trust set is not the signature that its record names", nil
		}
	}
	return "", nil
}

// carriedVouches holds the vouches of the keys that stay for one another to those of the set before: each pair that has not
// ended is there byte for byte, and no other. One by or for the revoked key is not carried on. A certificate root has the
// cross-certificate alone.
func (ck *checker) carriedVouches(base, set string, list *rootlist.List, certificateOnly bool) (string, error) {
	for _, by := range list.Roots {
		for _, of := range list.Roots {
			if of.Label == by.Label {
				continue
			}
			cross, why, err := ck.crossIn(base, of.Label, by.Label)
			if err != nil || why != "" {
				return why, err
			}
			for _, file := range files.CompanyVouches(of.Label, by.Label, certificateOnly) {
				was, _, err := ck.rd.read("trust/" + base + "/" + file)
				if err != nil {
					return "", err
				}
				is, stands, err := ck.rd.read("trust/" + set + "/" + file)
				if err != nil {
					return "", err
				}
				switch carried := cross != nil && cross.NotAfter.After(list.SignedAt); {
				case carried && (stands.kind != standOK || !bytes.Equal(was, is)):
					return "its trust set changes or loses " + file + ", a vouch between two keys that stay", nil
				case !carried && stands.kind != standMissing:
					return "its trust set has " + file + ", which the set before it has not or which has ended", nil
				}
			}
		}
	}
	return "", nil
}
