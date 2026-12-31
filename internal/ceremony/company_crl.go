package ceremony

import (
	"bytes"
	"crypto"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is about the CRL that a root key of a company signs at every ceremony in which it signs (record 0006, rule
// 24, and docs/reference/crl.md): what the next one must revoke, how it is planned and signed, and how it is judged. A
// key that has no CRL and certified nothing signs none (record 0006, rule 55).
//
// What a CRL revokes is a cross-certificate: when a root key is revoked, or ends in good order, a client that trusts only
// the key that vouched for it would go on to trust it through that certificate, for up to 13 months. An entry is in every
// later CRL of the key until the certificate has ended. The CRL itself does not say that end, so it is read from the
// certificates.

// ReasonCessation is the reason of a root key that ended in good order. The key is not revoked, but a certificate for it
// vouches for a retired root (record 0007, the road not taken with a cross-certificate that outlives the overlap).
const ReasonCessation = "cessation"

// KeyRevocation is a root key that leaves the root list in the present ceremony, at the time of its root list. Reason is
// that of the record of a revocation, compromised or superseded, or [ReasonCessation] for a key that ends.
type KeyRevocation struct {
	Label  string
	At     time.Time
	Reason string
}

// NextCRLEntries are the entries that the next CRL of the root key signer must have, also those of a certificate that has
// ended, which [pki.CRLTBS] leaves out. st is the state of a history that holds, and now a key that the present ceremony
// revokes or ends, or nil.
//
// They are read from the cross-certificates of every trust set that a completed ceremony listed before the key left:
// signer signed each of them, and the record lists its digest, so no other file has to say a serial or an end a second
// time. An older set counts too, because each yearly renewal during the overlap makes a new cross-certificate while the
// one before it has not ended.
//
// The trust set of a stopped adding of a root key is not trust, but its cross-certificate is signed, and a client that
// trusts signer trusts the key in it. So the cross-certificates that a closing record lists count too ([addClosedEntries]).
func NextCRLEntries(fsys fsx.FS, st *history.State, signer string, now *KeyRevocation) ([]pki.CRLEntry, error) {
	if st == nil {
		return nil, errors.New("the history gave no state, and nothing was written")
	}
	if now == nil && !keyLeft(st.Lists) && !slices.ContainsFunc(st.Chain, func(c history.CeremonyInfo) bool {
		return c.Command == files.CommandRevoke || c.Command == files.CommandClose
	}) {
		return nil, nil // no record has to be read
	}
	var sets []listedSet
	var closed []*x509.Certificate
	var out []pki.CRLEntry
	revoked := map[string]pki.CRLEntry{} // by the pin of the key, without a certificate
	add := func(gone KeyRevocation) error {
		reason, ok := crlReasons[gone.Reason]
		if !ok {
			return ownf("the reason of the revocation of %s has no reason code of a CRL", jsonset.EscapeExact(gone.Label))
		}
		for _, set := range sets {
			cross, err := set.cross(gone.Label, signer)
			if err != nil {
				return err
			}
			if cross != nil && !slices.ContainsFunc(out, func(e pki.CRLEntry) bool { return e.Serial.Cmp(cross.Serial) == 0 }) {
				out = append(out, pki.CRLEntry{Serial: cross.Serial, RevokedAt: gone.At, Reason: reason, NotAfter: cross.NotAfter})
			}
		}
		return nil
	}
	for _, c := range st.Chain {
		closes := c.Command == files.CommandClose
		if c.Outcome != files.OutcomeCompleted && !closes {
			continue
		}
		data, err := readListed(fsys, historyDir+"/"+c.Folder+"/"+files.RecordFile, c.SHA256)
		if err != nil {
			return nil, err
		}
		rec, err := files.ReadRecord(data)
		if err != nil {
			return nil, fmt.Errorf("a record of the history cannot be read, and nothing was written: %w", err)
		}
		if closes {
			crosses, err := closedCrosses(fsys, rec, signer)
			if err != nil {
				return nil, err
			}
			closed = append(closed, crosses...)
			continue // the set of a stopped ceremony is not trust
		}
		set := listedSet{fsys: fsys, files: rec.Artifacts}
		if rec.RevokesCompanyKey() {
			list, err := set.list(rec.Revokes.TrustSet)
			if err != nil {
				return nil, err
			}
			gone := KeyRevocation{Label: rec.Revokes.Label, At: list.SignedAt, Reason: rec.Revokes.Reason}
			if err := add(gone); err != nil {
				return nil, err
			}
			revoked[rec.Revokes.X509SPKISHA256] = pki.CRLEntry{RevokedAt: gone.At, Reason: crlReasons[gone.Reason]}
		}
		if label, ok := files.CompanyRetireLabel(rec.Applied); ok {
			list, err := set.list(set.dir())
			if err != nil {
				return nil, err
			}
			gone := KeyRevocation{Label: label, At: list.SignedAt, Reason: ReasonCessation}
			if err := add(gone); err != nil {
				return nil, err
			}
			pin, err := pinBefore(sets, label)
			if err != nil {
				return nil, err
			}
			revoked[pin] = pki.CRLEntry{RevokedAt: gone.At, Reason: crlReasons[gone.Reason]}
		}
		sets = append(sets, set)
	}
	if now != nil {
		if err := add(*now); err != nil {
			return nil, err
		}
	}
	if len(closed) == 0 {
		return out, nil
	}
	return addClosedEntries(out, sets, closed, revoked, signer, now)
}

// keyLeft reports whether a key of one of the root lists is not on the list after it: it was revoked, or it ended.
func keyLeft(lists []history.RootList) bool {
	for i, l := range lists[:max(len(lists)-1, 0)] {
		if slices.ContainsFunc(l.Keys, func(k history.RootKey) bool {
			return !slices.ContainsFunc(lists[i+1].Keys, func(next history.RootKey) bool { return next.Pin == k.Pin })
		}) {
			return true
		}
	}
	return false
}

// pinBefore is the pin of the key of the label on the newest root list of the sets.
func pinBefore(sets []listedSet, label string) (string, error) {
	for _, set := range slices.Backward(sets) {
		dir := set.dir()
		if dir == "" {
			continue
		}
		list, err := set.list(dir)
		if err != nil {
			return "", err
		}
		if i := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == label }); i >= 0 {
			return list.Roots[i].X509SPKISHA256, nil
		}
		break
	}
	return "", ownf("the root key %s ended, and the root list before that does not hold it", jsonset.EscapeExact(label))
}

// closedCrosses reads the cross-certificates by the key signer that the closing record lists. A file that holds no
// certificate was damaged when the attempt was closed, and revokes nothing.
func closedCrosses(fsys fsx.FS, rec *files.Record, signer string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, a := range rec.Artifacts {
		rest, inTrust := strings.CutPrefix(a.Path, trustDir+"/")
		_, name, inSet := strings.Cut(rest, "/")
		label, by, vouch := files.VouchLabels(name)
		if !inTrust || !inSet || !vouch || by != signer {
			continue
		}
		if _, cross, _ := files.CompanyVouchFiles(label, by); name != cross {
			continue // the OpenPGP vouch: no CRL speaks of it
		}
		data, err := readListed(fsys, a.Path, a.SHA256)
		if err != nil {
			return nil, err
		}
		if cert := certificateOf(data); cert != nil {
			out = append(out, cert)
		}
	}
	return out, nil
}

// certificateOf is the first certificate of a file, or nil when the file holds none that can be read.
func certificateOf(data []byte) *x509.Certificate {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

// signedByRoot says that the key of root signed cert. What it did not sign certifies nothing, and no CRL lists it.
func signedByRoot(root, cert *x509.Certificate) bool {
	return root.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// addClosedEntries adds the entries of the cross-certificates of closed ceremonies that the key signer really signed. The
// pin of the key in one decides: that of a key that was revoked, or that ended, is revoked with it, and that of a key that
// still signs for the company is not. A key that never came on a root list has neither, so the certificate is revoked from its
// own first second: it never was to be trusted.
func addClosedEntries(out []pki.CRLEntry, sets []listedSet, closed []*x509.Certificate, revoked map[string]pki.CRLEntry, signer string, now *KeyRevocation) ([]pki.CRLEntry, error) {
	pins := map[string]bool{}
	var root *x509.Certificate
	for _, set := range sets {
		dir := set.dir()
		if dir == "" {
			continue
		}
		list, certs, err := set.roots(dir)
		if err != nil {
			return nil, err
		}
		root = nil
		for _, r := range list.Roots {
			pins[r.X509SPKISHA256] = true
			if now != nil && r.Label == now.Label {
				revoked[r.X509SPKISHA256] = pki.CRLEntry{RevokedAt: now.At, Reason: crlReasons[now.Reason]}
			}
		}
		if der := certs[signer]; der != nil {
			if root, err = x509.ParseCertificate(der); err != nil {
				return nil, ownf("the certificate of %s in %s cannot be read", jsonset.EscapeExact(signer), jsonset.EscapeExact(dir))
			}
		}
	}
	if root == nil {
		return nil, ownf("the newest trust set of the history has no certificate of %s", jsonset.EscapeExact(signer))
	}
	for _, cert := range closed {
		if !signedByRoot(root, cert) {
			continue
		}
		pin := files.Digest(cert.RawSubjectPublicKeyInfo)
		entry, gone := revoked[pin]
		switch {
		case !gone && pins[pin]:
			continue
		case !gone:
			entry = pki.CRLEntry{RevokedAt: cert.NotBefore, Reason: pki.CRLCessationOfOperation}
		}
		entry.Serial, entry.NotAfter = cert.SerialNumber, cert.NotAfter
		if !slices.ContainsFunc(out, func(e pki.CRLEntry) bool { return e.Serial.Cmp(entry.Serial) == 0 }) {
			out = append(out, entry)
		}
	}
	return out, nil
}

// crlReasons are the reason codes of a CRL for the reason why a root key left (docs/reference/crl.md, the profile).
var crlReasons = map[string]pki.CRLReason{files.ReasonCompromised: pki.CRLKeyCompromise, files.ReasonSuperseded: pki.CRLSuperseded,
	ReasonCessation: pki.CRLCessationOfOperation}

// readListed reads a file that the history names with its digest.
func readListed(fsys fsx.FS, name, digest string) ([]byte, error) {
	data, err := fsx.ReadFile(fsys, name)
	if err == nil && files.Digest(data) != digest {
		err = errors.New("the file is not the one that the history names")
	}
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(name), err)
	}
	return data, nil
}

// listedSet are the files that a completed ceremony listed, with those of its one trust set among them.
type listedSet struct {
	fsys  fsx.FS
	files []files.FileRef
}

// read reads the listed file of the path, or is nil when the ceremony lists none.
func (s listedSet) read(path string) ([]byte, error) {
	i := slices.IndexFunc(s.files, func(f files.FileRef) bool { return f.Path == path })
	if i < 0 {
		return nil, nil
	}
	return readListed(s.fsys, path, s.files[i].SHA256)
}

func (s listedSet) list(dir string) (*rootlist.List, error) {
	data, err := s.read(dir + "/" + trustset.RootListFile)
	if err != nil {
		return nil, err
	}
	list, err := rootlist.ParseList(data)
	if err != nil {
		return nil, ownErr(err, "a root list of the history cannot be read")
	}
	return list, nil
}

// dir is the folder of the trust set, or "" when the ceremony listed no root list.
func (s listedSet) dir() string {
	for _, f := range s.files {
		if dir, ok := strings.CutSuffix(f.Path, "/"+trustset.RootListFile); ok && strings.HasPrefix(dir, trustDir+"/") {
			return dir
		}
	}
	return ""
}

// roots are the root list of the set in the folder dir, and the DER certificate of each of its keys by its label.
func (s listedSet) roots(dir string) (*rootlist.List, map[string][]byte, error) {
	list, err := s.list(dir)
	if err != nil {
		return nil, nil, err
	}
	rest, err := s.read(dir + "/" + trustset.CABundleFile)
	if err != nil {
		return nil, nil, err
	}
	certs := map[string][]byte{} // the history holds the bundle to the list: one certificate for each root, in its order
	for _, r := range list.Roots {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, nil, ownf("a CA bundle of the history has fewer certificates than its root list has keys")
		}
		certs[r.Label] = block.Bytes
	}
	return list, certs, nil
}

// cross is the cross-certificate of the key label by the key by in the set, or nil when it holds none.
func (s listedSet) cross(label, by string) (*pki.CrossCertificate, error) {
	_, name, _ := files.CompanyVouchFiles(label, by)
	i := slices.IndexFunc(s.files, func(f files.FileRef) bool { return strings.HasSuffix(f.Path, "/"+name) })
	if i < 0 {
		return nil, nil
	}
	path := s.files[i].Path
	dir := strings.TrimSuffix(path, "/"+name)
	file, err := s.read(path)
	if err != nil {
		return nil, err
	}
	_, certs, err := s.roots(dir)
	if err != nil {
		return nil, err
	}
	made, err := pki.ReadCross(file, certs[by], certs[label])
	if err != nil {
		return nil, ownErr(err, "the cross-certificate %s cannot be read", jsonset.EscapeExact(path))
	}
	return made, nil
}

// currentEntries are the entries of a CRL of the time at: those of certificates that have not ended by then, in the order
// of the serials.
func currentEntries(entries []pki.CRLEntry, at time.Time) []pki.CRLEntry {
	out := slices.DeleteFunc(slices.Clone(entries), func(e pki.CRLEntry) bool { return e.NotAfter.Before(at) })
	slices.SortFunc(out, func(a, b pki.CRLEntry) int { return a.Serial.Cmp(b.Serial) })
	return out
}

// revocationCRL is the next CRL of a root key that stays when another one is revoked, planned and not signed.
type revocationCRL struct {
	label  string
	params pki.CRLParams
	tbs    []byte
}

// planRevocationCRL plans the CRL of the key of the label, whose certificate is root, or is nil when the key signs none: it
// has no CRL yet, and certified no key that was revoked.
func (in CompanyRevocationIn) planRevocationCRL(label string, root []byte) (*revocationCRL, error) {
	previous, entries := in.PreviousCRLs[label], in.Entries[label]
	if previous == nil && len(entries) == 0 {
		return nil, nil
	}
	// The end of the certificate is not compared with the time: nothing but the stored files stops a revocation.
	c := &revocationCRL{label: label, params: pki.CRLParams{Root: root, RootIssuedAgain: true, Sequence: in.Sequence, CeremonyTime: in.Time, Entries: entries}}
	if previous != nil {
		was, err := pki.ReadCRL(previous, root)
		if err != nil {
			return nil, ownErr(err, "the CRL of %s in the newest trust set cannot be read", label)
		}
		c.params.Previous = was.DER
	}
	var err error
	if c.tbs, err = pki.CRLTBS(c.params); err != nil {
		return nil, ownErr(err, "the next CRL of %s cannot be made", label)
	}
	return c, nil
}

// sign asks the key for the one signature of the CRL, and returns its file.
func (c *revocationCRL) sign(key crypto.Signer) ([]byte, error) {
	digest := sha512.Sum384(c.tbs)
	sig, err := pki.SignCRL(nil, &revocationSigner{Signer: key, want: digest[:], what: "the CRL of the key " + c.label}, c.params, c.tbs)
	if err != nil {
		return nil, ownErr(err, "the CRL of %s was not signed: %s", c.label, causeText(err))
	}
	der, err := pki.AssembleCRL(c.tbs, sig, c.params.Root)
	if err != nil {
		return nil, ownErr(err, "the CRL of %s was not made", c.label)
	}
	return pki.EncodeCRL(der), nil
}

// judge holds the file to the plan, and returns the digest of its signature.
func (c *revocationCRL) judge(file []byte) (signature string, err error) {
	return judgeSignedCRL(file, c.params.Root, c.label, c.params.Sequence, c.params.CeremonyTime, c.params.Entries)
}

// judgeSignedCRL judges, with the standard library, a CRL that the key of the label signed in the ceremony of the time at:
// it has the number of the trust set, is current from the ceremony on for 25 months, and revokes the entries whose
// certificates have not ended, and no other. It returns the digest of the signature.
func judgeSignedCRL(file, rootDER []byte, label string, sequence int64, at time.Time, entries []pki.CRLEntry) (signature string, err error) {
	bad := func(format string, args ...any) (string, error) {
		return "", artifactErr("company root", crlFileName(label), format, args...)
	}
	block, rest := pem.Decode(file)
	if block == nil || block.Type != "X509 CRL" || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), file) {
		return bad("is not one X509 CRL block")
	}
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return bad("is not read by the standard library")
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil || list.CheckSignatureFrom(root) != nil || !bytes.Equal(list.RawIssuer, root.RawSubject) || !bytes.Equal(list.AuthorityKeyId, root.SubjectKeyId) {
		return bad("is not signed by the root key %s", label)
	}
	if !list.ThisUpdate.Equal(at) || !list.NextUpdate.Equal(addMonthsClamped(at, 25)) || list.Number == nil || list.Number.Cmp(big.NewInt(sequence)) != 0 {
		return bad("is not the CRL of this ceremony: its number or its dates are others")
	}
	if !slices.EqualFunc(list.RevokedCertificateEntries, currentEntries(entries, at), func(e x509.RevocationListEntry, want pki.CRLEntry) bool {
		return e.SerialNumber.Cmp(want.Serial) == 0 && e.RevocationTime.Equal(want.RevokedAt) && e.ReasonCode == int(want.Reason)
	}) {
		return bad("does not revoke the certificates that the history says, and no other")
	}
	return digestHex(list.Signature), nil
}
