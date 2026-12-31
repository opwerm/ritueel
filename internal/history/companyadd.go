package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file judges an added root key (record 0007, rules 5 to 9; docs/reference/ceremony-record.md, "An added root
// key"). The completed record is held to its plan, to the root.json, the sealed file and the journals of the new key,
// as at a birth. Then its trust set is held to the set before it in the chain of records: every key that was there is
// unchanged, one key is new, one of the old keys vouches for it, and a host that knows only the old list takes the new
// one. A certificate root has no GPG half, so nothing of a primary, of its certification or of a keyring is held there.

// companyAddition is one completed ceremony that added a root key, as its record and its plan say it.
type companyAddition struct {
	folder, prev, set string
	trustSequence     int64
	// root is the root.json of the new key, by the label of the key that vouches, and reason the root_reason.
	root         *files.RootJSON
	by, reason   string
	plan         *files.CompanyAddPlan
	ceremonyTime string
	// signatures are the digest of each signature of the record, by its label, kind and reason.
	signatures map[[3]string]string
	// extras are the CRLs and the vouches that the record lists beside the files of every set.
	extras []string
}

// signaturesOf are the signatures of the ceremony in their order. old are the keys that were there.
func (n *companyAddition) signaturesOf(old []string) [][3]string {
	out := addedKeySignatures(old, n.root.Label, n.by, n.extras)
	if !n.plan.CertificateOnly {
		return out
	}
	return slices.DeleteFunc(out, func(s [3]string) bool {
		return s[1] == "primary-self-signature" || s[1] == "primary-revocation" || s[1] == files.KindOpenPGPVouch
	})
}

// addedKeySignatures are the signatures of the ceremony in their order, as label, kind and reason: the new key signs its
// own papers, the key that vouches signs its two vouches and its CRL, and last every key signs the root list. extras are
// the CRLs and the vouches of the new set: an old key that has a CRL signs its next one before the list.
func addedKeySignatures(old []string, label, by string, extras []string) [][3]string {
	out := [][3]string{
		{label, "primary-self-signature", ""},
		{label, "primary-revocation", files.ReasonCompromised}, {label, "primary-revocation", files.ReasonSuperseded},
		{label, "root-certificate", ""}, {label, "root-removal", ""},
		{by, "openpgp-vouch", ""}, {by, files.KindCrossCertificate, ""}, {by, files.KindCRL, ""},
	}
	for _, l := range slices.Sorted(slices.Values(append(slices.Clone(old), label))) {
		if l != by && slices.Contains(extras, files.CRLFile(l)) {
			out = append(out, [3]string{l, files.KindCRL, ""})
		}
		out = append(out, [3]string{l, "root-list", ""})
	}
	return out
}

// companyAddRecord reports whether rec is the record of an added root key.
func companyAddRecord(rec *files.Record) bool {
	_, ok := files.CompanyAddLabel(rec.Applied)
	return ok
}

// judgeCompanyAdd judges the record of a completed ceremony that added a root key, and keeps it until the chain of
// records is known.
func (ck *checker) judgeCompanyAdd(folder string, rec *files.Record) error {
	bad := ck.badRecord(folder)
	label, _ := files.CompanyAddLabel(rec.Applied)
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		bad("%s", why)
		return nil
	case p == nil:
		return nil // the finding of the listed plan says it
	case p.CompanyAdd == nil || p.CompanyAdd.Key.Label != label:
		bad("its plan is not the plan of adding this root key")
		return nil
	}
	a := p.CompanyAdd
	by, _ := files.AddedKeyVoucher(rec, label) // the reader of records holds an added key to the names of one
	switch {
	case *p.TrustSequence != rec.TrustSequence:
		bad("its trust_sequence is not that of its plan")
	case p.LastRecordSHA256 != rec.PrevRecordSHA256:
		bad("its plan was made against another end of the history")
	case p.RootReason != rec.RootReason:
		bad("its root_reason is not that of its plan")
	case a.OverlapUntil != rec.OverlapUntil:
		bad("its overlap_until is not that of its plan")
	case a.CertificateOnly != rec.CertificateOnly:
		bad("its certificate_only is not that of its plan")
	case a.VouchedBy != by:
		bad("the key that vouches is not the one of its plan")
	default:
		return ck.judgeAddedKey(folder, rec, p, by, bad)
	}
	return nil
}

// judgeAddedKey judges the files of the new key and the signatures.
func (ck *checker) judgeAddedKey(folder string, rec *files.Record, p *files.Plan, by string, bad func(string, ...any)) error {
	a, label := p.CompanyAdd, p.CompanyAdd.Key.Label
	listed := func(path string) files.FileRef {
		i := slices.IndexFunc(rec.Artifacts, func(f files.FileRef) bool { return f.Path == path })
		return rec.Artifacts[i] // the reader of records holds the record to each file that is looked for here
	}
	data, err := ck.listedBytes(listed("roots/" + label + "/" + files.RootJSONFile))
	if err != nil || data == nil {
		return err
	}
	n := &companyAddition{folder: folder, prev: rec.PrevRecordSHA256, trustSequence: rec.TrustSequence, by: by, reason: rec.RootReason,
		plan: a, ceremonyTime: p.CeremonyTime, signatures: map[[3]string]string{}, extras: rec.SetExtras()}
	for _, f := range rec.Artifacts {
		if set, ok := trustSetOf(f.Path); ok {
			n.set = set
		}
	}
	vouch, cross, _ := files.CompanyVouchFiles(label, by)
	vouches := files.Vouches{X509SHA256: listed("trust/" + n.set + "/" + cross).SHA256}
	named := "the cross-certificate"
	if !a.CertificateOnly {
		vouches.OpenPGPSHA256, named = listed("trust/"+n.set+"/"+vouch).SHA256, "the two vouch files"
	}
	r, rerr := files.ReadRootJSON(data)
	switch {
	case rerr != nil:
		bad("the root.json of %s cannot be read: %s", label, rerr)
		return nil
	case r.Label != label || !r.CompanyOnCard() || !r.Added():
		bad("the root.json of %s is not that of a company's key of this label that was added on a card", label)
		return nil
	case r.CertificateOnly != a.CertificateOnly:
		bad("the root.json of %s and the plan do not agree on certificate_only", label)
		return nil
	case r.StoreRef.Serial != a.Key.Serial || r.StoreRef.Row != a.Key.Row:
		bad("the root.json of %s names another card or row than the plan", label)
	case r.VouchedBy != by || *r.Vouches != vouches:
		bad("the root.json of %s does not name %s of its trust set and the key that made them", label, named)
	case r.CreatedAt != p.CeremonyTime || !a.CertificateOnly && r.OpenPGPCreated != p.CeremonyTime || r.Test != a.Test:
		bad("the root.json of %s has not the time of the ceremony and the test mark of the plan", label)
	}
	n.root = r
	if err := files.CheckCompanyArtifacts(r, rec.Artifacts); err != nil {
		bad("%s", err)
		return nil
	}
	ck.noteCompanyKey(label, companyKey{pin: r.X509SPKISHA256, print: r.OpenPGPFingerprint, card: a.Key.Card}, bad)

	roots := []*files.RootJSON{r}
	ck.companyRevocations(rec, roots, bad)
	ck.addedSignatures(n, rec, bad)
	ck.companySealed([]files.CompanyKeyPlan{a.Key}, rec.Artifacts, false, bad)
	if !slices.ContainsFunc(rec.Artifacts, func(f files.FileRef) bool { return files.SealedCardFits(f, a.Key.Card) }) {
		bad("it does not list the sealed file of the card of the new key")
	}
	if err := ck.companyBirths(folder, p, rec, roots, bad); err != nil {
		return err
	}
	ck.companyAdditions = append(ck.companyAdditions, n)
	return nil
}

// addedSignatures holds the signatures of the record to those of the ceremony, in their order. That they are those of
// the plan and of the journal is judged with the signers (signers.go).
func (ck *checker) addedSignatures(n *companyAddition, rec *files.Record, bad func(string, ...any)) {
	label := n.root.Label
	var old []string
	for _, s := range n.plan.Signers {
		old = append(old, s.Label)
	}
	want := n.signaturesOf(old)
	if len(rec.Signatures) != len(want) {
		bad("it holds %d signatures, and adding a root key beside %d takes %d", len(rec.Signatures), len(old), len(want))
		return
	}
	for i, e := range rec.Signatures {
		m, _ := e.(map[string]any)
		key, _ := files.SignerLabel(e)
		kind, _ := m["kind"].(string)
		reason, _ := m["reason"].(string)
		subject, _ := m["subject"].(string)
		digest, _ := m["signature_sha256"].(string)
		about := want[i][0] // a key signs its own papers and its CRL, a vouch is about the new key, and the root list names itself
		switch kind {
		case files.KindOpenPGPVouch, files.KindCrossCertificate:
			about = label
		case files.KindRootList:
			about = files.CompanyListSubject
		}
		if got := [3]string{key, kind, reason}; got != want[i] || subject != about {
			bad("its signature %d is not the %s by the key %s", i+1, want[i][1], want[i][0])
			return
		}
		if reason != "" && digest != n.root.Revocations[reason] {
			bad("the revocation signature %s of %s is not the one that its root.json names", reason, label)
		}
		n.signatures[want[i]] = digest
	}
}

// companyAdditionsHeld holds each added root key to the chain of records. It runs when the walk is over.
func (ck *checker) companyAdditionsHeld() error {
	for _, n := range ck.companyAdditions {
		why, err := ck.companyAdditionDiffers(n)
		if err != nil {
			return err
		}
		if why != "" {
			ck.badRecord(n.folder)("%s", why)
		}
	}
	return nil
}

// companyAdditionDiffers says what is wrong with an added root key and the trust set that it lists, or "".
func (ck *checker) companyAdditionDiffers(n *companyAddition) (string, error) {
	place, ok := ck.afterRecord(n.prev)
	if !ok {
		return "it is not on the chain of records, so the keys beside which it adds one cannot be known", nil
	}
	if w := ck.listed[n.set]; w == nil || w.conflict || w.closes != "" || w.prev != n.prev {
		return "another record lists a file of its trust set", nil
	}
	base := ck.setBefore(place)
	if base == "" || n.plan.PreviousSet != "trust/"+base {
		return "previous_set is not the trust set before its own in the chain of records", nil
	}
	before, ok1, err := ck.companySetBytes(base, n.plan.CertificateOnly)
	if err != nil {
		return "", err
	}
	after, ok2, err := ck.companySetBytes(n.set, n.plan.CertificateOnly)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
		if n.plan.CertificateOnly {
			return "its trust set, or the one before it, does not have the three files of a certificate root's set", nil
		}
		return "its trust set, or the one before it, does not have the four files of a company's set", nil
	}
	held, err := rootlist.ParseHeld(before["root-list.json"])
	if err != nil {
		return "the root list of the set before it cannot be read", nil
	}
	list, why := n.listDiffers(held, after)
	if why != "" {
		return why, nil
	}
	if why, err := ck.addedSigners(n, held.List, place); err != nil || why != "" {
		return why, err
	}
	certs, fit := bundleCerts(before["ca-bundle.pem"], held.List)
	if !fit {
		return "the CA bundle of the set before it does not fit its root list", nil
	}
	crls, vouches, why, err := ck.companyExtras(base, held.List, certs, n.plan.CertificateOnly)
	if err != nil || why != "" {
		return why, err
	}
	crl := files.CRLFile(n.by)
	signs := append(files.CompanyVouches(n.root.Label, n.by, n.plan.CertificateOnly), crl)
	entries := map[string][]pki.CRLEntry{}
	for _, r := range held.List.Roots {
		if entries[r.Label], why, err = ck.crlEntries(r.Label, place); err != nil || why != "" {
			return why, err
		}
		// Every old key signs in this ceremony, so each that has a CRL, or must revoke a certificate, signs its next one.
		if name := files.CRLFile(r.Label); name != crl && (crls[name] != nil || len(entries[r.Label]) > 0) {
			signs = append(signs, name)
		}
	}
	if why, err := ck.extrasFollow(n.set, n.extras, signs, crls, vouches, list.SignedAt); err != nil || why != "" {
		return why, err
	}
	return ck.addedPapers(n, before, after, held.List, list, entries)
}

// listDiffers holds the root list to a host that knows only the list before it, and to the keys of that list and the
// new one.
func (n *companyAddition) listDiffers(held *rootlist.Held, after map[string][]byte) (*rootlist.List, string) {
	list, err := rootlist.ParseList(after["root-list.json"])
	if err != nil {
		return nil, "its root list cannot be read"
	}
	if v := rootlist.Verify(rootlist.Signed{JSON: after["root-list.json"], JWS: after["root-list.jws"]}, rootlist.HeldTrust(held), list.SignedAt); !v.Accepted || v.Again || v.Wayback {
		return nil, fmt.Sprintf("a host that holds the list before it does not take its root list: check %d, %s", v.Check, v.Reason)
	}
	want := append(slices.Clone(held.List.Roots), rootlist.Root{Label: n.root.Label, X509SPKISHA256: n.root.X509SPKISHA256, OpenPGPFingerprint: n.root.OpenPGPFingerprint})
	slices.SortStableFunc(want, func(a, b rootlist.Root) int { return strings.Compare(a.Label, b.Label) })
	number, _ := trustNumber(n.set)
	switch {
	case number != n.trustSequence || list.Sequence != n.trustSequence:
		return nil, "the number of its trust set and the sequence of its root list are not its trust_sequence"
	case !slices.Equal(list.Roots, want) || len(list.Removals) != 0:
		return nil, "its root list is not the root keys of the list before it and the new key"
	case renewTime(list.SignedAt) != n.ceremonyTime:
		return nil, "the signed_at of its root list is not the ceremony time of its plan"
	}
	return list, ""
}

// addedSigners holds the signers of the plan to the keys of the list before, each on the card that its root.json
// names, and the key that vouches to the card of the year.
func (ck *checker) addedSigners(n *companyAddition, old *rootlist.List, place int) (string, error) {
	var labels []string
	for i, r := range old.Roots {
		labels = append(labels, r.Label)
		if len(n.plan.Signers) != len(old.Roots) {
			return "the signers of its plan are not the root keys of the list before it", nil
		}
		s := n.plan.Signers[i]
		if s.Label != r.Label || s.X509 != r.X509SPKISHA256 || s.OpenPGP != r.OpenPGPFingerprint {
			return "the signers of its plan are not the root keys of the list before it", nil
		}
		data, st, err := ck.rd.read("roots/" + r.Label + "/" + files.RootJSONFile)
		if err != nil {
			return "", err
		}
		if st.kind != standOK {
			continue // the finding of the listed file says it
		}
		root, rerr := files.ReadRootJSON(data)
		if rerr == nil && root.CompanyInCloud() {
			return "the root of this company is in the cloud key service, and it gets no second key", nil
		}
		if rerr != nil || root.StoreRef == nil || root.StoreRef.Serial != s.CardSerial || root.StoreRef.Row != s.Row {
			return "its plan names another card or row for the key " + r.Label + " than the root.json of that key", nil
		}
	}
	if year := ck.cardOfTheYear(labels, place); n.by != year && n.reason == "" {
		return "the key " + n.by + " vouches, the card of the year was " + year + ", and it has no root_reason", nil
	}
	return "", nil
}

// addedPapers holds the certificates, the primaries, the vouches, the CRLs and the signatures of the list to the set
// before and to the plan, and each signature that the record names to the one that stands. entries are what the next CRL of
// each old key must revoke.
func (ck *checker) addedPapers(n *companyAddition, before, after map[string][]byte, old, list *rootlist.List, entries map[string][]pki.CRLEntry) (string, error) {
	at := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == n.root.Label })
	certsBefore, ok1 := bundleCerts(before["ca-bundle.pem"], old)
	certs, ok2 := bundleCerts(after["ca-bundle.pem"], list)
	if !ok1 || !ok2 {
		return "its CA bundle, or the one before it, does not fit its root list", nil
	}
	var ringBefore, ring [][]byte
	if !n.plan.CertificateOnly {
		ringBefore, ok1 = cutKeyring(before["keyring.gpg"])
		ring, ok2 = cutKeyring(after["keyring.gpg"])
		if !ok1 || !ok2 || len(ringBefore) != len(old.Roots) || len(ring) != len(list.Roots) {
			return "its keyring, or the one before it, does not fit its root list", nil
		}
	}
	for i := range certsBefore {
		j := i
		if i >= at {
			j++
		}
		if !bytes.Equal(certs[j].Raw, certsBefore[i].Raw) || ring != nil && !bytes.Equal(ring[j], ringBefore[i]) {
			return "its trust set changes the certificate or the primary of " + old.Roots[i].Label + ", a key that was there", nil
		}
	}
	made := map[[3]string][sha256.Size]byte{}
	note := func(label, kind string, digest [sha256.Size]byte) { made[[3]string{label, kind}] = digest }

	// The new certificate and the new primary, with the names, the serial and the end of the plan.
	cert := certs[at]
	switch {
	case cert.SerialNumber.Text(16) != n.plan.Key.CertificateSerial || cert.Subject.CommonName != n.plan.Key.CertificateName:
		return "the new certificate has not the serial and the name that its plan names", nil
	case !cert.NotBefore.Equal(list.SignedAt) || renewTime(cert.NotAfter) != n.plan.Ends:
		return "the new certificate does not start at the ceremony time and end when its plan says", nil
	}
	note(n.root.Label, "root-certificate", sha256.Sum256(cert.Signature))
	var own *openpgp.ForeignKey
	if !n.plan.CertificateOnly {
		var why string
		if own, why = n.newPrimary(after["keyring.gpg"], ring[at], list, note); why != "" {
			return why, nil
		}
	}

	why, err := ck.addedVouches(n, certs, ring, own, list, at, note)
	if err != nil || why != "" {
		return why, err
	}
	for i, r := range list.Roots {
		if !slices.Contains(n.extras, files.CRLFile(r.Label)) {
			continue
		}
		digest, why, err := ck.nextCRL(n.set, r.Label, r.Label, n.trustSequence, certs[i], list, entries[r.Label])
		if err != nil || why != "" {
			return why, err
		}
		note(r.Label, files.KindCRL, digest)
	}

	g, err := jws.ParseGeneral(after["root-list.jws"], rootlist.ListTyp)
	if err != nil || len(g.Signatures) != len(list.Roots) {
		return "its root list is not signed by each of its root keys", nil
	}
	for i, s := range g.Signatures {
		if s.Header.Kid != list.Roots[i].X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, certs[i].Raw) {
			return "its root list is not signed by each of its root keys, in their order and with their certificates", nil
		}
		note(list.Roots[i].Label, "root-list", sha256.Sum256(s.Sig))
	}
	var labels []string
	for _, r := range old.Roots {
		labels = append(labels, r.Label)
	}
	for _, what := range n.signaturesOf(labels) {
		// The removal authorisation and the revocations are apart from the bundle: the record holds their digests.
		if d, stands := made[what]; what[1] != "root-removal" && what[2] == "" && (!stands || hex.EncodeToString(d[:]) != n.signatures[what]) {
			return "the " + what[1] + " of " + what[0] + " in its trust set is not the signature that its record names", nil
		}
	}
	return "", nil
}

// newPrimary holds the new primary, primary in the keyring of the set, to the plan and the time of the list.
func (n *companyAddition) newPrimary(keyring, primary []byte, list *rootlist.List, note func(label, kind string, digest [sha256.Size]byte)) (*openpgp.ForeignKey, string) {
	var keys []openpgp.KeyringEntry
	for _, r := range list.Roots {
		keys = append(keys, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	if _, err := openpgp.ReadKeyring(keyring, keys); err != nil {
		return nil, "its keyring is refused by the reader of the keyring file"
	}
	own, err := ownKey(primary)
	placed, perr := openpgp.PlacedSignatures(primary)
	if err != nil || perr != nil || len(placed) != 1 || len(own.UserIDs) != 1 || own.UserIDs[0].Text != n.plan.Key.UserID ||
		!placed[0].Created.Equal(list.SignedAt) || renewTime(own.SigningBasis().ExpiryEarliest) != n.plan.Ends {
		return nil, "the new primary is not one key with one self-signature, the user ID of its plan and the end that its plan says"
	}
	note(n.root.Label, "primary-self-signature", placed[0].SHA256)
	return own, ""
}

// addedVouches holds the certification of the new primary and the cross-certificate, and the end of the CRL that the plan
// says. A certificate root has no primary: ring and own are nil then.
func (ck *checker) addedVouches(n *companyAddition, certs []*x509.Certificate, ring [][]byte, own *openpgp.ForeignKey, list *rootlist.List, at int,
	note func(label, kind string, digest [sha256.Size]byte)) (string, error) {
	vouchName, crossName, _ := files.CompanyVouchFiles(n.root.Label, n.by)
	by := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == n.by })
	data := map[string][]byte{}
	for _, name := range files.CompanyVouches(n.root.Label, n.by, n.plan.CertificateOnly) {
		b, st, err := ck.rd.read("trust/" + n.set + "/" + name)
		if err != nil {
			return "", err
		}
		if st.kind != standOK {
			return "", nil // the finding of the listed file says it
		}
		data[name] = b
	}
	if !n.plan.CertificateOnly {
		issuer, err := ownKey(ring[by])
		if err != nil {
			return "the primary of " + n.by + " cannot be read", nil
		}
		vouches, err := openpgp.ReadCertificationFile(data[vouchName], issuer, own)
		if err != nil || len(vouches) != 1 || vouches[0].UserID() != n.plan.Key.UserID || !vouches[0].Created().Equal(list.SignedAt) || renewTime(vouches[0].Expires()) != n.plan.VouchEnds {
			return vouchName + " is not one certification of the new primary by " + n.by + ", from the ceremony time to the end that the plan says", nil
		}
		note(n.by, files.KindOpenPGPVouch, sha256.Sum256(vouches[0].Signature()))
	}

	cross, err := pki.ReadCross(data[crossName], certs[by].Raw, certs[at].Raw)
	if err != nil || cross.Serial.Text(16) != n.plan.CrossSerial || !cross.NotBefore.Equal(list.SignedAt) || renewTime(cross.NotAfter) != n.plan.VouchEnds {
		return crossName + " is not the cross-certificate of the new key by " + n.by + ", with the serial and the end that the plan says", nil
	}
	parsed, err := x509.ParseCertificate(cross.DER)
	if err != nil {
		return crossName + " cannot be read", nil
	}
	note(n.by, files.KindCrossCertificate, sha256.Sum256(parsed.Signature))

	if ends, err := pki.AddMonths(list.SignedAt, pki.CRLValidityMonths); err != nil || renewTime(ends) != n.plan.CRLEnds {
		return "the end of the CRL that its plan says is not 25 months after the ceremony time", nil
	}
	return "", nil
}
