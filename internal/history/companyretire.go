package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file judges the end of a root key of a company (record 0007, rules 5, 8, 11 and 12; docs/reference/ceremony-record.md,
// "The end of a root key"). The completed record is held to its plan, and its trust set to the set before it in the
// chain of records: one key is gone, at least one stays, every key that stays is as it was, every key of the set before
// signed the list, and no removal is named. What the plan says of the company is held to its birth, and what it says of an
// intermediate that another key carries on to the certificates that ceremonies before it signed. The reader of the plan
// holds those entries and the day to the ceremony time. Which delegations the wanted files declared is not judged again.

// companyRetirement is one completed ceremony that ended a root key, as its record and its plan say it.
type companyRetirement struct {
	folder, prev, set string
	trustSequence     int64
	// label is the key that ended.
	label        string
	plan         *files.CompanyRetirePlan
	ceremonyTime string
	// extras are the CRLs and the vouches that the record lists beside the files of every set.
	extras []string
	// signatures are the digest of each signature of the record, by its label and kind.
	signatures map[[2]string]string
}

// companyRetireRecord reports whether rec is the record of a root key that ended.
func companyRetireRecord(rec *files.Record) bool {
	_, ok := files.CompanyRetireLabel(rec.Applied)
	return ok
}

// judgeCompanyRetire holds the completed record to its plan, and keeps it until the chain of records is known. That the
// signatures are those of the plan and of the journal is judged with the signers (signers.go).
func (ck *checker) judgeCompanyRetire(folder string, rec *files.Record) error {
	bad := ck.badRecord(folder)
	label, _ := files.CompanyRetireLabel(rec.Applied)
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		bad("%s", why)
	case p == nil: // the finding of the listed plan says it
	case p.CompanyRetire == nil || p.CompanyRetire.Label != label:
		bad("its plan is not the plan of the end of this root key")
	case *p.TrustSequence != rec.TrustSequence:
		bad("its trust_sequence is not that of its plan")
	case p.LastRecordSHA256 != rec.PrevRecordSHA256:
		bad("its plan was made against another end of the history")
	case p.CompanyRetire.CertificateOnly != rec.CertificateOnly:
		bad("its certificate_only is not that of its plan")
	default:
		n := &companyRetirement{folder: folder, prev: rec.PrevRecordSHA256, trustSequence: rec.TrustSequence, label: label,
			plan: p.CompanyRetire, ceremonyTime: p.CeremonyTime, extras: rec.SetExtras(), signatures: map[[2]string]string{}}
		for _, a := range rec.Artifacts {
			// The reader of records holds the files to those of one trust set.
			if set, ok := trustSetOf(a.Path); ok {
				n.set = set
			}
		}
		if !n.noteSignatures(rec) {
			bad("its signatures are not one of each root key for the root list, and before it one for each CRL of its plan")
			return nil
		}
		ck.companyRetirements = append(ck.companyRetirements, n)
	}
	return nil
}

// noteSignatures keeps the digest of each signature. It is false when they are not those of the ceremony, in their
// order: in label order each key that has a CRL in the plan signs it, and then the root list.
func (n *companyRetirement) noteSignatures(rec *files.Record) bool {
	var want, got [][3]string
	crls := n.plan.CRLLabels()
	for _, s := range n.plan.Signers {
		if slices.Contains(crls, s.Label) {
			want = append(want, [3]string{s.Label, files.KindCRL, s.Label})
		}
		want = append(want, [3]string{s.Label, files.KindRootList, files.CompanyListSubject})
	}
	for _, e := range rec.Signatures {
		m, _ := e.(map[string]any)
		label, _ := files.SignerLabel(e)
		kind, _ := m["kind"].(string)
		subject, _ := m["subject"].(string)
		digest, _ := m["signature_sha256"].(string)
		got = append(got, [3]string{label, kind, subject})
		n.signatures[[2]string{label, kind}] = digest
	}
	return reflect.DeepEqual(got, want)
}

// companyRetirementsHeld holds each root key that ended to the chain of records. It runs when the walk is over.
func (ck *checker) companyRetirementsHeld() error {
	for _, n := range ck.companyRetirements {
		why, err := ck.companyRetirementDiffers(n)
		if err != nil {
			return err
		}
		if why != "" {
			ck.badRecord(n.folder)("%s", why)
		}
	}
	return nil
}

// companyRetirementDiffers says what is wrong with the end of a root key and the trust set that it lists, or "".
func (ck *checker) companyRetirementDiffers(n *companyRetirement) (string, error) {
	place, ok := ck.afterRecord(n.prev)
	if !ok {
		return "it is not on the chain of records, so the keys of which it ends one cannot be known", nil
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
	list, err := rootlist.ParseList(after["root-list.json"])
	if err != nil {
		return "its root list cannot be read", nil
	}
	if v := rootlist.Verify(rootlist.Signed{JSON: after["root-list.json"], JWS: after["root-list.jws"]}, rootlist.HeldTrust(held), list.SignedAt); !v.Accepted || v.Again || v.Wayback {
		return fmt.Sprintf("a host that holds the list before it does not take its root list: check %d, %s", v.Check, v.Reason), nil
	}
	if why := n.rootsDiffer(held.List, list); why != "" {
		return why, nil
	}
	if b := ck.companyBorn; b != nil && (n.plan.Name != b.Name || n.plan.ReleaseAddress != b.ReleaseAddress || n.plan.Test != b.Test) {
		return "the name, the release address or the test mark of its plan is not that of the birth of the root", nil
	}
	if why := ck.replacementDiffers(n, held.List, place); why != "" {
		return why, nil
	}
	if why := ck.carriedDiffers(n, place); why != "" {
		return why, nil
	}
	if why, err := ck.retireSignersDiffer(n, held.List); err != nil || why != "" {
		return why, err
	}
	certs, why := n.papersDiffer(before, after, held.List, list)
	if why != "" {
		return why, nil
	}
	return ck.retiredExtras(n, base, place, list, certs)
}

// rootsDiffer holds the root list to the one before it: the same root keys but the one that ended, and no removal.
func (n *companyRetirement) rootsDiffer(held, list *rootlist.List) string {
	at := slices.IndexFunc(held.Roots, func(r rootlist.Root) bool { return r.Label == n.label })
	number, _ := trustNumber(n.set)
	switch {
	case at < 0:
		return "the key " + n.label + " is not a key of the list before it"
	case len(held.Roots) < 2:
		return "it ends the last root key"
	case number != n.trustSequence || list.Sequence != n.trustSequence:
		return "the number of its trust set and the sequence of its root list are not its trust_sequence"
	case len(list.Removals) != 0:
		return "its root list names a removal, and a key that ends in good order is not a revoked key"
	case !slices.Equal(list.Roots, slices.Delete(slices.Clone(held.Roots), at, at+1)):
		return "its root list is not the root keys of the list before it without " + n.label
	case renewTime(list.SignedAt) != n.ceremonyTime:
		return "the signed_at of its root list is not the ceremony time of its plan"
	case renewTime(list.ExpiresAt) != n.plan.ListEnds:
		return "the end of its root list is not that of its plan"
	}
	return ""
}

// replacementDiffers holds what the plan says of the key that took the place to the ceremony that added that key. The day
// of its plan is not earlier than the one recorded there: an earlier end has a day and a reason of its own (record 0007,
// rule 5).
func (ck *checker) replacementDiffers(n *companyRetirement, held *rootlist.List, place int) string {
	by, until := "", ""
	for _, a := range ck.companyAdditions {
		if at, ok := ck.afterRecord(a.prev); ok && at < place && a.plan.Replaces == n.label && rootAt(held, a.root.Label) >= 0 {
			by, until = a.root.Label, a.plan.OverlapUntil
		}
	}
	switch {
	case n.plan.ReplacedBy != by && by == "":
		return "its plan says that the key " + n.plan.ReplacedBy + " took the place of " + n.label + ", and no ceremony before it says so"
	case n.plan.ReplacedBy != by:
		return "its plan does not say that the key " + by + ", which was added to replace " + n.label + ", took its place"
	case n.plan.OverlapUntil < until: // two days of this form are in the order of their texts
		return "its overlap_until is before the day that the ceremony of the key " + by + " recorded, and an earlier end has retire_on and a reason"
	}
	return ""
}

// carriedDiffers holds carried to the intermediates that completed ceremonies before the place signed and that had not ended
// at the ceremony time. Each one of the key that ended needs one of a key that stays, for the same key of the service, and
// each entry must be such a certificate.
func (ck *checker) carriedDiffers(n *companyRetirement, place int) string {
	const object = "delegations/"
	var live []*companyRenewal
	for _, r := range ck.companyRenewals {
		// Two times of this form are in the order of their texts.
		if at, ok := ck.afterRecord(r.prev); ok && at < place && r.sign != nil && r.sign.plan.ValidUntil > n.ceremonyTime {
			live = append(live, r)
		}
	}
	// gave is the certificate that the entry names, or nil.
	gave := func(x files.CompanyCarried) *companyRenewal {
		i := slices.IndexFunc(live, func(r *companyRenewal) bool {
			return r.label == x.By && r.sign.plan.CertificateSerial == x.CertificateSerial && r.sign.plan.ValidUntil == x.Until
		})
		if i < 0 || x.Type != files.RequestTypeX509Intermediate {
			return nil
		}
		return live[i]
	}
	for _, old := range live {
		name := object + old.sign.request.DelegationName()
		if old.label == n.label && !slices.ContainsFunc(n.plan.Carried, func(x files.CompanyCarried) bool {
			r := gave(x)
			return x.Object == name && r != nil && r.sign.plan.Key == old.sign.plan.Key
		}) {
			return "the key " + n.label + " signed an intermediate for " + name + " that was valid until " + old.sign.plan.ValidUntil +
				", and its plan names no key that stays and carries it"
		}
	}
	for _, x := range n.plan.Carried {
		r := gave(x)
		if r == nil || !slices.ContainsFunc(live, func(o *companyRenewal) bool {
			return object+o.sign.request.DelegationName() == x.Object && (o == r || o.label == n.label && o.sign.plan.Key == r.sign.plan.Key)
		}) {
			return "its plan says that the key " + x.By + " carries " + x.Object + ", and no ceremony before it gave that certificate"
		}
	}
	return ""
}

// retireSignersDiffer holds the signers of the plan to the keys of the list before, each on the card that its root.json names
// and that the ceremony of the key called so.
func (ck *checker) retireSignersDiffer(n *companyRetirement, held *rootlist.List) (string, error) {
	if !slices.EqualFunc(n.plan.Signers, held.Roots, func(s files.CompanyRetireSigner, r rootlist.Root) bool {
		return s.Label == r.Label && s.X509 == r.X509SPKISHA256 && s.OpenPGP == r.OpenPGPFingerprint
	}) {
		return "the signers of its plan are not the root keys of the list before it", nil
	}
	for _, s := range n.plan.Signers {
		data, st, err := ck.rd.read("roots/" + s.Label + "/" + files.RootJSONFile)
		if err != nil {
			return "", err
		}
		if st.kind != standOK {
			continue // the finding of the listed file says it
		}
		if root, rerr := files.ReadRootJSON(data); rerr != nil || root.StoreRef == nil || root.StoreRef.Serial != s.CardSerial || root.StoreRef.Row != s.Row {
			return "its plan names another card or row for the key " + s.Label + " than the root.json of that key", nil
		}
		if card := ck.companyKeys[s.Label].card; card != "" && card != s.Card {
			return "its plan names the card file " + s.Card + " for the key " + s.Label + ", and the ceremony of that key named " + card, nil
		}
	}
	return "", nil
}

// papersDiffer holds the CA bundle and the keyring to those before it without the key that ended, and the signatures of
// the list to every key of the list before, with the certificate that it had. certs are the certificates of the keys that
// stay, in the order of the new list.
func (n *companyRetirement) papersDiffer(before, after map[string][]byte, held, list *rootlist.List) (certs []*x509.Certificate, why string) {
	certsBefore, ok1 := bundleCerts(before["ca-bundle.pem"], held)
	certs, ok2 := bundleCerts(after["ca-bundle.pem"], list)
	if !ok1 || !ok2 {
		return nil, "its CA bundle, or the one before it, does not fit its root list"
	}
	gone := rootAt(held, n.label)
	for i, c := range slices.Delete(slices.Clone(certsBefore), gone, gone+1) {
		if !bytes.Equal(certs[i].Raw, c.Raw) {
			return nil, "its trust set changes the certificate of " + list.Roots[i].Label + ", a key that stays"
		}
	}
	if why := n.keyringDiffers(before["keyring.gpg"], after["keyring.gpg"], gone, held, list); why != "" {
		return nil, why
	}
	g, err := jws.ParseGeneral(after["root-list.jws"], rootlist.ListTyp)
	if err != nil || len(g.Signatures) != len(held.Roots) {
		return nil, "its root list is not signed by each root key of the list before it"
	}
	for i, s := range g.Signatures {
		if s.Header.Kid != held.Roots[i].X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, certsBefore[i].Raw) {
			return nil, "its root list is not signed by each root key of the list before it, in their order and with their certificates"
		}
		if label := held.Roots[i].Label; !n.named(label, files.KindRootList, sha256.Sum256(s.Sig)) {
			return nil, n.notNamed(label, files.KindRootList)
		}
	}
	return certs, ""
}

// keyringDiffers holds the keyring to the one before it without the primary at the place gone. A certificate root has none.
func (n *companyRetirement) keyringDiffers(before, after []byte, gone int, held, list *rootlist.List) string {
	if n.plan.CertificateOnly {
		return ""
	}
	ring, ok := cutKeyring(before)
	if !ok || len(ring) != len(held.Roots) {
		return "the keyring before it does not fit its root list"
	}
	if !bytes.Equal(after, bytes.Join(slices.Delete(ring, gone, gone+1), nil)) {
		return "its keyring is not the one before it without the primary of " + n.label
	}
	var entries []openpgp.KeyringEntry
	for _, r := range list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	if _, err := openpgp.ReadKeyring(after, entries); err != nil {
		return "its keyring is refused by the reader of the keyring file"
	}
	return ""
}

// named reports whether the record names the signature of this digest.
func (n *companyRetirement) named(label, kind string, digest [sha256.Size]byte) bool {
	return hex.EncodeToString(digest[:]) == n.signatures[[2]string{label, kind}]
}

func (n *companyRetirement) notNamed(label, kind string) string {
	return "the " + kind + " of " + label + " in its trust set is not the signature that its record names"
}

// retiredExtras holds the CRLs and the vouches to those of the set before. Every key signs in this ceremony, so each key
// that stays and has a CRL, or must revoke a certificate, signs its next one. A vouch of two keys that stay is carried on
// until it ends. What the key that ended signed is not there: neither its CRL nor a vouch by it or for it. list and certs
// are the keys that stay.
func (ck *checker) retiredExtras(n *companyRetirement, base string, place int, list *rootlist.List, certs []*x509.Certificate) (string, error) {
	crls, vouches, why, err := ck.companyExtras(base, list, certs, n.plan.CertificateOnly)
	if err != nil || why != "" {
		return why, err
	}
	var signs, labels []string
	var revoked []files.CompanyRevokedCertificate
	for i, r := range list.Roots {
		entries, why, err := ck.crlEntries(r.Label, place)
		if err != nil || why != "" {
			return why, err
		}
		for _, e := range entries {
			if e.RevokedAt.Equal(list.SignedAt) && !e.NotAfter.Before(list.SignedAt) {
				revoked = append(revoked, files.CompanyRevokedCertificate{By: r.Label, CertificateSerial: e.Serial.Text(16), Until: renewTime(e.NotAfter)})
			}
		}
		if crls[files.CRLFile(r.Label)] == nil && len(entries) == 0 {
			continue
		}
		signs, labels = append(signs, files.CRLFile(r.Label)), append(labels, r.Label)
		if !slices.Contains(n.extras, files.CRLFile(r.Label)) {
			continue // the names below say it
		}
		digest, why, err := ck.nextCRL(n.set, r.Label, r.Label, n.trustSequence, certs[i], list, entries)
		if err != nil || why != "" {
			return why, err
		}
		if !n.named(r.Label, files.KindCRL, digest) {
			return n.notNamed(r.Label, files.KindCRL), nil
		}
	}
	if why, err := ck.extrasFollow(n.set, n.extras, signs, crls, vouches, list.SignedAt); err != nil || why != "" {
		return why, err
	}
	if !slices.Equal(n.plan.CRLLabels(), labels) {
		return "the CRLs of its plan are not those that its keys sign", nil
	}
	if !slices.Equal(n.plan.RevokedCertificates, revoked) {
		return "revoked_certificates of its plan are not the cross-certificates for " + n.label + " that its CRLs revoke", nil
	}
	if end, err := pki.AddMonths(list.SignedAt, pki.CRLValidityMonths); len(labels) > 0 && (err != nil || renewTime(end) != n.plan.CRLEnds) {
		return "crl_ends of its plan is not the end of a CRL that is signed at this ceremony", nil
	}
	return "", nil
}
