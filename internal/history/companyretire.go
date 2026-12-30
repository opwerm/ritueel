package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file judges the end of a root key of a company (record 0007, rules 5, 8, 11 and 12; docs/reference/ceremony-record.md,
// "The end of a root key"). The completed record is held to its plan, and its trust set to the set before it in the
// chain of records: one key is gone, at least one stays, every key that stays is as it was, every key of the set before
// signed the list, and no removal is named. That nothing depended on the key is not judged again here: the plan says
// what carried each thing on, and the reader of the plan holds those entries and the day to the ceremony time.

// companyRetirement is one completed ceremony that ended a root key, as its record and its plan say it.
type companyRetirement struct {
	folder, prev, set string
	trustSequence     int64
	// label is the key that ended.
	label        string
	plan         *files.CompanyRetirePlan
	ceremonyTime string
	// names are the files of the trust set beside the four of every set.
	names []string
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
	default:
		n := &companyRetirement{folder: folder, prev: rec.PrevRecordSHA256, trustSequence: rec.TrustSequence, label: label,
			plan: p.CompanyRetire, ceremonyTime: p.CeremonyTime, signatures: map[[2]string]string{}}
		for _, a := range rec.Artifacts {
			// The reader of records holds the files to those of one trust set.
			if set, ok := trustSetOf(a.Path); ok {
				n.set = set
				if name := strings.TrimPrefix(a.Path, "trust/"+set+"/"); !slices.Contains(companySetFiles, name) {
					n.names = append(n.names, name)
				}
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
	var want, got [][2]string
	for _, s := range n.plan.Signers {
		if slices.Contains(n.plan.CRLs, s.Label) {
			want = append(want, [2]string{s.Label, files.KindCRL})
		}
		want = append(want, [2]string{s.Label, "root-list"})
	}
	for _, e := range rec.Signatures {
		m, _ := e.(map[string]any)
		label, _ := files.SignerLabel(e)
		kind, _ := m["kind"].(string)
		digest, _ := m["signature_sha256"].(string)
		if subject, _ := m["subject"].(string); subject != label {
			return false
		}
		got = append(got, [2]string{label, kind})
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
	before, ok1, err := ck.companySetBytes(base)
	if err != nil {
		return "", err
	}
	after, ok2, err := ck.companySetBytes(n.set)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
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
	if why, err := ck.retireSignersDiffer(n, held.List); err != nil || why != "" {
		return why, err
	}
	certs, why := n.papersDiffer(before, after, held.List, list)
	if why != "" {
		return why, nil
	}

	filesBefore, ok1, err := ck.otherSetFiles(base, ck.otherNames(base))
	if err != nil {
		return "", err
	}
	filesAfter, ok2, err := ck.otherSetFiles(n.set, n.names)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
		return "", nil // the finding of the listed file says it
	}
	return n.otherFilesDiffer(filesBefore, filesAfter, certs, list.SignedAt), nil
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

// retireSignersDiffer holds the signers of the plan to the keys of the list before, each on the card that its root.json names.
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
	}
	return "", nil
}

// papersDiffer holds the CA bundle and the keyring to those before it without the key that ended, and the signatures of
// the list to every key of the list before, with the certificate that it had. certs are those certificates, by label.
func (n *companyRetirement) papersDiffer(before, after map[string][]byte, held, list *rootlist.List) (certs map[string]*x509.Certificate, why string) {
	certsBefore, ok1 := bundleCerts(before["ca-bundle.pem"], held)
	certsAfter, ok2 := bundleCerts(after["ca-bundle.pem"], list)
	if !ok1 || !ok2 {
		return nil, "its CA bundle, or the one before it, does not fit its root list"
	}
	ring, ok := cutKeyring(before["keyring.gpg"])
	if !ok || len(ring) != len(held.Roots) {
		return nil, "the keyring before it does not fit its root list"
	}
	certs = map[string]*x509.Certificate{}
	var keyring []byte
	stays := 0
	for i, r := range held.Roots {
		certs[r.Label] = certsBefore[i]
		if r.Label == n.label {
			continue
		}
		if !bytes.Equal(certsAfter[stays].Raw, certsBefore[i].Raw) {
			return nil, "its trust set changes the certificate of " + r.Label + ", a key that stays"
		}
		keyring = append(keyring, ring[i]...)
		stays++
	}
	if !bytes.Equal(after["keyring.gpg"], keyring) {
		return nil, "its keyring is not the one before it without the primary of " + n.label
	}
	var entries []openpgp.KeyringEntry
	for _, r := range list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	if _, err := openpgp.ReadKeyring(after["keyring.gpg"], entries); err != nil {
		return nil, "its keyring is refused by the reader of the keyring file"
	}
	g, err := jws.ParseGeneral(after["root-list.jws"], rootlist.ListTyp)
	if err != nil || len(g.Signatures) != len(held.Roots) {
		return nil, "its root list is not signed by each root key of the list before it"
	}
	for i, s := range g.Signatures {
		if s.Header.Kid != held.Roots[i].X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, certsBefore[i].Raw) {
			return nil, "its root list is not signed by each root key of the list before it, in their order and with their certificates"
		}
		if !n.named(held.Roots[i].Label, "root-list", s.Sig) {
			return nil, n.notNamed(held.Roots[i].Label, "root-list")
		}
	}
	return certs, ""
}

// named reports whether the record names the signature that stands.
func (n *companyRetirement) named(label, kind string, sig []byte) bool {
	d := sha256.Sum256(sig)
	return hex.EncodeToString(d[:]) == n.signatures[[2]string{label, kind}]
}

func (n *companyRetirement) notNamed(label, kind string) string {
	return "the " + kind + " of " + label + " in its trust set is not the signature that its record names"
}

// otherNames are the names of the CRLs and the vouch files that a record lists in a trust set.
func (ck *checker) otherNames(set string) []string {
	var out []string
	add := func(name string) {
		if ck.rd.isListed("trust/" + set + "/" + name) {
			out = append(out, name)
		}
	}
	for a := 'A'; a <= 'Z'; a++ {
		add(fmt.Sprintf("crl-%c.pem", a))
		for b := 'A'; b <= 'Z'; b++ {
			if a != b {
				add(fmt.Sprintf("vouches/x509-%c-by-%c.pem", a, b))
				add(fmt.Sprintf("vouches/openpgp-%c-by-%c.pgp", a, b))
			}
		}
	}
	return out
}

// otherSetFiles reads the files of a trust set by their names in it. ok is false when one is not there as a file.
func (ck *checker) otherSetFiles(set string, names []string) (data map[string][]byte, ok bool, err error) {
	data = map[string][]byte{}
	for _, name := range names {
		b, st, err := ck.rd.read("trust/" + set + "/" + name)
		if err != nil || st.kind != standOK {
			return nil, false, err
		}
		data[name] = b
	}
	return data, true, nil
}

// otherFilesDiffer holds the CRLs and the vouch files to those of the set before. A key that stays and had a CRL has it
// again with every entry. A vouch is copied, but one that names the key that ended, and one for the key that took its
// place: the overlap is over. No other file is there.
func (n *companyRetirement) otherFilesDiffer(before, after map[string][]byte, certs map[string]*x509.Certificate, at time.Time) string {
	want := map[string]bool{}
	var crls []string
	for _, name := range slices.Sorted(maps.Keys(before)) {
		labels, ok := files.RootKeysOfSetFile(name)
		switch {
		case !ok || slices.Contains(labels, n.label):
		case len(labels) == 1: // a CRL
			want[name] = true
			crls = append(crls, labels[0])
			if why := n.crlDiffers(labels[0], before[name], after[name], certs[labels[0]], at); why != "" {
				return why
			}
		case labels[0] != n.plan.ReplacedBy:
			want[name] = true
			if !bytes.Equal(after[name], before[name]) {
				return name + " is not the vouch file of the trust set before its own"
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(after)) {
		if want[name] {
			continue
		}
		if labels, ok := files.RootKeysOfSetFile(name); ok && len(labels) == 1 && before[name] == nil {
			return "the trust set before its own has no CRL of " + labels[0] + ", and its own has one"
		}
		return name + " is in its trust set, and the end of the key " + n.label + " does not leave it there"
	}
	if !slices.Equal(crls, slices.Sorted(slices.Values(n.plan.CRLs))) {
		return "the CRLs of its plan are not those of its trust set"
	}
	return ""
}

// crlDiffers holds the CRL of a key that stays to the one before: signed again at this ceremony, with every entry.
func (n *companyRetirement) crlDiffers(label string, before, after []byte, root *x509.Certificate, at time.Time) string {
	if after == nil {
		return "the CRL of " + label + " is not in its trust set, and it was in the one before"
	}
	if root == nil {
		return "the CRL of " + label + " is not that of a root key of the list before"
	}
	was, err1 := pki.ReadCRL(before, root.Raw)
	now, err2 := pki.ReadCRL(after, root.Raw)
	if err1 != nil || err2 != nil || now.Number != n.trustSequence || !now.ThisUpdate.Equal(at) || renewTime(now.NextUpdate) != n.plan.CRLEnds {
		return "the CRL of " + label + " is not signed again by its key, with the number of the trust set, the ceremony time and the end of the plan"
	}
	if !slices.EqualFunc(was.Entries, now.Entries, func(a, b pki.CRLEntry) bool {
		return a.Serial.Cmp(b.Serial) == 0 && a.RevokedAt.Equal(b.RevokedAt) && a.Reason == b.Reason
	}) {
		return "the CRL of " + label + " does not hold every entry of the one before"
	}
	parsed, err := x509.ParseRevocationList(now.DER)
	if err != nil || !n.named(label, files.KindCRL, parsed.Signature) {
		return n.notNamed(label, files.KindCRL)
	}
	return ""
}
