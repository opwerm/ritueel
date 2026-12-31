package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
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

// This file judges a renewal of a company's root (docs/reference/ceremony-record.md, "A renewal of a company's
// root"). One of the root keys issues its certificate again, signs the self-signature of its primary again and signs
// the next root list. The completed record is held to its plan and its journal, to the card of the year, and its trust
// set to the set before it in the chain of records. A closed renewal is judged with the closed births (company.go):
// its set is not trust.

// companyRenewal is one completed renewal of a company's root, as its record and its plan say it.
type companyRenewal struct {
	folder, prev, set string
	trustSequence     int64
	// label, pin and print are the root of the record: the label and the two keys that sign. reason is root_reason.
	label, pin, print, reason string
	plan                      *files.RenewalPlan
	ceremonyTime              string
	// sign is the intermediate that the key signs too, or nil, and kinds are the kinds of signature, each made once.
	sign  *signedRequest
	kinds []string
	// signatures are the digest of each signature of the record, by its kind.
	signatures map[string]string
	// cloud is the member cloud_root of the record, nil for a root on cards.
	cloud *files.CloudRoot
}

// companyUse is one completed ceremony that signed with keys of a company: the record before it and the labels, and the
// keys of a root in the cloud key service as it recorded them.
type companyUse struct {
	prev   string
	labels []string
	cloud  []files.CloudRootKey
}

// companyRenewalKinds are the kinds of signature of every renewal, each made once. A certificate root has no primary.
func companyRenewalKinds(certificateOnly bool) []string {
	if certificateOnly {
		return []string{"root-certificate", "root-list"}
	}
	return []string{"primary-self-signature", "root-certificate", "root-list"}
}

// countWords are the numbers of signatures that a renewal can have.
var countWords = map[int]string{2: "two", 3: "three", 4: "four", 5: "five"}

// noteCompanyUse keeps which keys of a company a completed ceremony signed with, for the card of the year.
func (ck *checker) noteCompanyUse(rec *files.Record, changes []files.AppliedChange) {
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return
	}
	labels, ok := files.CompanyKeyLabels(rec.Applied)
	if label, cloud := files.CloudKeyLabel(rec.Applied); cloud {
		labels, ok = []string{label}, true
	}
	if companyAddRecord(rec) { // every root key signs, the new one too
		for _, e := range rec.Signatures {
			if l, named := files.SignerLabel(e); named {
				labels = append(labels, l)
			}
		}
	} else if !ok {
		if rec.Root == nil || rec.Root.X509 == "" || len(changes) == 0 {
			return
		}
		labels = []string{rec.Root.Label}
	}
	use := companyUse{prev: rec.PrevRecordSHA256, labels: labels}
	if rec.CloudRoot != nil {
		use.cloud = rec.CloudRoot.Keys
	}
	ck.companyUses = append(ck.companyUses, use)
}

// noteCompanyRenewal holds a completed renewal of a company's root to its plan and to its journal of signatures, and
// keeps it until the chain of records is known.
func (ck *checker) noteCompanyRenewal(folder string, rec *files.Record) error {
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		ck.renewalFinding(folder, "it is the record of a renewal, and "+why)
		return nil
	case p == nil:
		return nil // the finding of the listed plan says it
	}
	n, why, err := ck.companyRenewalRecord(folder, rec, p)
	switch {
	case err != nil:
		return err
	case why != "":
		ck.renewalFinding(folder, why)
		return nil
	}
	ck.companyRenewals = append(ck.companyRenewals, n)
	return nil
}

// companyRenewalRecord returns what the record and the plan of a renewal say, or what is wrong between them.
func (ck *checker) companyRenewalRecord(folder string, rec *files.Record, p *files.Plan) (*companyRenewal, string, error) {
	switch {
	case p.Renewal == nil:
		return nil, "it is the record of a renewal, and its plan is not the plan of a renewal", nil
	case !reflect.DeepEqual(rec.Applied, p.Applies):
		return nil, "what it applied is not what its plan applies", nil
	case rec.Root == nil || p.Root == nil || *rec.Root != *p.Root || rec.Root.X509 == "" || !p.Renewal.CertificateOnly && rec.Root.OpenPGP == "":
		return nil, "its root is not the two keys that its plan names", nil
	case p.Renewal.CertificateOnly && rec.Root.OpenPGP != "":
		return nil, "its plan renews a certificate root, and its root has an OpenPGP primary", nil
	case rec.RootReason != p.RootReason:
		return nil, "its root_reason is not that of its plan", nil
	case !slices.Equal(rec.WithoutRequests, p.WithoutRequests):
		return nil, "its without_requests is not that of its plan", nil
	case p.LastRecordSHA256 != rec.PrevRecordSHA256:
		return nil, "its plan was made against another end of the history", nil
	case p.TrustSequence == nil || rec.TrustSequence != *p.TrustSequence:
		return nil, "its trust_sequence is not that of its plan", nil
	case p.CeremonyTime == "":
		return nil, "its plan has no ceremony_time", nil
	case len(rec.Requests) != 0 && !signsIntermediate(rec):
		return nil, "it holds a request, and a renewal of a company's root binds no subkey", nil
	}
	if why := cloudRenewalDiffers(rec, p); why != "" {
		return nil, why, nil
	}
	label := rec.Root.Label
	n := &companyRenewal{folder: folder, prev: rec.PrevRecordSHA256, trustSequence: rec.TrustSequence, label: label, pin: rec.Root.X509, print: rec.Root.OpenPGP,
		reason: rec.RootReason, plan: p.Renewal, ceremonyTime: p.CeremonyTime, signatures: map[string]string{}, kinds: companyRenewalKinds(p.Renewal.CertificateOnly),
		cloud: rec.CloudRoot}
	want := []files.AppliedChange{{Change: files.ChangeRenew, Object: "roots/" + label}, {Change: files.ChangeRenew, Object: files.RenewRootList}}
	if signsIntermediate(rec) {
		sign, why := signedRequestOf(rec, p)
		if why != "" {
			return nil, why, nil
		}
		n.sign, n.kinds = sign, append(n.kinds, kindIntermediate)
		want = append(want, files.AppliedChange{Change: files.ChangeSignIntermediate, Object: "delegations/" + sign.request.DelegationName()})
	}
	changes, err := rec.Changes()
	if err != nil || len(changes) != len(want) || slices.ContainsFunc(want, func(c files.AppliedChange) bool { return !slices.Contains(changes, c) }) {
		return nil, "a renewal of a company's root renews the certificate and the primary of its root, and the root list, and nothing else", nil
	}

	fourFiles := "a renewal of a company's root lists the four files of one trust set, and no other file but a CRL of a root: no root.json, no sealed file and no new key"
	if p.Renewal.CertificateOnly {
		fourFiles = "a renewal of a certificate root lists the three files of one trust set, and no other file but a CRL of a root: no keyring, no root.json, no sealed file and no new key"
	}
	var names []string
	for _, a := range rec.Artifacts {
		if n.sign != nil && slices.Contains(n.sign.request.Artifacts, a) {
			continue
		}
		set, ok := trustSetOf(a.Path)
		if !ok || (n.set != "" && set != n.set) {
			return nil, fourFiles, nil
		}
		n.set = set
		name := strings.TrimPrefix(a.Path, "trust/"+set+"/")
		if l, crl := crlLabel(name); crl {
			if l == label {
				n.kinds = append(n.kinds, kindCRL)
			}
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, slices.Sorted(slices.Values(companySetFiles(p.Renewal.CertificateOnly)))) {
		return nil, fourFiles, nil
	}

	journal := "its journal of signatures and its signatures do not hold the " + countWords[len(n.kinds)] + " signatures of its plan, each once"
	if len(rec.Signatures) != len(n.kinds) || len(p.Signatures) != len(n.kinds) || rec.SignaturesSHA256 == "" {
		return nil, journal, nil
	}
	data, st, err := ck.rd.read("history/" + folder + "/" + files.SignaturesFile)
	if err != nil || st.kind != standOK {
		return nil, journal, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != len(rec.Signatures) {
		return nil, journal, nil
	}
	for i, e := range rec.Signatures {
		m, _ := e.(map[string]any)
		entry := maps.Clone(m)
		delete(entry, "signature_sha256")
		kind, _ := m["kind"].(string)
		digest, _ := m["signature_sha256"].(string)
		key := n.pin
		if kind == "primary-self-signature" {
			key = n.print
		}
		l, lerr := files.ReadSignatureLine([]byte(lines[i]))
		if lerr != nil || !reflect.DeepEqual(any(entry), p.Signatures[i]) || !files.IsDigest(digest) || !slices.Contains(n.kinds, kind) ||
			n.signatures[kind] != "" || l.N != int64(i)+1 || l.Kind != kind || l.SignatureSHA256 != digest || l.Key != key {
			return nil, journal, nil
		}
		n.signatures[kind] = digest
	}
	return n, "", nil
}

// companyRenewalsHeld holds each completed renewal to the chain of records: to the card of the year and to the trust
// set before its own. It runs when the walk is over.
func (ck *checker) companyRenewalsHeld() error {
	ck.signedTwice()
	for _, n := range ck.companyRenewals {
		why, err := ck.companyRenewalDiffers(n)
		if err != nil {
			return err
		}
		if why != "" {
			ck.renewalFinding(n.folder, why)
		}
	}
	return nil
}

// setBefore is the trust set that stands last before the place in the chain of records, among those that completed
// ceremonies list, or "".
func (ck *checker) setBefore(place int) string {
	best, bestPlace, bestNumber := "", -1, int64(0)
	for _, name := range slices.Sorted(maps.Keys(ck.listed)) {
		w := ck.listed[name]
		if w.conflict || w.closes != "" {
			continue
		}
		at, ok := ck.afterRecord(w.prev)
		if !ok || at >= place {
			continue
		}
		number, _ := trustNumber(name)
		if at > bestPlace || (at == bestPlace && number > bestNumber) {
			best, bestPlace, bestNumber = name, at, number
		}
	}
	return best
}

// cardOfTheYear is the label whose key signed longest ago before the place: a birth counts for both keys, and a tie
// goes to the lower label (record 0007, rule 16).
func (ck *checker) cardOfTheYear(labels []string, place int) string {
	last := map[string]int{}
	for _, l := range labels {
		last[l] = -1
	}
	for _, u := range ck.companyUses {
		at, ok := ck.afterRecord(u.prev)
		if !ok || at >= place {
			continue
		}
		for _, l := range u.labels {
			if was, known := last[l]; known && at > was {
				last[l] = at
			}
		}
	}
	year := ""
	for _, l := range slices.Sorted(maps.Keys(last)) {
		if year == "" || last[l] < last[year] {
			year = l
		}
	}
	return year
}

// companySetBytes reads the files of a trust set of a company. ok is false when one is not there as a file.
func (ck *checker) companySetBytes(set string, certificateOnly bool) (data map[string][]byte, ok bool, err error) {
	data = map[string][]byte{}
	for _, name := range companySetFiles(certificateOnly) {
		b, st, err := ck.rd.read("trust/" + set + "/" + name)
		if err != nil {
			return nil, false, err
		}
		if st.kind != standOK {
			return nil, false, nil
		}
		data[name] = b
	}
	return data, true, nil
}

// cutKeyring cuts a keyring in the one form that ritueel writes into its certificates: each starts with a public key
// packet, and each packet has the new header with the shortest length.
func cutKeyring(file []byte) (certs [][]byte, ok bool) {
	start := 0
	for at := 0; at < len(file); {
		if len(file)-at < 2 || file[at]&0xC0 != 0xC0 {
			return nil, false
		}
		tag, header, n := file[at]&0x3F, 2, int(file[at+1])
		switch {
		case n >= 224:
			return nil, false
		case n >= 192:
			if len(file)-at < 3 {
				return nil, false
			}
			header, n = 3, (n-192)<<8+int(file[at+2])+192
		}
		if len(file)-at < header+n || (at == 0 && tag != 6) {
			return nil, false
		}
		if at > 0 && tag == 6 {
			certs, start = append(certs, file[start:at]), at
		}
		at += header + n
	}
	if len(file) == 0 {
		return nil, false
	}
	return append(certs, file[start:]), true
}

// bundleCerts are the certificates of a CA bundle that its reader accepted, in the order of the list.
func bundleCerts(data []byte, list *rootlist.List) ([]*x509.Certificate, bool) {
	if v := rootlist.VerifyCABundle(data, list); !v.Accepted {
		return nil, false
	}
	var out []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		out = append(out, cert)
	}
	return out, len(out) == len(list.Roots)
}

// companyRenewalDiffers says what is wrong with a renewal and the trust set that it lists, or "".
func (ck *checker) companyRenewalDiffers(n *companyRenewal) (string, error) {
	k, known := ck.companyKeys[n.label]
	certificateOnly := n.plan.CertificateOnly
	if !known || k.pin != n.pin || k.print != n.print || k.inCloud != (n.cloud != nil) {
		if n.cloud != nil || known && k.inCloud {
			return "its root is not the key of a company's label that was made in the cloud key service", nil
		}
		if certificateOnly {
			return "its root is not the key of a company's label that was born as a certificate root on a card", nil
		}
		return "its root is not the two keys of a company's label on a card", nil
	}
	place, ok := ck.afterRecord(n.prev)
	if !ok {
		return "it is not on the chain of records, so what it renews cannot be known", nil
	}
	if n.cloud != nil {
		if why := ck.cloudKeysBefore(n, place); why != "" {
			return why, nil
		}
	}
	if w := ck.listed[n.set]; w == nil || w.conflict || w.closes != "" || w.prev != n.prev {
		return "another record lists a file of its trust set", nil
	}
	base := ck.setBefore(place)
	if base == "" || n.plan.PreviousSet != "trust/"+base {
		return "previous_set is not the trust set before its own in the chain of records", nil
	}
	if ck.vouchedSet(base) {
		// The next set without the vouches would leave a host that knows only the old key with no way to the new one.
		return "the trust set before its own has the vouches of an added key, and this version of ritueel does not carry them on", nil
	}
	before, ok1, err := ck.companySetBytes(base, certificateOnly)
	if err != nil {
		return "", err
	}
	after, ok2, err := ck.companySetBytes(n.set, certificateOnly)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
		if certificateOnly {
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
	at := slices.IndexFunc(held.List.Roots, func(r rootlist.Root) bool { return r.Label == n.label })
	number, _ := trustNumber(n.set)
	switch {
	case number != n.trustSequence || list.Sequence != n.trustSequence:
		return "the number of its trust set and the sequence of its root list are not its trust_sequence", nil
	case !slices.Equal(list.Roots, held.List.Roots) || len(list.Removals) != 0:
		return "its root list does not hold the root keys of the list before it: a renewal adds and drops none", nil
	case at < 0 || list.Roots[at].X509SPKISHA256 != n.pin || list.Roots[at].OpenPGPFingerprint != n.print:
		return "its root is not a key of the list before it", nil
	case renewTime(list.SignedAt) != n.ceremonyTime:
		return "the signed_at of its root list is not the ceremony time of its plan", nil
	}
	var labels []string
	for _, r := range list.Roots {
		labels = append(labels, r.Label)
	}
	if year := ck.cardOfTheYear(labels, place); n.label != year && n.reason == "" {
		return "it is signed with the key " + n.label + ", the card of the year was " + year + ", and it has no root_reason", nil
	}

	certsBefore, ok1 := bundleCerts(before["ca-bundle.pem"], held.List)
	certsAfter, ok2 := bundleCerts(after["ca-bundle.pem"], list)
	if !ok1 || !ok2 {
		return "its CA bundle, or the one before it, does not fit its root list", nil
	}
	for i := range certsAfter {
		if i != at && !bytes.Equal(certsAfter[i].Raw, certsBefore[i].Raw) {
			return "its trust set changes the certificate of another key than its root", nil
		}
	}
	old, now := certsBefore[at], certsAfter[at]
	end, err := pki.AddMonths(list.SignedAt, pki.RootValidityMonths)
	switch {
	case !bytes.Equal(now.RawSubject, old.RawSubject) || !bytes.Equal(now.RawIssuer, old.RawIssuer) || !bytes.Equal(now.RawSubjectPublicKeyInfo, old.RawSubjectPublicKeyInfo) ||
		now.SignatureAlgorithm != old.SignatureAlgorithm || !reflect.DeepEqual(now.Extensions, old.Extensions):
		return "the new certificate changes the subject, the key or the constraints of the one before", nil
	case now.SerialNumber.Cmp(old.SerialNumber) == 0:
		return "the new certificate has the serial of the one before", nil
	case now.SerialNumber.Text(16) != n.plan.CertificateSerial:
		return "the new certificate has not the serial that its plan names", nil
	case err != nil || !now.NotBefore.Equal(list.SignedAt) || !now.NotAfter.Equal(end) || !now.NotAfter.After(old.NotAfter):
		return "the new certificate does not start at the ceremony time and end 36 months later, after the one before", nil
	}

	ends := map[[2]string][2]time.Time{
		{"roots/" + n.label, n.pin}:  {old.NotAfter, now.NotAfter},
		{files.RenewRootList, n.pin}: {held.List.ExpiresAt, list.ExpiresAt},
	}
	made := map[string][sha256.Size]byte{"root-certificate": sha256.Sum256(now.Signature)}
	if !certificateOnly {
		ring, why := n.keyringRenewed(before["keyring.gpg"], after["keyring.gpg"], held.List, list, at, end)
		if why != "" {
			return why, nil
		}
		ends[[2]string{"roots/" + n.label, n.print}] = ring.ends
		made["primary-self-signature"] = ring.signature
	}

	g, err := jws.ParseGeneral(after["root-list.jws"], rootlist.ListTyp)
	if err != nil || len(g.Signatures) != 1 || g.Signatures[0].Header.Kid != n.pin || g.Signatures[0].Cert == nil || !bytes.Equal(g.Signatures[0].Cert.Raw, old.Raw) {
		return "its root list is not signed by its root alone, with the certificate that the key had before", nil
	}
	made["root-list"] = sha256.Sum256(g.Signatures[0].Sig)
	crlsBefore, ok1, err := ck.companyCRLs(base, held.List.Roots)
	if err != nil {
		return "", err
	}
	crlsAfter, ok2, err := ck.companyCRLs(n.set, list.Roots)
	if err != nil {
		return "", err
	}
	if !ok1 || !ok2 {
		return "a CRL of its trust set, or of the one before it, is not a file", nil
	}
	entries, why, err := ck.crlEntries(n.label, place)
	if err != nil || why != "" {
		return why, err
	}
	if why := n.crlsDiffer(crlsBefore, crlsAfter, now, list.SignedAt, entries, made); why != "" {
		return why, nil
	}
	if why, err := ck.intermediateDiffers(n, now, list.SignedAt, made); err != nil || why != "" {
		return why, err
	}
	for _, kind := range n.kinds {
		if d := made[kind]; hex.EncodeToString(d[:]) != n.signatures[kind] {
			return "the " + kind + " of its trust set is not the signature that its record names", nil
		}
	}
	return companyRenewalItems(n, ends), nil
}

// renewedRing is what a renewal did to the keyring: the ends of the primary before and after, and the digest of the new
// self-signature.
type renewedRing struct {
	ends      [2]time.Time
	signature [sha256.Size]byte
}

// keyringRenewed holds the keyring of a renewal to the one before it, or says what is wrong. held and list are the root
// lists of the two sets, at the place of the root of the renewal in both, and end the end that its primary must have.
func (n *companyRenewal) keyringRenewed(before, after []byte, held, list *rootlist.List, at int, end time.Time) (renewedRing, string) {
	const keyring = "its keyring is not the one before it with one self-signature added to the primary of its root"
	ringBefore, ok1 := cutKeyring(before)
	ringAfter, ok2 := cutKeyring(after)
	if !ok1 || !ok2 || len(ringBefore) != len(held.Roots) || len(ringAfter) != len(ringBefore) {
		return renewedRing{}, keyring
	}
	var entries []openpgp.KeyringEntry
	for i, r := range list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
		if i != at && !bytes.Equal(ringAfter[i], ringBefore[i]) {
			return renewedRing{}, "its trust set changes the primary of another key than its root"
		}
	}
	if _, err := openpgp.ReadKeyring(after, entries); err != nil {
		return renewedRing{}, "its keyring is refused by the reader of the keyring file"
	}
	added, err := openpgp.AddedSignatures(ringBefore[at], ringAfter[at])
	if err != nil || len(added) != 1 || !bytes.HasPrefix(ringAfter[at], ringBefore[at]) || added[0].Subkey != "" || added[0].Issuer != n.print || !added[0].Created.Equal(list.SignedAt) {
		return renewedRing{}, keyring
	}
	was, err1 := ownKey(ringBefore[at])
	is, err2 := ownKey(ringAfter[at])
	if err1 != nil || err2 != nil {
		return renewedRing{}, "the primary of its root cannot be read"
	}
	wasEnd, isEnd := was.SigningBasis().ExpiryEarliest, is.SigningBasis().ExpiryEarliest
	if !isEnd.Equal(end) || !isEnd.After(wasEnd) {
		return renewedRing{}, "the new self-signature does not end the primary 36 months after the ceremony, later than before"
	}
	return renewedRing{ends: [2]time.Time{wasEnd, isEnd}, signature: added[0].SHA256}, ""
}

// companyRenewalItems holds the items of the plan to the ends before and after, by object and key.
func companyRenewalItems(n *companyRenewal, ends map[[2]string][2]time.Time) string {
	wrong := "the items of its plan are not the certificate and the primary of its root and the root list, with the ends before and after"
	if n.plan.CertificateOnly {
		wrong = "the items of its plan are not the certificate of its root and the root list, with the ends before and after"
	}
	if len(n.plan.Items) != len(ends) {
		return wrong
	}
	for _, item := range n.plan.Items {
		e, ok := ends[[2]string{item.Object, item.Key}]
		if !ok || item.EndsBefore != renewTime(e[0]) || item.Ends != renewTime(e[1]) {
			return wrong
		}
	}
	return ""
}
