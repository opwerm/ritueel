package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"maps"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file judges the CRLs and the vouches of a company's trust set, first those of a renewal (docs/reference/ceremony-record.md, "What check
// history holds of a company's renewal"). A trust set never loses a CRL. While an added key and the key that it is to
// replace both stand on the root list, the key that renews vouches again for the added key (record 0007, rule 7). Every
// vouch that is not made again is carried on as it is until it ends.

// renewalCounts are the words for the numbers of signatures that a renewal can have.
var renewalCounts = map[int]string{2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven"}

// signatureKinds are the kinds of signature of the renewal: those of every renewal, the certificate of an intermediate and
// the two vouches when its plan has them, and the CRL when its key has one in the new set.
func (n *companyRenewal) signatureKinds() []string {
	kinds := companyRenewalKinds(n.plan.CertificateOnly)
	if n.sign != nil {
		kinds = append(kinds, kindIntermediate)
	}
	if n.plan.VouchesFor != "" {
		if !n.plan.CertificateOnly {
			kinds = append(kinds, files.KindOpenPGPVouch)
		}
		kinds = append(kinds, files.KindCrossCertificate)
	}
	if slices.Contains(n.extras, files.CRLFile(n.label)) {
		kinds = append(kinds, files.KindCRL)
	}
	return kinds
}

// overlapKey is the label of the added key that is to replace a key of the list roots and is on the list too, or "". The
// additions before the place in the chain of records say it.
func (ck *checker) overlapKey(roots []rootlist.Root, place int) string {
	on := func(label string) bool {
		return slices.ContainsFunc(roots, func(r rootlist.Root) bool { return r.Label == label })
	}
	for _, a := range ck.companyAdditions {
		if at, ok := ck.afterRecord(a.prev); ok && at < place && a.plan.Replaces != "" && on(a.plan.Replaces) && on(a.root.Label) {
			return a.root.Label
		}
	}
	return ""
}

// companyVouch are the vouches of one root key for another in a trust set, by their names: the two, or the cross-certificate
// alone for a certificate root.
type companyVouch struct {
	files map[string][]byte
	ends  time.Time
}

// companyExtras reads the CRLs of a trust set, by their name, and its vouches of the keys of the list for one another.
// certs are the certificates of the list. why says what is wrong with a file of them.
func (ck *checker) companyExtras(set string, list *rootlist.List, certs []*x509.Certificate, certificateOnly bool) (crls map[string][]byte, vouches []companyVouch, why string, err error) {
	read := func(name string) ([]byte, stand, error) {
		b, st, err := ck.rd.read("trust/" + set + "/" + name)
		return b, st.kind, err
	}
	crls = map[string][]byte{}
	for by, r := range list.Roots {
		b, st, err := read(files.CRLFile(r.Label))
		switch {
		case err != nil:
			return nil, nil, "", err
		case st == standOK:
			crls[files.CRLFile(r.Label)] = b
		case st != standMissing:
			return nil, nil, "the CRL of " + r.Label + " in the trust set " + set + " is not a file", nil
		}
		for of, o := range list.Roots {
			if of == by {
				continue
			}
			v := companyVouch{files: map[string][]byte{}}
			names, words := files.CompanyVouches(o.Label, r.Label, certificateOnly), "the two vouches"
			if certificateOnly {
				words = "the vouch"
			}
			stands, missing := 0, 0
			for _, name := range names {
				b, st, err := read(name)
				if err != nil {
					return nil, nil, "", err
				}
				switch st {
				case standOK:
					v.files[name] = b
					stands++
				case standMissing:
					missing++
				}
			}
			if missing == len(names) {
				continue
			}
			cross, cerr := pki.ReadCross(v.files[names[len(names)-1]], certs[by].Raw, certs[of].Raw)
			if stands != len(names) || cerr != nil {
				return nil, nil, words + " of " + r.Label + " for " + o.Label + " in the trust set " + set + " cannot be read", nil
			}
			v.ends = cross.NotAfter
			vouches = append(vouches, v)
		}
	}
	return crls, vouches, "", nil
}

// extrasFollow holds listed, the CRLs and the vouches that a record lists for its trust set, to those of the set before it,
// crls and vouches: each one that the ceremony does not sign itself is there as it was, but a vouch that ended by the time
// at is gone, and nothing else is there.
func (ck *checker) extrasFollow(set string, listed, signs []string, crls map[string][]byte, vouches []companyVouch, at time.Time) (string, error) {
	want := maps.Clone(crls)
	for _, v := range vouches {
		if v.ends.After(at) {
			maps.Copy(want, v.files)
		}
	}
	names := slices.Clone(signs)
	for _, name := range signs {
		delete(want, name)
	}
	for name := range want {
		names = append(names, name)
	}
	if !slices.Equal(slices.Sorted(slices.Values(names)), slices.Sorted(slices.Values(listed))) {
		return "the CRLs and the vouches of its trust set are not those that follow the set before it: a CRL of a key on the list is never lost, a key signs one when it must revoke a certificate, and a vouch is carried on until it ends or is made again", nil
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		b, st, err := ck.rd.read("trust/" + set + "/" + name)
		if err != nil {
			return "", err
		}
		if st.kind == standOK && !bytes.Equal(b, want[name]) {
			return "its trust set changes " + name + ", which this ceremony does not sign again", nil
		}
	}
	return "", nil
}

// companyRenewalExtras holds the CRLs and the vouches of the set of a renewal to those of the set before it, base, and to
// the plan. list, certs and keyring are the root list, the certificates and keyring.gpg of its own set. It adds the
// signatures of the new files to made.
func (ck *checker) companyRenewalExtras(n *companyRenewal, base string, place int, list *rootlist.List, certs []*x509.Certificate, keyring []byte,
	made map[string][sha256.Size]byte) (string, error) {
	crls, vouches, why, err := ck.companyExtras(base, list, certs, n.plan.CertificateOnly)
	if err != nil || why != "" {
		return why, err
	}
	at := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == n.label })
	target := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == ck.overlapKey(list.Roots, place) })
	// A key does not vouch for itself, and none for a key that has ended: its next renewal comes first.
	again := ""
	if target >= 0 && target != at && certs[target].NotAfter.After(list.SignedAt) {
		again = list.Roots[target].Label
	}
	switch {
	case n.plan.VouchesFor == again:
	case again != "":
		return "the key " + again + " was added to replace one that is still on the root list, and the renewal does not vouch for it again", nil
	default:
		return "its plan vouches for the key " + n.plan.VouchesFor + ", and no overlap of that key asks for it", nil
	}

	var signs []string // the files that this renewal signs
	if again != "" {
		signs = files.CompanyVouches(again, n.label, n.plan.CertificateOnly)
	}
	entries, why, err := ck.crlEntries(n.label, place)
	if err != nil || why != "" {
		return why, err
	}
	crl := again != "" || n.sign != nil || crls[files.CRLFile(n.label)] != nil || len(entries) > 0
	if crl {
		signs = append(signs, files.CRLFile(n.label))
	}
	if why, err := ck.extrasFollow(n.set, n.extras, signs, crls, vouches, list.SignedAt); err != nil || why != "" {
		return why, err
	}
	if again != "" {
		note := func(_, kind string, digest [sha256.Size]byte) { made[kind] = digest }
		if why, err := ck.vouchedAgain(n, certs, keyring, list, target, note); err != nil || why != "" {
			return why, err
		}
	}
	if !crl {
		return "", nil
	}
	made[files.KindCRL], why, err = ck.nextCRL(n.set, n.label, "its root", n.trustSequence, certs[at], list, entries)
	return why, err
}

// vouchedAgain holds the two vouches of a renewal during an overlap as those of the ceremony that added the key were held
// ([checker.addedVouches]). target is the place of the added key in the list.
func (ck *checker) vouchedAgain(n *companyRenewal, certs []*x509.Certificate, keyring []byte, list *rootlist.List, target int,
	note func(label, kind string, digest [sha256.Size]byte)) (string, error) {
	var ring [][]byte
	var own *openpgp.ForeignKey
	userID := ""
	if !n.plan.CertificateOnly {
		var ok bool
		if ring, ok = cutKeyring(keyring); !ok || len(ring) != len(list.Roots) {
			return "its keyring does not fit its root list", nil
		}
		var err error
		if own, err = ownKey(ring[target]); err != nil || len(own.UserIDs) != 1 {
			return "the primary of " + n.plan.VouchesFor + " cannot be read", nil
		}
		userID = own.UserIDs[0].Text
	}
	vouchEnds, err1 := pki.AddMonths(list.SignedAt, pki.CrossValidityMonths)
	crlEnds, err2 := pki.AddMonths(list.SignedAt, pki.CRLValidityMonths)
	if err1 != nil || err2 != nil {
		return "the ends of its vouches and of its CRL cannot be computed", nil
	}
	a := &companyAddition{set: n.set, by: n.label, trustSequence: n.trustSequence, root: &files.RootJSON{Label: n.plan.VouchesFor},
		plan: &files.CompanyAddPlan{CertificateOnly: n.plan.CertificateOnly, Key: files.CompanyKeyPlan{UserID: userID}, CrossSerial: n.plan.CrossSerial,
			VouchEnds: renewTime(vouchEnds), CRLEnds: renewTime(crlEnds)}}
	return ck.addedVouches(a, certs, ring, own, list, target, note)
}

// nextCRL holds the CRL that the key of the label signed in the ceremony of the trust set. A key that has a CRL signs its
// next one at each ceremony in which it signs (record 0006, rule 24). entries are what [checker.crlEntries] says that it must
// revoke, and whose names the key in a finding. It returns the digest of the signature, or what is wrong.
func (ck *checker) nextCRL(set, label, whose string, number int64, cert *x509.Certificate, list *rootlist.List, entries []pki.CRLEntry) ([sha256.Size]byte, string, error) {
	data, st, err := ck.rd.read("trust/" + set + "/" + files.CRLFile(label))
	if err != nil {
		return [sha256.Size]byte{}, "", err
	}
	if st.kind != standOK {
		return [sha256.Size]byte{}, "the CRL of " + whose + " in its trust set cannot be read", nil
	}
	digest, why := signedCRL(data, cert, whose, number, list.SignedAt, entries)
	return digest, why, nil
}
