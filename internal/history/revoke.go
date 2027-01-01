package history

import (
	"bytes"
	"maps"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// The record of revoke of a main key: a born one (record 0008, rule 31), or the adopted one (rule 23 of it). Its trust set
// is judged as every set of its kind is. What is held here is the difference to the set before it in the chain of records:
// one key revocation, the one of the birth or of the adoption, in the certificate of the key that the record names, and
// nothing else.

// revokeNote is what one record of revoke says, and whether its set was held to it.
type revokeNote struct {
	folder string
	key    files.RevokedKey
	root   files.PlanRoot
	held   bool
}

// noteRevoke keeps a record of revoke until its set has its place in the chain.
func (ck *checker) noteRevoke(folder string, rec *files.Record) {
	ck.revokes = append(ck.revokes, &revokeNote{folder: folder, key: *rec.Revokes, root: *rec.Root})
}

func (ck *checker) revokeFinding(n *revokeNote, why string) {
	ck.col.add(RecordInvalid, "history/"+n.folder+"/"+files.RecordFile, why)
}

// holdRevokes holds the set name, with the certificates certs and the vouch files of it, to each record of revoke
// that lists it. base, before and beforeVouches are the set before it in the chain of records, empty for the first.
func (ck *checker) holdRevokes(name, base string, before, certs map[string][]byte, beforeVouches, vouches map[string]personalset.Vouch) {
	for _, n := range ck.revokes {
		if n.key.TrustSet != "trust/"+name {
			continue
		}
		n.held = true
		if why := ck.revokeDiffers(n, base, before, certs, beforeVouches, vouches); why != "" {
			ck.revokeFinding(n, why)
		}
	}
}

// revokeDiffers says what is wrong with a record of revoke, or "".
func (ck *checker) revokeDiffers(n *revokeNote, base string, before, certs map[string][]byte, beforeVouches, vouches map[string]personalset.Vouch) string {
	k := n.key
	adopted := false
	revoked := func(o personalset.MainKey) bool {
		if o.Label != k.Label || o.Fingerprint != k.Fingerprint {
			return false
		}
		adopted = o.Adopted
		return true
	}
	published := func(o personalset.MainKey) bool { return o.Label == n.root.Label && o.Fingerprint == n.root.OpenPGP }
	known := slices.ContainsFunc(ck.mainKeys, revoked)
	switch {
	// the adopted key may be the only one of its bundle, and a born key never is
	case len(before) == 0 || (len(before) < 2 && !adopted) || k.BaseSet != "trust/"+base:
		return "base_set is not the trust set of the keys before its own in the chain of records"
	case !known:
		return "revokes does not name a main key of the bundle, by its label and fingerprint"
	case !slices.ContainsFunc(ck.mainKeys, published):
		return "root is not the label and the fingerprint of one main key"
	case !slices.Equal(slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(certs))) || before[k.Fingerprint] == nil:
		return "its trust set does not hold the keys of the set before it"
	case !maps.EqualFunc(beforeVouches, vouches, func(a, b personalset.Vouch) bool { return a.SHA256 == b.SHA256 }):
		return "its trust set does not hold the vouch files of the set before it, and a revocation changes none"
	}
	for _, fp := range slices.Sorted(maps.Keys(certs)) {
		if fp != k.Fingerprint && !bytes.Equal(before[fp], certs[fp]) {
			return "its trust set changes the certificate of another key than the one that revokes names"
		}
	}
	r, err := openpgp.AddedKeyRevocation(before[k.Fingerprint], certs[k.Fingerprint])
	switch {
	case err != nil:
		return "the certificate of the key does not differ from the one before by exactly one revocation of it that verifies"
	case r.Reason().Text != k.Reason:
		return "the revocation in the certificate does not hold the reason that revokes names"
	case r.SHA256() != k.RevocationSHA256 || ck.birthRevocations[k.Fingerprint][k.Reason] != k.RevocationSHA256:
		return "the revocation is not the one that the root.json of the key names for the reason"
	}
	return ""
}

// placedCerts are the certificates of a set, by fingerprint, and its place in the chain of records.
type placedCerts struct {
	place int
	certs map[string][]byte
}

// holdNewRevocations refuses a set that brings the revocation of a born key with no record of revoke that names the
// key and the set. before are the certificates of the set before in the chain of records, nil for the first. A set
// that only carries a revocation on brings none. The adopted key is not held to it: a bundle may show it as revoked with no
// record of revoke, and must still read. A record of revoke that names it is held whole, as every other one.
func (ck *checker) holdNewRevocations(name string, before, certs map[string][]byte) {
	revoked := func(cert []byte) bool {
		held, err := openpgp.HoldsKeyRevocation(cert)
		return held || err != nil
	}
	for _, k := range ck.mainKeys {
		fp := k.Fingerprint
		if k.Adopted || certs[fp] == nil || !revoked(certs[fp]) || (before[fp] != nil && revoked(before[fp])) {
			continue
		}
		if slices.ContainsFunc(ck.revokes, func(n *revokeNote) bool { return n.key.TrustSet == "trust/"+name && n.key.Fingerprint == fp }) {
			continue
		}
		ck.col.add(PersonalSetInvalid, "trust/"+name+"/"+fp+personalset.CertificateExt,
			"holds a revocation of the key that the set before does not hold, and only a record of revoke adds one to a born key")
	}
}

// closedSetRevocations holds each set that a closing record lists to [checker.holdNewRevocations], against the newest
// completed set before that record. sets are the completed ones in the order of the chain.
func (ck *checker) closedSetRevocations(sets []placedCerts) error {
	for _, name := range slices.Sorted(maps.Keys(ck.wholeSets)) {
		w := ck.listed[name]
		if w == nil || w.conflict || w.closes == "" {
			continue
		}
		var before map[string][]byte
		for prev := range w.by { // one closing record, and so one record before it
			place, ok := ck.afterRecord(prev)
			for _, s := range sets {
				if ok && s.place < place {
					before = s.certs
				}
			}
		}
		certs := map[string][]byte{}
		for fp, digest := range ck.wholeSets[name] {
			cert, st, err := ck.rd.read("trust/" + name + "/" + fp + personalset.CertificateExt)
			if err != nil {
				return err
			}
			if st.kind == standOK && files.Digest(cert) == digest {
				certs[fp] = cert
			}
		}
		ck.holdNewRevocations(name, before, certs)
	}
	return nil
}

// unheldRevokes refuses a record of revoke whose set was never held to it: what it adds is not known.
func (ck *checker) unheldRevokes() {
	for _, n := range ck.revokes {
		if !n.held {
			ck.revokeFinding(n, "the trust set that it lists is not judged as a set of the key with a place in the chain, so what it adds cannot be known")
		}
	}
}
