package history

import (
	"bytes"
	"maps"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// The record of revoke of a born main key (record 0008, rule 31). Its trust set is judged as every set with several
// keys is. What is held here is the difference to the set before it in the chain of records: one key revocation, the
// one of the birth, in the certificate of the key that the record names, and nothing else.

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
	born := func(o personalset.MainKey) bool {
		return !o.Adopted && o.Label == k.Label && o.Fingerprint == k.Fingerprint
	}
	published := func(o personalset.MainKey) bool { return o.Label == n.root.Label && o.Fingerprint == n.root.OpenPGP }
	switch {
	case len(before) < 2 || k.BaseSet != "trust/"+base:
		return "base_set is not the trust set with several keys before its own in the chain of records"
	case !slices.ContainsFunc(ck.mainKeys, born):
		return "revokes does not name a main key that was born on a card, by its label and fingerprint"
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

// unheldRevokes refuses a record of revoke whose set was never held to it: what it adds is not known.
func (ck *checker) unheldRevokes() {
	for _, n := range ck.revokes {
		if !n.held {
			ck.revokeFinding(n, "the trust set that it lists is not judged as a set of the key with a place in the chain, so what it adds cannot be known")
		}
	}
}
