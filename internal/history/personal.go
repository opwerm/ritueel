package history

import (
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// personalWant is what the records say of the certificate of a trust set that has no root list: the digest that a record
// lists for the .pgp file, the trust sequence of that record, and the OpenPGP fingerprint that the record names for its root.
// conflict is set when two records list the file with another digest, sequence or fingerprint.
type personalWant struct {
	digest      string
	sequence    int64
	fingerprint string
	conflict    bool
}

// notePersonal notes the digest that a record lists for a file trust/<set>/<fingerprint>.pgp, so that a set with no root
// list is judged against what a record holds and never against the file in the bundle.
func (ck *checker) notePersonal(set string, a files.FileRef, sequence int64, root *files.PlanRoot) {
	file, ok := strings.CutPrefix(a.Path, "trust/"+set+"/")
	if !ok || strings.Contains(file, "/") || !strings.HasSuffix(file, personalset.CertificateExt) {
		return
	}
	fp := ""
	if root != nil {
		fp = root.OpenPGP
	}
	w := ck.personal[set]
	switch {
	case w == nil:
		ck.personal[set] = &personalWant{digest: a.SHA256, sequence: sequence, fingerprint: fp}
	case w.digest != a.SHA256 || w.sequence != sequence || w.fingerprint != fp:
		w.conflict = true
	}
}

// noRootList judges a trust set that has no root-list.json. A set that no record lists is left to the findings for an
// unlisted set. A listed set must be a personal set, and a personal set stands only in a personal bundle:
//   - it is exactly the two files of the shape, judged by [personalset.Judge] against the digest of the certificate that the
//     record lists (never the file's own) and the trust sequence of that record;
//   - the record that lists it names, as the OpenPGP fingerprint of its root, the fingerprint in the two file names (for a set that a closing record
//     lists, the trust sequence and the fingerprint are those of the plan of the ceremony that it closed);
//   - no other set of the bundle has a root list: a bundle is one kind or the other.
//
// A listed set that has neither a root list nor the personal shape is a failure too: no version of ritueel writes one, and
// the anchors and the return of roots would pass over it. Each is [PersonalSetInvalid].
func (ck *checker) noRootList(name string) error {
	if ck.listed[name] == nil {
		return nil
	}
	if born, err := ck.closedBirthSet(name); err != nil || born {
		return err
	}
	set := "trust/" + name
	ents, err := fsx.ReadDir(ck.fsys, set)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := ck.count(len(ents)); err != nil {
		return err
	}
	fp, ok := personalset.Shape(ents)
	if !ok {
		if personalset.SeveralShape(ents) {
			return ck.severalSet(name, ents)
		}
		ck.col.add(PersonalSetInvalid, set, "the set has no root list, and it is not the two files of a personal set; no version of ritueel writes such a set")
		return nil
	}
	cert := set + "/" + fp + personalset.CertificateExt
	w := ck.personal[name]
	if l := ck.listed[name]; w != nil && l.closes != "" && !l.conflict {
		// a closing record names no root and no trust sequence, because it writes no trust set: those of a set that it lists are what the plan of the
		// ceremony that it closed says, found through the digests that the closing record and the attempt hold
		cp, err := ck.planOfClosed(l.closes, l.attempt)
		if err != nil {
			return err
		}
		if cp.why != "" {
			ck.col.add(PersonalSetInvalid, set, "a closing record lists the set, and the plan of the ceremony it closed cannot be read ("+cp.why+"), so the set cannot be judged")
			return nil
		}
		w = &personalWant{digest: w.digest, sequence: cp.sequence, fingerprint: cp.fingerprint, conflict: w.conflict}
	}
	switch {
	case w == nil:
		ck.col.add(PersonalSetInvalid, cert, "no record lists the certificate, so the set cannot be judged")
		return nil
	case ck.listed[name].conflict:
		ck.col.add(PersonalSetInvalid, set, "the set is listed by records at different places of the history; a personal set is written by one ceremony")
		return nil
	case w.conflict:
		ck.col.add(PersonalSetInvalid, cert, "the records that list the certificate differ in its digest, in the trust sequence or in the fingerprint of the root")
		return nil
	case w.fingerprint != fp:
		ck.col.add(PersonalSetInvalid, set, "the record that lists the set does not name the fingerprint in the file names as the OpenPGP fingerprint of its root, and a personal set belongs to a personal key")
		return nil
	case len(ck.rootLists) > 0:
		ck.col.add(PersonalSetInvalid, set, "another set of the bundle has a root list, and a personal set stands only in a bundle where no set has one")
		return nil
	}
	_, err = personalset.Judge(set, ents, ck.setFile(set), w.sequence, w.digest)
	var pe *personalset.Error
	switch {
	case errors.As(err, &pe):
		path := set
		if pe.Member != "" {
			path += "/" + pe.Member
		}
		ck.col.add(PersonalSetInvalid, path, pe.Reason)
		return nil
	case err != nil:
		return err
	}
	ck.keepWhole(name, map[string]string{fp: w.digest})
	return nil
}

// personalContinuity holds each personal set to the one before it: a ceremony only adds to the certificate of a key, so every packet of the certificate
// before stands in the next one, byte for byte and in its order ([openpgp.CertExtends]), and the two are of one key. A certificate that lost a user ID, a
// revocation or a subkey, or that starts again from an older set, is [PersonalSetContinuity] at the newer set. The sets are those that ordinary records list,
// in the order of the chain of records and never of the numbers, and only those that [checker.noRootList] found whole: a set that is not whole has its own
// finding, and the sets around it are held to each other. A set that a closing record lists is not trust and takes no part.
func (ck *checker) personalContinuity() error {
	type placed struct {
		name  string
		place int
	}
	var sets []placed
	for name := range ck.wholeSets {
		w := ck.listed[name]
		if w == nil || w.conflict || w.closes != "" || ck.forked[w.prev] {
			continue
		}
		if place, ok := ck.afterRecord(w.prev); ok {
			sets = append(sets, placed{name, place})
		}
	}
	slices.SortFunc(sets, func(a, b placed) int {
		return cmp.Or(cmp.Compare(a.place, b.place), cmp.Compare(ck.personal[a.name].sequence, ck.personal[b.name].sequence), cmp.Compare(a.name, b.name))
	})
	var before map[string][]byte // the certificates of the set before, by fingerprint
	var vouches map[string]personalset.Vouch
	base := ""                // the name of the set before
	seen := map[string]bool{} // the keys of the sets before
	var passed []placedCerts  // the sets before, with their places
	for i, s := range sets {
		digests := ck.wholeSets[s.name]
		certs := map[string][]byte{}
		for _, fp := range slices.Sorted(maps.Keys(digests)) {
			path := "trust/" + s.name + "/" + fp + personalset.CertificateExt
			cert, st, err := ck.rd.read(path)
			if err != nil {
				return err
			}
			if st.kind != standOK || files.Digest(cert) != digests[fp] {
				ck.col.add(PersonalSetInvalid, path, "the certificate changed while it was read")
				return nil
			}
			certs[fp] = cert
			old := before[fp]
			switch {
			case i == 0:
			case old == nil && len(digests) == 1 && len(before) == 1:
				ck.col.add(PersonalSetContinuity, path, "the certificate is of another key than the one of the set before it in the chain of records")
			case old != nil && openpgp.CertExtends(old, cert) != nil:
				ck.col.add(PersonalSetContinuity, path, "the certificate does not hold every packet of the certificate of the set before it in the chain of records, in its order, and a ceremony only adds to a certificate")
			}
		}
		// a set with several keys never drops one
		if len(before) > 1 || (len(before) == 1 && len(certs) > 1) {
			for _, fp := range slices.Sorted(maps.Keys(before)) {
				if certs[fp] == nil {
					ck.col.add(PersonalSetContinuity, "trust/"+s.name, "the set does not hold the key "+fp+", which the set before it in the chain of records holds")
				}
			}
		}
		ck.holdRevokes(s.name, base, before, certs, vouches, ck.setVouches[s.name])
		ck.holdCardRevocations(s.name, before, certs, vouches, ck.setVouches[s.name])
		if err := ck.holdRenewals(renewalSets{base: base, name: s.name, place: s.place, before: before, certs: certs, beforeV: vouches, vouch: ck.setVouches[s.name]}); err != nil {
			return err
		}
		ck.holdNewRevocations(s.name, before, certs)
		passed = append(passed, placedCerts{s.place, certs})
		prior := base // the set before, for the births
		base = s.name
		ck.vouchContinuity(s.name, vouches, ck.setVouches[s.name])
		ck.revokedIssuers(s.name, vouches, ck.setVouches[s.name])
		ck.bornKeys(s.name, s.place, certs, seen)
		ck.holdBirths(birthSets{name: s.name, base: prior, place: s.place, before: before, certs: certs, beforeVouches: vouches, vouches: ck.setVouches[s.name]})
		before, vouches = certs, ck.setVouches[s.name]
	}
	return ck.closedSetRevocations(passed)
}
