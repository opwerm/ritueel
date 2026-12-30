package history

import (
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalset"
)

// A personal root with several main keys (record 0008, rules 19 to 22): its keys are read from the root.json files
// that records list, and its trust sets are judged by [personalset.JudgeSeveral].

// severalWant is what the records that list a trust set say of each of its files, by the path inside the set.
type severalWant struct {
	digests     map[string]string
	sequence    int64
	fingerprint string
	conflict    bool
}

// noteSeveral notes a file of a trust set that a record lists.
func (ck *checker) noteSeveral(set string, a files.FileRef, sequence int64, root *files.PlanRoot) {
	file, ok := strings.CutPrefix(a.Path, "trust/"+set+"/")
	if !ok {
		return
	}
	fp := ""
	if root != nil {
		fp = root.OpenPGP
	}
	w := ck.several[set]
	if w == nil {
		w = &severalWant{digests: map[string]string{}, sequence: sequence, fingerprint: fp}
		ck.several[set] = w
	}
	if d, seen := w.digests[file]; w.sequence != sequence || w.fingerprint != fp || (seen && d != a.SHA256) {
		w.conflict = true
	}
	w.digests[file] = a.SHA256
}

// noteMainKeys reads the root.json files that a completed ceremony lists: the main keys that the bundle made or
// adopted. A born key whose record does not list its attestation files is not a key of the bundle.
func (ck *checker) noteMainKeys(folder string, rec *files.Record) error {
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return nil
	}
	record := "history/" + folder + "/" + files.RecordFile
	// A birth is read by its change word and by its files, and each is held to the other.
	const unworded = "it lists the root.json of a key that is born on a card, and applied does not say " + files.ChangeMakeMainKey + " for that key"
	named := map[string]bool{} // the labels that applied says were born
	for _, e := range rec.Applied {
		m, _ := e.(map[string]any)
		if object, ok := m["object"].(string); ok && m["change"] == files.ChangeMakeMainKey {
			_, label, _ := strings.Cut(object, "/")
			named[label] = true
		}
	}
	for _, label := range slices.Sorted(maps.Keys(named)) {
		if !slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == "roots/"+label+"/"+files.RootJSONFile }) {
			ck.col.add(RecordInvalid, record, "applied says "+files.ChangeMakeMainKey+" for a key whose root.json it does not list")
		}
	}
	first := 0 // the root.json files that say that the person had no key before
	for _, a := range rec.Artifacts {
		label, ok := rootJSONLabel(a.Path)
		if !ok {
			continue
		}
		data, st, err := ck.rd.read(a.Path)
		if err != nil {
			return err
		}
		if st.kind != standOK || files.Digest(data) != a.SHA256 {
			continue // the finding of the listed file says it
		}
		r, rerr := files.ReadRootJSON(data)
		switch {
		case rerr != nil:
			ck.col.add(RecordInvalid, record, "it lists a root.json that cannot be read: "+rerr.Error())
			continue
		case r.Label != label:
			ck.col.add(RecordInvalid, record, "it lists a root.json of another label than its folder")
			continue
		case !r.Adopted && !r.Born():
			continue // not a main key of a person
		case r.Born() && !named[label]:
			ck.col.add(RecordInvalid, record, unworded)
			continue
		case r.NoEarlierKey && !rec.NoEarlierKey:
			ck.col.add(RecordInvalid, record, "it lists a root.json that says that the person had no key before, and the record does not say so")
			continue
		case r.Born() && r.ForSoftware != rec.ForSoftware:
			ck.col.add(RecordInvalid, record, "it lists a root.json that says another thing than the record about whether the key is for software")
			continue
		}
		if r.NoEarlierKey {
			first++
		}
		if err := files.CheckBornArtifacts(r, rec.Artifacts); err != nil {
			ck.col.add(RecordInvalid, record, err.Error())
			continue
		}
		k := personalset.MainKey{Label: r.Label, Fingerprint: r.OpenPGPFingerprint, Adopted: r.Adopted, First: r.NoEarlierKey, ForSoftware: r.ForSoftware, VouchedBy: r.VouchedBy}
		if r.Vouches != nil {
			k.VouchSHA256 = r.Vouches.OpenPGPSHA256
		}
		i := slices.IndexFunc(ck.mainKeys, func(o personalset.MainKey) bool { return o.Label == k.Label || o.Fingerprint == k.Fingerprint })
		switch {
		case i < 0:
			ck.mainKeys = append(ck.mainKeys, k)
			if r.Born() {
				if ck.birthRevocations == nil {
					ck.birthRevocations = map[string]map[string]string{}
				}
				ck.birthRevocations[k.Fingerprint] = r.Revocations
			}
		case ck.mainKeys[i] != k:
			ck.col.add(RecordInvalid, record, "it lists a root.json of the key "+label+" that says another thing than the root.json of an earlier record")
			continue
		}
		if ck.madeAfter[k.Fingerprint] == nil {
			ck.madeAfter[k.Fingerprint] = map[string]bool{}
		}
		ck.madeAfter[k.Fingerprint][rec.PrevRecordSHA256] = true
	}
	if rec.NoEarlierKey {
		ck.firstBirths = append(ck.firstBirths, folder)
		if first != 1 {
			ck.col.add(RecordInvalid, record, "it says that the person had no key before, and not exactly one root.json that it lists says so")
		}
	}
	ck.noteStandbyBirth(folder, rec, named)
	return nil
}

// firstKeys holds each record that says that the person had no key before (record 0027) to the whole history: no record
// adopted a key, before it or after it, and no other record says the same.
func (ck *checker) firstKeys() {
	adopted := slices.ContainsFunc(ck.mainKeys, func(k personalset.MainKey) bool { return k.Adopted })
	for i, folder := range ck.firstBirths {
		record := "history/" + folder + "/" + files.RecordFile
		if adopted {
			ck.col.add(RecordInvalid, record, "it says that the person had no key before, and a record of this history adopted a key")
		}
		if i > 0 {
			ck.col.add(RecordInvalid, record, "it says that the person had no key before, and another record of this history says so too")
		}
	}
}

// rootJSONLabel is the label of a path roots/<label>/root.json.
func rootJSONLabel(path string) (string, bool) {
	rest, ok1 := strings.CutPrefix(path, "roots/")
	label, ok2 := strings.CutSuffix(rest, "/"+files.RootJSONFile)
	return label, ok1 && ok2 && len(label) == 1 && label[0] >= 'A' && label[0] <= 'Z'
}

// severalSet judges a listed set with no root list that has the shape of a set with several keys.
func (ck *checker) severalSet(name string, ents []fs.DirEntry) error {
	set := "trust/" + name
	w, l := ck.several[name], ck.listed[name]
	if w == nil {
		ck.col.add(PersonalSetInvalid, set, "no record lists a file of the set, so it cannot be judged")
		return nil
	}
	// root is the OpenPGP fingerprint of the root that the set is listed under, "" when nothing names one.
	sequence, root := w.sequence, w.fingerprint
	if l.closes != "" && !l.conflict {
		cp, err := ck.planOfClosed(l.closes, l.attempt)
		if err != nil {
			return err
		}
		if cp.why != "" {
			ck.col.add(PersonalSetInvalid, set, "a closing record lists the set, and the plan of the ceremony it closed cannot be read ("+cp.why+"), so the set cannot be judged")
			return nil
		}
		sequence, root = cp.sequence, cp.fingerprint
		// a run on a standby's own card: the set is named by the published key, which its plan does not name
		if cp.renewal != nil && ownKeyOnly(cp.renewal, cp.renewer) {
			root = ""
		}
	}
	switch {
	case l.conflict:
		ck.col.add(PersonalSetInvalid, set, "the set is listed by records at different places of the history; a personal set is written by one ceremony")
		return nil
	case w.conflict:
		ck.col.add(PersonalSetInvalid, set, "the records that list the set differ in a digest, in the trust sequence or in the fingerprint of the root")
		return nil
	case len(ck.rootLists) > 0:
		ck.col.add(PersonalSetInvalid, set, "another set of the bundle has a root list, and a personal set stands only in a bundle where no set has one")
		return nil
	}
	var vouches []fs.DirEntry
	if slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return e.Name() == personalset.VouchesDir && e.IsDir() }) {
		var err error
		if vouches, err = fsx.ReadDir(ck.fsys, set+"/"+personalset.VouchesDir); err != nil {
			return err
		}
		if err := ck.count(len(vouches)); err != nil {
			return err
		}
	}
	judged, err := personalset.JudgeSeveral(set, ents, vouches, ck.setFile(set), sequence, w.digests, ck.mainKeys)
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
	if root != "" && root != judged.Published {
		ck.col.add(PersonalSetInvalid, set, "the OpenPGP fingerprint of the root that the set is listed under is not that of the published key of the set")
		return nil
	}
	digests := map[string]string{}
	for _, fp := range slices.Sorted(maps.Keys(judged.Certificates)) {
		digests[fp] = w.digests[fp+personalset.CertificateExt]
	}
	ck.setVouches[name] = judged.Vouches
	if ck.setPublished == nil {
		ck.setPublished = map[string]string{}
	}
	ck.setPublished[name] = judged.Published
	ck.keepWhole(name, digests)
	return nil
}

// vouchContinuity holds the vouch files of a set to those of the set before it: each stays, and holds every
// certification that it held.
func (ck *checker) vouchContinuity(set string, before, now map[string]personalset.Vouch) {
	for _, name := range slices.Sorted(maps.Keys(before)) {
		path := "trust/" + set + "/" + personalset.VouchesDir + "/" + name
		v, ok := now[name]
		if !ok {
			ck.col.add(PersonalSetContinuity, path, "the set does not hold the vouch file, which the set before it in the chain of records holds, and a vouch file stays in every later set")
			continue
		}
		for signed := range before[name].Signed {
			if !v.Signed[signed] {
				ck.col.add(PersonalSetContinuity, path, "the vouch file does not hold every certification of the vouch file of the set before it in the chain of records")
				break
			}
		}
	}
}

// revokedIssuers refuses a certification that the set before did not hold, when the set shows its issuer as revoked,
// for any reason: whoever holds a revoked key makes no vouch with it. So the first set that holds a born key has
// neither the adopted key nor the key of its vouched_by revoked, and a set with the same certifications as the one
// before it stays readable after a revocation.
func (ck *checker) revokedIssuers(set string, before, now map[string]personalset.Vouch) {
	for _, name := range slices.Sorted(maps.Keys(now)) {
		if !now[name].IssuerRevoked {
			continue
		}
		for signed := range now[name].Signed {
			if !before[name].Signed[signed] {
				ck.col.add(PersonalSetInvalid, "trust/"+set+"/"+personalset.VouchesDir+"/"+name,
					"holds a certification that the set before it does not hold, by a key that is revoked in this set")
				break
			}
		}
	}
}

// bornKeys holds a set, at its place in the chain of records, to the born keys that the records made: every one
// that a record up to the set made is in it (record 0008, rule 19), and in the first set that holds a key the
// vouch file that its root.json names has the digest that it names. seen are the keys of the sets before.
func (ck *checker) bornKeys(set string, place int, certs map[string][]byte, seen map[string]bool) {
	for _, k := range ck.mainKeys {
		switch {
		case k.Adopted:
		case certs[k.Fingerprint] == nil:
			for prev := range ck.madeAfter[k.Fingerprint] {
				if at, ok := ck.afterRecord(prev); ok && at <= place {
					ck.col.add(PersonalSetInvalid, "trust/"+set, "the set does not hold the born key "+k.Fingerprint+", which a record up to the one that lists the set made")
					break
				}
			}
		case !seen[k.Fingerprint]:
			name := personalset.VouchName(k.Label, k.VouchedBy)
			if v, ok := ck.setVouches[set][name]; ok && v.SHA256 != k.VouchSHA256 {
				ck.col.add(PersonalSetInvalid, "trust/"+set+"/"+personalset.VouchesDir+"/"+name, "is not the file with the digest that the root.json of the key names, and this is the first set that holds the key")
			}
		}
	}
	for fp := range certs {
		seen[fp] = true
	}
}

// keepWhole keeps a set that was judged whole for the continuity: the digest of each certificate, by fingerprint.
func (ck *checker) keepWhole(name string, digests map[string]string) {
	if ck.wholeSets == nil {
		ck.wholeSets = map[string]map[string]string{}
	}
	ck.wholeSets[name] = digests
}

// setFile reads a file of a set for package personalset, with the errors of package fsx.
func (ck *checker) setFile(set string) func(string) ([]byte, error) {
	return func(file string) ([]byte, error) {
		data, st, rerr := ck.rd.read(set + "/" + file)
		switch {
		case rerr != nil:
			return nil, rerr
		case st.kind == standMissing:
			return nil, fs.ErrNotExist
		case st.kind == standNotFile && strings.Contains(st.why, "link"):
			return nil, fsx.ErrLink
		case st.kind == standNotFile && strings.Contains(st.why, "longer"):
			return nil, fsx.ErrTooLarge
		case st.kind == standNotFile:
			return nil, fsx.ErrNotRegular
		}
		return data, nil
	}
}
