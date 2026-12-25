package history

import (
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalset"
)

// A personal root with several main keys (record 0008, rules 19 to 22): its keys are read from the root.json files
// that records list, and its trust sets are judged by [personalset.JudgeSeveral].

// judgeSeveralKeys is the switch of the personal sets with several keys, which only tests turn on. With it off, such
// a set is judged as any set that is not a personal set of one key, and no root.json is read.
var judgeSeveralKeys = false

// SeveralMainKeysForTest turns the switch on, and that of the root.json of a born key, until the test ends. It
// panics in a program that is not a test binary. A test that calls it does not run in parallel with another test of
// the same binary.
func SeveralMainKeysForTest(tb testing.TB) {
	if !testing.Testing() {
		panic("history: the sets with several main keys are turned on by tests only")
	}
	tb.Helper()
	files.BornCardKeysForTest(tb)
	was := judgeSeveralKeys
	judgeSeveralKeys = true
	tb.Cleanup(func() { judgeSeveralKeys = was })
}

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
	if !judgeSeveralKeys || !ok {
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
	if !judgeSeveralKeys || rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return nil
	}
	record := "history/" + folder + "/" + files.RecordFile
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
		}
		if err := files.CheckBornArtifacts(r, rec.Artifacts); err != nil {
			ck.col.add(RecordInvalid, record, err.Error())
			continue
		}
		k := personalset.MainKey{Label: r.Label, Fingerprint: r.OpenPGPFingerprint, Adopted: r.Adopted, VouchedBy: r.VouchedBy}
		if r.Vouches != nil {
			k.VouchSHA256 = r.Vouches.OpenPGPSHA256
		}
		i := slices.IndexFunc(ck.mainKeys, func(o personalset.MainKey) bool { return o.Label == k.Label || o.Fingerprint == k.Fingerprint })
		switch {
		case i < 0:
			ck.mainKeys = append(ck.mainKeys, k)
		case ck.mainKeys[i] != k:
			ck.col.add(RecordInvalid, record, "it lists a root.json of the key "+label+" that says another thing than the root.json of an earlier record")
		}
	}
	return nil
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
	sequence := w.sequence
	if l.closes != "" && !l.conflict {
		cp, err := ck.planOfClosed(l.closes, l.attempt)
		if err != nil {
			return err
		}
		if cp.why != "" {
			ck.col.add(PersonalSetInvalid, set, "a closing record lists the set, and the plan of the ceremony it closed cannot be read ("+cp.why+"), so the set cannot be judged")
			return nil
		}
		sequence = cp.sequence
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
	if w.fingerprint != "" && judged.Certificates[w.fingerprint] == nil {
		ck.col.add(PersonalSetInvalid, set, "the record that lists the set names a key as the OpenPGP fingerprint of its root that the set does not hold")
		return nil
	}
	digests := map[string]string{}
	for _, fp := range slices.Sorted(maps.Keys(judged.Certificates)) {
		digests[fp] = w.digests[fp+personalset.CertificateExt]
	}
	ck.keepWhole(name, digests)
	return nil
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
