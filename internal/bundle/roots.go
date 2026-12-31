package bundle

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/rootlist"
)

// The files of a trust set that Roots reads (docs/reference/root-list.md, "Files").
const (
	rootListFile = "root-list.json"
	caBundleFile = "ca-bundle.pem"
)

// historyDir is the folder of the ceremonies of a bundle.
const historyDir = "history"

// TrustSet names a trust set: its folder name and its number.
type TrustSet struct {
	// Name is the name of the folder, <number>-<eight hex digits>.
	Name string
	// Number is the trust sequence in the name, at least 1.
	Number int64
}

// setName is the spelling of the name of a trust set: the number in plain decimal digits with no leading zero,
// a hyphen, and eight lower-case hexadecimal digits. The spelling is proposed on docs/reference/bundle.md
// ("How a name carries its identity"); this is the one place in this package that holds it.
var setName = regexp.MustCompile(`^([1-9][0-9]*)-([0-9a-f]{8})$`)

// parseSetName reads the name of a trust set. A name of another form, or a number that does not fit an int64,
// is not a set name.
func parseSetName(name string) (TrustSet, bool) {
	m := setName.FindStringSubmatch(name)
	if m == nil {
		return TrustSet{}, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return TrustSet{}, false
	}
	return TrustSet{Name: name, Number: n}, true
}

// Roots returns the root keys of the bundle in the form the checks need: the subject and the key of each,
// read from the newest trust set (record 0006, rule 12), and the set they were read from.
//
// The newest set is the one with the largest number, compared as a number. A name that is not a trust set
// is ignored, and so is a leftover temporary name; two sets with one number are an error; no set is an error
// that wraps [ErrNoTrustSet]. The newest set is never replaced by an older one: when its files are bad the
// error says so, and no older set is read. A newest set of a closed or open birth of a company's root is an error too,
// and so is one of the open adding of a root key, or of the open end of one. The one set that is passed over is that of
// a closed adding or a closed end of a root key: the set before it is still the root. A set with the vouch for a new root key is read only when a completed ceremony
// lists it.
//
// The list is read by the strict reader of package rootlist, its sequence must be the number of the folder, and the CA
// bundle must be the bundle of that list, as [rootlist.VerifyCABundle] checks it. Each certificate must hold an ECDSA
// key on P-384.
//
// The signature of the list (root-list.jws) and the date of its expiry are not checked here: verify
// root-list and check history do that, and an expired list must not stop a person from reading a request.
// Roots reads no keyring file; [Bundle.Primaries] does, from the same set.
func (b *Bundle) Roots() ([]handoff.RootRef, TrustSet, error) {
	n, err := b.readNewest()
	if err != nil {
		return nil, TrustSet{}, err
	}
	return n.roots, n.set, nil
}

// newestSet is what one reading of the newest trust set gives: its name and number, its root list as the
// strict reader made it, and its roots in the order of the list. [Bundle.Roots], [Bundle.Primaries] and
// [Bundle.Checker] all take their data from one of these, so that the roots and the primaries of one run are
// read from the same set.
type newestSet struct {
	set   TrustSet
	list  *rootlist.List
	roots []handoff.RootRef
}

// readNewest finds the newest trust set and reads its list and its CA bundle, once. It is the one place that
// picks the newest set (see [Bundle.Roots] for the rules) and the one place that reads the files that every
// trust set has. It reads no keyring file.
func (b *Bundle) readNewest() (*newestSet, error) {
	if err := b.usable(); err != nil {
		return nil, err
	}
	ents, err := fsx.ReadDir(b.fsys, TrustDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrNoTrustSet, err)
		}
		return nil, fmt.Errorf("bundle: the folder trust cannot be read: %w", err)
	}
	var sets []TrustSet
	byNumber := map[int64]string{}
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(strings.ToLower(name), fsx.TempPrefix) {
			continue
		}
		set, ok := parseSetName(name)
		if !ok {
			continue
		}
		if other, dup := byNumber[set.Number]; dup {
			return nil, fmt.Errorf("bundle: two trust sets have the number %d: %s and %s", set.Number, other, set.Name)
		}
		byNumber[set.Number] = set.Name
		sets = append(sets, set)
	}
	slices.SortFunc(sets, func(x, y TrustSet) int { return cmp.Compare(y.Number, x.Number) })
	recs := b.records()
	closed := b.closedChanges(recs)
	at := slices.IndexFunc(sets, func(set TrustSet) bool { return !b.leftByClosedChange(set, recs, closed) })
	if at < 0 {
		return nil, ErrNoTrustSet
	}
	newest := sets[at]
	if err := b.refusePersonal(newest); err != nil {
		return nil, err
	}
	if err := b.refuseClosedBirth(newest); err != nil {
		return nil, err
	}
	if err := b.refuseOpenBirth(newest, closed); err != nil {
		return nil, err
	}
	if err := b.refuseUnlistedVouch(newest, recs); err != nil {
		return nil, err
	}
	list, refs, err := b.readSet(newest)
	if err != nil {
		return nil, err
	}
	return &newestSet{set: newest, list: list, roots: refs}, nil
}

// closedChanges are the stopped ceremonies that were to add a root key or to end one and that a closing record settles:
// the number of the trust set that each planned, by the name of its folder. A closing record that does not name the bytes
// of the attempt, and an attempt that does not name those of the plan, settle nothing here.
func (b *Bundle) closedChanges(recs []*files.Record) map[string]int64 {
	out := map[string]int64{}
	for _, rec := range recs {
		if rec.Command != files.CommandClose || rec.Closes == nil {
			continue
		}
		dir := historyDir + "/" + rec.Closes.Ceremony + "/"
		data, err := fsx.ReadFile(b.fsys, dir+files.AttemptFile)
		if err != nil || files.Digest(data) != rec.Closes.AttemptSHA256 {
			continue
		}
		attempt, err := files.ReadAttempt(data)
		if err != nil {
			continue
		}
		if data, err = fsx.ReadFile(b.fsys, dir+files.PlanFile); err != nil || files.Digest(data) != attempt.PlanSHA256 {
			continue
		}
		if plan, err := files.ReadPlan(data); err == nil && changesOneKey(plan) && plan.TrustSequence != nil {
			out[rec.Closes.Ceremony] = *plan.TrustSequence
		}
	}
	return out
}

// records are the records of the history that can be read. [Bundle.refuseClosedBirth] refuses one of a version that is
// not known.
func (b *Bundle) records() []*files.Record {
	ents, err := fsx.ReadDir(b.fsys, historyDir)
	if err != nil {
		return nil
	}
	var out []*files.Record
	for _, e := range ents {
		if fsx.HasTempPrefix(e.Name()) {
			continue
		}
		data, err := fsx.ReadFile(b.fsys, historyDir+"/"+e.Name()+"/"+files.RecordFile)
		if err != nil {
			continue
		}
		if rec, err := files.ReadRecord(data); err == nil {
			out = append(out, rec)
		}
	}
	return out
}

// leftByClosedChange reports whether the set is what a stopped adding or a stopped end of a root key left, once that is
// closed: its closing record lists a file of the set, or the set has the number of the plan and no finished file, which no
// record can list. Such a set is passed over, and the set before it is the root again: every host holds that one, because
// ritueel close says to publish nothing of the other. A set that a completed ceremony lists is never passed over.
func (b *Bundle) leftByClosedChange(set TrustSet, recs []*files.Record, closed map[string]int64) bool {
	at := TrustDir + "/" + set.Name
	listed := false
	for _, rec := range recs {
		if !slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, at+"/") }) {
			continue
		}
		if rec.Command != files.CommandClose || rec.Closes == nil || closed[rec.Closes.Ceremony] != set.Number {
			return false
		}
		listed = true
	}
	if listed {
		return true
	}
	return slices.Contains(slices.Collect(maps.Values(closed)), set.Number) && b.noFinishedFile(at, 2)
}

// refuseUnlistedVouch returns an error for a trust set that holds the cross-certificate of an added root key and that no
// record of a completed ceremony lists. The plan that says what the set is may be damaged, and then nothing else here
// knows that the new key is not trust yet. A bundle with no ceremony folder is read as before.
func (b *Bundle) refuseUnlistedVouch(set TrustSet, recs []*files.Record) error {
	at := TrustDir + "/" + set.Name + "/"
	vouches, err := fsx.ReadDir(b.fsys, at+"vouches")
	if err != nil || !slices.ContainsFunc(vouches, func(e fs.DirEntry) bool { return strings.HasPrefix(e.Name(), "x509-") }) {
		return nil
	}
	if _, err := fsx.ReadDir(b.fsys, historyDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, rec := range recs {
		if rec.Outcome == files.OutcomeCompleted && slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, at) }) {
			return nil
		}
	}
	return fmt.Errorf("bundle: the newest trust set %s holds the vouch for a new root key, and no completed ceremony of the history lists it: it is not trust, and no root is read from it", set.Name)
}

// noFinishedFile reports whether dir holds, depth folders down, only folders and temporary names.
func (b *Bundle) noFinishedFile(dir string, depth int) bool {
	ents, err := fsx.ReadDir(b.fsys, dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if fsx.HasTempPrefix(e.Name()) {
			continue
		}
		if !e.IsDir() || depth == 1 || !b.noFinishedFile(dir+"/"+e.Name(), depth-1) {
			return false
		}
	}
	return true
}

// refusePersonal returns [ErrPersonalSet] for a newest trust set that has no root list and holds files named as those of a personal set (judged by
// internal/personalset), so that a command is told that its question does not apply and is not shown the fault of a file that a
// personal set never has. Any other set is read as before.
func (b *Bundle) refusePersonal(set TrustSet) error {
	dir := TrustDir + "/" + set.Name
	ents, err := fsx.ReadDir(b.fsys, dir)
	if err != nil {
		return nil // the read of the set says what is wrong with it
	}
	for _, e := range ents {
		if e.Name() == rootListFile {
			return nil
		}
	}
	if !personalset.PersonalNames(ents) {
		return nil
	}
	if _, whole := personalset.Shape(ents); !whole {
		// what a stopped run of a change left (a closed set: one file): a personal bundle has no root list either way
		return fmt.Errorf("the newest trust set %s holds files of a personal set and no root list: %w", jsonset.EscapeExact(set.Name), ErrPersonalSet)
	}
	return fmt.Errorf("the newest trust set %s has the two files of a personal set and no root list: %w", jsonset.EscapeExact(set.Name), ErrPersonalSet)
}

// refuseClosedBirth returns an error for a trust set of a birth of a company's root, or of the adding or the end of a root key, that
// was closed: a closing record lists a file of the set, and the plan of the ceremony that it closed is that one. Such a set is not trust, and no
// older set is read in its place: a closed adding or end of a root key comes here only when its records do not agree, else [Bundle.leftByClosedChange]
// passed it over. A record of a version that is not known may be such a closing record, so it is refused.
// Any other record or plan that cannot be read says nothing here: check history finds it.
func (b *Bundle) refuseClosedBirth(set TrustSet) error {
	ents, err := fsx.ReadDir(b.fsys, historyDir)
	if err != nil {
		return nil
	}
	at := TrustDir + "/" + set.Name + "/"
	for _, e := range ents {
		if strings.HasPrefix(strings.ToLower(e.Name()), fsx.TempPrefix) {
			continue
		}
		data, err := fsx.ReadFile(b.fsys, historyDir+"/"+e.Name()+"/"+files.RecordFile)
		if err != nil {
			continue
		}
		rec, err := files.ReadRecord(data)
		var version *files.VersionError
		if errors.As(err, &version) {
			return fmt.Errorf("bundle: history/%s/%s: %w", jsonset.EscapeExact(e.Name()), files.RecordFile, version)
		}
		if err != nil || rec.Command != files.CommandClose ||
			!slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, at) }) {
			continue
		}
		data, err = fsx.ReadFile(b.fsys, historyDir+"/"+rec.Closes.Ceremony+"/"+files.PlanFile)
		if err != nil {
			continue
		}
		if plan, err := files.ReadPlan(data); err == nil && changesRootKeys(plan) != "" {
			return fmt.Errorf("bundle: the newest trust set %s is of %s that was closed (history/%s): it is not trust, and no root is read from it", set.Name, changesRootKeys(plan), rec.Closes.Ceremony)
		}
	}
	return nil
}

// changesRootKeys is what the ceremony of the plan is, when it brings a new root key of a company into a trust set or ends
// one in good order, or "". The set of a run that did not complete holds a key that is not trust, or lacks one that is.
func changesRootKeys(plan *files.Plan) string {
	switch {
	case plan.CompanyBirth != nil, plan.CloudBirth != nil:
		return "a birth of a company's root"
	case plan.CompanyAdd != nil:
		return "the adding of a root key"
	case plan.CompanyRetire != nil:
		return "the end of a root key"
	}
	return ""
}

// changesOneKey reports whether the plan adds a root key to a root that stands, or ends one of its keys.
func changesOneKey(plan *files.Plan) bool { return plan.CompanyAdd != nil || plan.CompanyRetire != nil }

// refuseOpenBirth returns an error for a trust set of a birth of a company's root, or of the adding or the end of a root key, whose
// attempt is open: the plan of a ceremony with an attempt is that one and names the number of the set, and no record lists a file of the set. Such a
// set is not trust yet, and no older set is read in its place. A bundle with no ceremony folder is read as before. A
// file that cannot be read says nothing here: check history finds it. closed are the addings and ends of
// a root key that a closing record settles: their attempts are not open.
func (b *Bundle) refuseOpenBirth(set TrustSet, closed map[string]int64) error {
	ents, err := fsx.ReadDir(b.fsys, historyDir)
	if err != nil {
		return nil
	}
	at := TrustDir + "/" + set.Name + "/"
	open, what, way := "", "", ""
	for _, e := range ents {
		if strings.HasPrefix(strings.ToLower(e.Name()), fsx.TempPrefix) {
			continue
		}
		if _, settled := closed[e.Name()]; settled {
			continue
		}
		dir := historyDir + "/" + e.Name() + "/"
		data, err := fsx.ReadFile(b.fsys, dir+files.RecordFile)
		if err == nil {
			rec, err := files.ReadRecord(data)
			if err == nil && slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, at) }) {
				return nil // a record settles the set: its own ceremony's, or a closing record (judged before)
			}
			continue
		}
		if _, err := fsx.ReadFile(b.fsys, dir+files.AttemptFile); err != nil {
			continue
		}
		if data, err = fsx.ReadFile(b.fsys, dir+files.PlanFile); err != nil {
			continue
		}
		if plan, err := files.ReadPlan(data); err == nil && changesRootKeys(plan) != "" && plan.TrustSequence != nil && *plan.TrustSequence == set.Number {
			if open, what, way = e.Name(), changesRootKeys(plan), ""; changesOneKey(plan) {
				way = "; finish or close it: after ritueel close the set before it is read again"
			}
		}
	}
	if open != "" {
		return fmt.Errorf("bundle: the newest trust set %s is of %s that is not finished (history/%s has an attempt and no record): it is not trust, and no root is read from it%s", set.Name, what, open, way)
	}
	return nil
}

// readSet reads the list and the CA bundle of one trust set and returns the list and its roots in the order of
// the list.
func (b *Bundle) readSet(set TrustSet) (*rootlist.List, []handoff.RootRef, error) {
	at := TrustDir + "/" + set.Name + "/"
	listData, err := fsx.ReadFile(b.fsys, at+rootListFile)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle: the newest trust set %s: %w", set.Name, err)
	}
	pemData, err := fsx.ReadFile(b.fsys, at+caBundleFile)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle: the newest trust set %s: %w", set.Name, err)
	}
	list, err := rootlist.ParseList(listData)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle: the newest trust set %s: %s: %w", set.Name, rootListFile, err)
	}
	if list.Sequence != set.Number {
		return nil, nil, fmt.Errorf("bundle: the newest trust set %s: the sequence of %s is %d, and the number of the folder is %d", set.Name, rootListFile, list.Sequence, set.Number)
	}
	if v := rootlist.VerifyCABundle(pemData, list); !v.Accepted {
		return nil, nil, fmt.Errorf("bundle: the newest trust set %s: %s is not the bundle of the list: %s", set.Name, caBundleFile, v.Detail)
	}
	// The bundle has the form that VerifyCABundle accepted: a first line, and one certificate for each root of
	// the list, in the order of the list. The certificates are read once more here only for their keys.
	refs := make([]handoff.RootRef, 0, len(list.Roots))
	rest := pemData
	for i := range list.Roots {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			return nil, nil, fmt.Errorf("bundle: the newest trust set %s: certificate %d of %s is missing", set.Name, i+1, caBundleFile)
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("bundle: the newest trust set %s: certificate %d of %s does not parse", set.Name, i+1, caBundleFile)
		}
		key, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || key == nil || key.Curve != elliptic.P384() {
			return nil, nil, fmt.Errorf("bundle: the newest trust set %s: the key of certificate %d is not an ECDSA key on P-384", set.Name, i+1)
		}
		refs = append(refs, handoff.RootRef{Subject: bytes.Clone(cert.RawSubject), Key: key})
	}
	return list, refs, nil
}
