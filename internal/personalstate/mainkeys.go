package personalstate

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/pki"
)

// The main keys of a person (record 0008, rules 19 to 23). A bundle holds the adopted key, and after a birth ceremony a
// published and a standby key on root cards. A person who had no key before has the last two alone (record 0027). All of
// them are read from the root.json files that records list and from the newest trust set. This file says facts: it plans
// nothing.

// Role is the part that a main key has.
type Role string

// The roles, in the words of the root file.
const (
	RoleAdopted   Role = "adopted"
	RolePublished Role = "published"
	RoleStandby   Role = "standby"
	// RoleFormer is a key that was published, is revoked, and was taken over by a standby. No root file says it.
	RoleFormer Role = "former"
	// RoleReplaced is a key that was published, and whose place a new pair of main keys took (record 0035). It is not
	// revoked yet: both pairs are valid until the day of the overlap. Once it is ended it is a [RoleFormer]. No root file
	// says it, and at most one key has it.
	RoleReplaced Role = "replaced"
)

// MainKey is one main key of the person.
type MainKey struct {
	Label, Fingerprint string
	Role               Role
	// VouchedBy is the label of the key that certified a born key, as its root file names it. It is "" for the adopted key
	// and for the first key of a person who had none.
	VouchedBy string
	// Replaces is the label of the key whose place this one took as the published key of a new pair (record 0035). It is ""
	// for every other key, the published key of the first birth too.
	Replaces string
	// Active is true for the published key when there is one, and else for the adopted key (rule 21).
	Active bool
	// Created is the creation time of the primary, and MadeAt the time of the ceremony that made or adopted it.
	Created, MadeAt time.Time
	// CertifiedAt is the signed creation time of the adopted key's first certification of the published key. It is zero
	// for every other key.
	CertifiedAt time.Time
	// OverlapUntil is the day the overlap ends, as the record of the newest birth of two main keys holds it. It is only of
	// the published key, and zero when the record holds no day.
	OverlapUntil time.Time
	// End is the end of the key, and HasEnd is true only when the certificate states one.
	End    time.Time
	HasEnd bool
	// Revoked is true when the certificate carries a revocation of the primary, and Reason then says why in fixed words.
	Revoked bool
	Reason  string
	// Ended is true when a completed record of revoke added that revocation: the person ended the key with ritueel.
	Ended bool
	// TookOver is true for a revoked standby that was the published key of an earlier trust set of a completed ceremony.
	TookOver bool
	// CardSerial and Row say where a born key is: its root card and the row of the slot map. They are "" and 0 for the
	// adopted key.
	CardSerial string
	Row        int64
	// UserIDs, PrimaryUserID and RetiredUserIDs are personal, as in [State].
	UserIDs        []string
	PrimaryUserID  string
	RetiredUserIDs []string
	// Subkeys are the subkeys of this key's certificate.
	Subkeys []Subkey
	// Delegations are the delegations that completed ceremonies bound under this key, as delegations/<name>.
	Delegations []string
	// Certificate is the .pgp file of the key in the newest set, and CertificateSHA256 its digest. OwnCertificate is
	// that file without the certifications of other keys; it is the same bytes when there are none.
	Certificate, OwnCertificate []byte
	CertificateSHA256           string
	// Revocations are the digests of the revocation packets by reason.
	Revocations map[string]string
}

// SeveralKeys reports whether the bundle holds more than one main key.
func (st *State) SeveralKeys() bool { return len(st.MainKeys) > 1 }

// keyOfRole returns the first main key with the role, nil when there is none.
func (st *State) keyOfRole(role Role) *MainKey {
	for i := range st.MainKeys {
		if st.MainKeys[i].Role == role {
			return &st.MainKeys[i]
		}
	}
	return nil
}

// Published returns the published key, nil when there is none.
func (st *State) Published() *MainKey { return st.keyOfRole(RolePublished) }

// Adopted returns the adopted key of a state that lists its main keys, nil for one that does not and for the bundle of a
// person who had no key before ([State.NoEarlierKey]).
func (st *State) Adopted() *MainKey { return st.keyOfRole(RoleAdopted) }

// Replaced returns the key whose place the published key takes and that is not ended yet: the adopted key, or a born key
// that a new pair replaces. It is nil when there is none. One replacement goes on at a time, so there is at most one.
func (st *State) Replaced() *MainKey {
	if a := st.Adopted(); a != nil && !a.Revoked && st.Published() != nil {
		return a
	}
	return st.keyOfRole(RoleReplaced)
}

// PublishedReplaces is the key that the published key names in replaces of the root file: the born key that the newest new
// pair replaces, whoever of that pair is published now, or else the adopted key. It is nil for a person who had no key before
// and has made no new pair, and when no key is published. The key that it returns may be ended.
func (st *State) PublishedReplaces() *MainKey {
	byLabel := func(label string) *MainKey {
		i := slices.IndexFunc(st.MainKeys, func(k MainKey) bool { return label != "" && k.Label == label })
		if i < 0 {
			return nil
		}
		return &st.MainKeys[i]
	}
	for k, n := st.Published(), 0; k != nil; k, n = byLabel(k.VouchedBy), n+1 {
		if k.Replaces != "" {
			return byLabel(k.Replaces)
		}
		if k.Role == RoleAdopted || n > len(st.MainKeys) {
			return k
		}
	}
	return nil
}

// AdoptedState is the state with the facts of the adopted key in its members, for what works with the key file: the
// key file holds the adopted key and no other. It is the state itself when the adopted key is the active one, and when
// there is none: such a bundle has no key file, and a caller that needs one asks [State.Adopted] first.
func (st *State) AdoptedState() *State {
	a := st.Adopted()
	if a == nil || a.Active {
		return st
	}
	out := *st
	out.takeKey(a)
	return &out
}

// EarlierState is the state with the facts of an earlier key that may still change its day-to-day keys in its members: the
// adopted key, or the born one that a new pair replaces. It is the state itself when the fingerprint is that of neither.
func (st *State) EarlierState(fingerprint string) *State {
	if k := st.keyOfRole(RoleReplaced); k != nil && k.Fingerprint == fingerprint {
		out := *st
		out.takeKey(k)
		return &out
	}
	if a := st.Adopted(); a != nil && a.Fingerprint == fingerprint {
		return st.AdoptedState()
	}
	return st
}

// takeKey puts the facts of the key into the members of the state that are those of one key.
func (st *State) takeKey(k *MainKey) {
	st.Label, st.Fingerprint, st.Created = k.Label, k.Fingerprint, k.Created
	st.Revoked, st.End, st.HasEnd = k.Revoked, k.End, k.HasEnd
	st.UserIDs, st.PrimaryUserID, st.RetiredUserIDs = k.UserIDs, k.PrimaryUserID, k.RetiredUserIDs
	st.Subkeys, st.Revocations = k.Subkeys, k.Revocations
	st.Certificate, st.CertificateSHA256 = k.Certificate, k.CertificateSHA256
}

// The capabilities that a new published key must have a live binding for before the adopted key retires (record 0007,
// rule 8, as it reads for a person), in the order in which they are said.
var neededCapabilities = []string{"sign", "authenticate", "encrypt"}

// OverlapMonths is the overlap of the two keys after the birth ceremony (record 0008, rule 23).
const OverlapMonths = 6

// ClockSkewTolerance is how far the clock of a machine may be behind the clock that made a key.
const ClockSkewTolerance = 24 * time.Hour

// live reports whether the key has a binding at the time now of a subkey that may do what. A primary or a subkey that
// was created after now, beyond [ClockSkewTolerance], is not live.
func (k *MainKey) live(what string, now time.Time) bool {
	latest := now.Add(ClockSkewTolerance)
	if k.Revoked || k.Created.After(latest) || (k.HasEnd && !k.End.After(now)) {
		return false
	}
	return slices.ContainsFunc(k.Subkeys, func(s Subkey) bool {
		return !s.Revoked && !s.Created.After(latest) && (!s.HasEnd || s.End.After(now)) && slices.Contains(s.Capabilities, what)
	})
}

// Due is what the published key does not have yet.
type Due struct {
	// Label is the label of the published key.
	Label string
	// Capabilities are those with no live binding under the published key, in the order sign, authenticate, encrypt.
	Capabilities []string
	// Delegations are bound under another key and not under the published one. They are listed only while sign or
	// authenticate is in Capabilities: a new key is bound under a new name, so an old name stays unbound for ever.
	// The names are only a hint, and those of signing and of authentication keys are listed together.
	Delegations []string
	// Encryption is true when the published key has no live encryption subkey: a new one is due under it, and the one
	// of the adopted key is not taken over (rule 19).
	Encryption bool
	// Standby is true when no standby stands behind the published key: a new one is due (rule 34).
	Standby bool
}

// StandbyDue reports whether a new standby is due: the published key is not revoked and every standby of it is, or there
// is none.
func (st *State) StandbyDue() bool {
	p := st.Published()
	return p != nil && !p.Revoked && st.LiveStandby() == nil
}

// LiveStandby returns the standby that stands behind the published key and is not revoked, nil when there is none. A
// standby that an earlier published key vouched for is not one: it never takes the place of this one (record 0035).
func (st *State) LiveStandby() *MainKey {
	p := st.Published()
	for i := range st.MainKeys {
		if k := &st.MainKeys[i]; p != nil && k.Role == RoleStandby && !k.Revoked && k.VouchedBy == p.Label {
			return k
		}
	}
	return nil
}

// LeftStandbys are the standby keys that are not revoked and stand behind a key that a new pair replaced, by label. They
// never become the published key, and a person may end them on any day.
func (st *State) LeftStandbys() []*MainKey {
	var out []*MainKey
	live := st.LiveStandby()
	for i := range st.MainKeys {
		if k := &st.MainKeys[i]; k.Role == RoleStandby && !k.Revoked && k != live && st.behindEarlier(k) {
			out = append(out, k)
		}
	}
	return out
}

// behindEarlier reports whether the key that vouched for k is an earlier published one.
func (st *State) behindEarlier(k *MainKey) bool {
	return slices.ContainsFunc(st.MainKeys, func(o MainKey) bool {
		return o.Label == k.VouchedBy && (o.Role == RoleFormer || o.Role == RoleReplaced)
	})
}

// LeftByPair reports whether k is a standby of a key that a new pair of main keys replaced, revoked or not. Nothing is
// missing when it is revoked: the new published key has a standby of its own (record 0035).
func (st *State) LeftByPair(k *MainKey) bool {
	return k.Role == RoleStandby && st.behindEarlier(k) &&
		slices.ContainsFunc(st.MainKeys, func(o MainKey) bool { return o.Replaces != "" && o.Replaces == k.VouchedBy })
}

// NothingMissingUnderPublished reports whether sign, authenticate and encrypt each have a live binding under the
// published key at the time now.
func (st *State) NothingMissingUnderPublished(now time.Time) bool {
	p := st.Published()
	return p != nil && len(p.missing(now)) == 0
}

// DueUnderPublished says what is due under the published key at the time now. It is nil when there is no published key,
// and when that key is revoked: nothing can be bound under it.
func (st *State) DueUnderPublished(now time.Time) *Due {
	p := st.Published()
	if p == nil || p.Revoked {
		return nil
	}
	d := &Due{Label: p.Label, Capabilities: p.missing(now), Encryption: !p.live("encrypt", now), Standby: st.StandbyDue()}
	if !slices.Contains(d.Capabilities, "sign") && !slices.Contains(d.Capabilities, "authenticate") {
		return d
	}
	for _, k := range st.MainKeys {
		for _, name := range k.Delegations {
			if !slices.Contains(p.Delegations, name) && !slices.Contains(d.Delegations, name) {
				d.Delegations = append(d.Delegations, name)
			}
		}
	}
	slices.Sort(d.Delegations)
	return d
}

// Retirement is the retirement rule of the key that the published one replaces, as a fact: of the adopted key, or of a
// born key that a new pair replaces ([State.Replaced]).
type Retirement struct {
	// Label is the label of the key that is replaced, and Under that of the published key.
	Label, Under string
	// OverlapEnds is the end of the day overlap_until of the record of the birth, or, with no such day, six calendar
	// months after the birth ceremony. Over is true from that time on. The birth is
	// taken at the later of the time that the root file states and the signed time of the certification.
	OverlapEnds time.Time
	Over        bool
	// Missing are the capabilities that have no live binding under the published key, in the order sign,
	// authenticate, encrypt. The replaced key may retire when Over is true and Missing is empty.
	Missing []string
}

// RetirementAt says the retirement rule at the time now. It is nil when there is no published key, and when no key that
// it replaces is left that is not revoked.
func (st *State) RetirementAt(now time.Time) (*Retirement, error) {
	return st.overlapAt(st.Replaced(), now)
}

// ReplacedAt reports whether the published key has taken the place of the adopted key at the time now: the overlap is
// over, and nothing is missing under the published key. It does not ask whether the adopted key is revoked.
func (st *State) ReplacedAt(now time.Time) (bool, error) {
	r, err := st.overlapAt(st.Adopted(), now)
	return r != nil && r.Over && len(r.Missing) == 0, err
}

func (st *State) overlapAt(a *MainKey, now time.Time) (*Retirement, error) {
	p := st.Published()
	if a == nil || p == nil {
		return nil, nil
	}
	if a.Role != RoleAdopted { // the birth of a new pair always records the day
		ends := p.OverlapUntil.Add(24 * time.Hour)
		return &Retirement{Label: a.Label, Under: p.Label, OverlapEnds: ends, Over: !now.Before(ends), Missing: p.missing(now)}, nil
	}
	// The overlap counts from the first birth. A standby that was born later, and took over, does not move it.
	born := p.MadeAt
	for _, k := range st.MainKeys {
		if k.Role != RoleAdopted && k.MadeAt.Before(born) {
			born = k.MadeAt
		}
	}
	if born.Equal(p.MadeAt) && p.CertifiedAt.After(born) {
		born = p.CertifiedAt
	}
	ends, err := pki.AddMonths(born, OverlapMonths)
	if err != nil {
		return nil, fmt.Errorf("personalstate: the time of the birth ceremony gives no end of the overlap: %w", err)
	}
	// The record of the birth gives the day, and the overlap ends when that day is over. A record without the day
	// leaves six calendar months.
	if !p.OverlapUntil.IsZero() {
		ends = p.OverlapUntil.Add(24 * time.Hour)
	}
	r := &Retirement{Label: a.Label, Under: p.Label, OverlapEnds: ends, Over: !now.Before(ends)}
	r.Missing = p.missing(now)
	return r, nil
}

// missing are the needed capabilities with no live binding under the key at the time now.
func (k *MainKey) missing(now time.Time) []string {
	var out []string
	for _, c := range neededCapabilities {
		if !k.live(c, now) {
			out = append(out, c)
		}
	}
	return out
}

// onlyRevokes holds the set of a revocation to the set before it: no certificate of it has a key that the one before
// did not have. A new subkey in such a set would be bound by no record.
func onlyRevokes(before, now *personalset.Several) error {
	const words = "a record says that it only revokes subkeys, and a certificate of its trust set holds a subkey that the set before it does not hold"
	if before == nil {
		return fault(StageFiles, nil, "a record revokes subkeys, and no trust set with several keys stands before it")
	}
	for _, fp := range slices.Sorted(maps.Keys(now.Certificates)) {
		was, err := openpgp.KeyMaterials(before.Certificates[fp])
		if err != nil {
			return fault(StageFiles, err, words)
		}
		is, err := openpgp.KeyMaterials(now.Certificates[fp])
		if err != nil {
			return fault(StageFiles, err, words)
		}
		if slices.ContainsFunc(is, func(k string) bool { return !slices.Contains(was, k) }) {
			return fault(StageFiles, nil, words)
		}
	}
	return nil
}

// onlyAdds holds the set of a record with add-subkey to the set before it: it has as many new keys as the record names,
// all in the certificate of one main key. Which keys they are is what the history holds to the plan.
func onlyAdds(before, now *personalset.Several, rec *files.Record) error {
	const words = "the trust set of a record that adds subkeys does not hold as many new subkeys of one main key as the record says"
	if before == nil {
		return fault(StageFiles, nil, "a record adds subkeys, and no trust set with several keys stands before it")
	}
	changes, err := rec.Changes()
	if err != nil {
		return fault(StageFiles, err, words)
	}
	var added []int // for each certificate with a new key, how many
	for _, fp := range slices.Sorted(maps.Keys(now.Certificates)) {
		was, err := openpgp.KeyMaterials(before.Certificates[fp])
		if err != nil {
			return fault(StageFiles, err, words)
		}
		is, err := openpgp.KeyMaterials(now.Certificates[fp])
		if err != nil {
			return fault(StageFiles, err, words)
		}
		is = slices.DeleteFunc(is, func(k string) bool { return slices.Contains(was, k) })
		if len(is) > 0 {
			added = append(added, len(is))
		}
	}
	if len(added) != 1 || added[0] != addedSubkeys(changes) {
		return fault(StageFiles, nil, words)
	}
	return nil
}

// severalRecord reports whether a record lists the files of a set with several keys: its vouch files.
func severalRecord(rec *files.Record) bool {
	return slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool {
		parts := strings.Split(a.Path, "/")
		return len(parts) == 4 && parts[0] == "trust" && parts[2] == personalset.VouchesDir
	})
}

// birthRecord reports whether a completed record lists the files of a birth: a set with several keys and the root.json of
// main keys. When applied holds the two changes of a birth, those root.json files are of exactly its two keys.
func birthRecord(rec *files.Record) bool {
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted || !severalRecord(rec) {
		return false
	}
	var listed []string
	for _, a := range rec.Artifacts {
		if label, ok := rootLabel(a.Path); ok {
			listed = append(listed, label)
		}
	}
	slices.Sort(listed)
	born, worded := files.MainKeyLabels(rec.Applied)
	return len(listed) > 0 && (!worded || slices.Equal(listed, slices.Sorted(slices.Values(born))))
}

// rootLabel is the label of a path roots/<label>/root.json.
func rootLabel(p string) (string, bool) {
	rest, ok1 := strings.CutPrefix(p, "roots/")
	label, ok2 := strings.CutSuffix(rest, "/"+files.RootJSONFile)
	return label, ok1 && ok2 && len(label) == 1 && label[0] >= 'A' && label[0] <= 'Z'
}

// mainWalk gathers the main keys of the records and the newest set with several keys.
type mainWalk struct {
	roots map[string]*files.RootJSON // by label
	// listed are the files under roots/ that records list.
	listed map[string]bool
	// revocations are, by label, those that the first record to list the root file of a key lists.
	revocations map[string]map[string]string
	// overlap is the member overlap_until of the record of the newest birth of two main keys that has one.
	overlap string
	judged  *personalset.Several
	// read are the files of the judged set, by their paths inside it, as they were judged.
	read map[string][]byte
	// bound are the delegations bound under each key, by its fingerprint.
	bound map[string][]string
	// published are the fingerprints of the keys that were published in a set of a completed ceremony.
	published map[string]bool
}

func newMainWalk() *mainWalk {
	return &mainWalk{roots: map[string]*files.RootJSON{}, listed: map[string]bool{}, revocations: map[string]map[string]string{}, bound: map[string][]string{}, published: map[string]bool{}}
}

// bind notes the delegations of a record of an addition of subkeys under the key with the fingerprint under: the
// adopted key for a set of one key, and for a set with several the key that was published in that set, the only one
// that binds then (rule 21).
func (w *mainWalk) bind(rec *files.Record, under string) error {
	changes, err := rec.Changes()
	if err != nil {
		return fault(StageFiles, err, "a record of the chain cannot be read")
	}
	for _, c := range changes {
		w.bound[under] = append(w.bound[under], c.Object)
	}
	return nil
}

// rootFiles reads the root.json files that a record lists, held to their digests.
func (w *mainWalk) rootFiles(fsys fsx.FS, rec *files.Record) error {
	const words = "the root file of a main key is not the one that a record lists"
	// the birth of a new pair starts an overlap of its own
	if w.overlap == "" || rec.BearsNewPair() {
		w.overlap = rec.OverlapUntil
	}
	for _, a := range rec.Artifacts {
		if strings.HasPrefix(a.Path, "roots/") {
			w.listed[a.Path] = true
		}
		label, ok := rootLabel(a.Path)
		if !ok {
			continue
		}
		b, err := fsx.ReadFile(fsys, a.Path)
		if err != nil {
			return fileFault("the root file of a main key", err)
		}
		if files.Digest(b) != a.SHA256 {
			return fault(StageFiles, nil, "%s", words)
		}
		r, err := files.ReadRootJSON(b)
		if err != nil {
			return fault(StageFiles, err, "the root file of a main key is not of the form that ritueel writes")
		}
		if r.Label != label || (!r.Adopted && !r.Born()) || files.CheckBornArtifacts(r, rec.Artifacts) != nil {
			return fault(StageFiles, nil, "%s", words)
		}
		w.roots[label] = r
		if _, ok := w.revocations[label]; !ok {
			of := map[string]string{}
			for _, e := range rec.Revocations {
				if e.Label == label && e.Reason != files.ReasonRootRemoval {
					of[e.Reason] = e.SHA256
				}
			}
			w.revocations[label] = of
		}
	}
	return nil
}

func (w *mainWalk) keys() []personalset.MainKey {
	var out []personalset.MainKey
	for _, label := range slices.Sorted(maps.Keys(w.roots)) {
		r := w.roots[label]
		k := personalset.MainKey{Label: r.Label, Fingerprint: r.OpenPGPFingerprint, Adopted: r.Adopted, First: r.NoEarlierKey, ForSoftware: r.ForSoftware, VouchedBy: r.VouchedBy}
		if r.Vouches != nil {
			k.VouchSHA256 = r.Vouches.OpenPGPSHA256
		}
		out = append(out, k)
	}
	return out
}

// set judges the set with several keys that a record lists, and returns it with its folder, the digest of the adopted
// key's certificate and that certificate. With no adopted key, adopted is "" and they are of the key that is published
// in the set.
func (w *mainWalk) set(fsys fsx.FS, rec *files.Record, sequence int64, adopted string) (dir, digest string, cert []byte, err error) {
	const shape = "a record does not list the files of one trust set with several keys"
	listed := map[string]string{}
	for _, a := range rec.Artifacts {
		rest, ok := strings.CutPrefix(a.Path, "trust/")
		if !ok {
			continue
		}
		name, file, ok := strings.Cut(rest, "/")
		if !ok || (dir != "" && dir != "trust/"+name) {
			return "", "", nil, fault(StageFiles, nil, "%s", shape)
		}
		dir, listed[file] = "trust/"+name, a.SHA256
	}
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		return "", "", nil, fileFault("the folder of the trust set", err)
	}
	vouches, err := fsx.ReadDir(fsys, path.Join(dir, personalset.VouchesDir))
	if err != nil {
		return "", "", nil, fileFault("the folder of the vouch files", err)
	}
	w.read = map[string][]byte{}
	read := func(name string) ([]byte, error) {
		b, err := fsx.ReadFile(fsys, dir+"/"+name)
		w.read[name] = b
		return b, err
	}
	judged, err := personalset.JudgeSeveral(dir, ents, vouches, read, sequence, listed, w.keys())
	if err != nil {
		var pe *personalset.Error
		if errors.As(err, &pe) {
			return "", "", nil, fault(StageFiles, err, "the personal trust set is not whole: %s", pe.Reason)
		}
		return "", "", nil, err
	}
	w.judged = judged
	w.published[judged.Published] = true
	if adopted == "" {
		adopted = judged.Published
	}
	cert = judged.Certificates[adopted]
	return dir, listed[adopted+personalset.CertificateExt], cert, nil
}

// mainKeys lists the keys of the newest set with several keys, and puts the active one into the members of the state.
func (st *State) mainKeys(fsys fsx.FS, w *mainWalk) error {
	marked := "the adopted key"
	if st.NoEarlierKey {
		first, made, err := w.firstKey()
		if err != nil {
			return err
		}
		st.Test, st.AdoptedAt, marked = first.Test, made, "the first main key"
	}
	for _, label := range slices.Sorted(maps.Keys(w.roots)) {
		r := w.roots[label]
		if r.ForSoftware != st.ForSoftware {
			return fault(StageFiles, nil, "a root file of a main key and the record of the first birth say different things about whether the key is for software")
		}
		full := w.judged.Certificates[r.OpenPGPFingerprint]
		if full == nil {
			return fault(StageFiles, nil, "the newest trust set does not hold a main key of the bundle")
		}
		role := RoleStandby
		switch {
		case r.Adopted:
			role = RoleAdopted
		case r.OpenPGPFingerprint == w.judged.Published:
			role = RolePublished
		case slices.Contains(w.judged.Former, r.OpenPGPFingerprint):
			role = RoleFormer
		}
		k, err := readMainKey(full, role)
		if err != nil {
			return err
		}
		if k.Fingerprint != r.OpenPGPFingerprint {
			return fault(StageFiles, nil, "the certificate of a main key is not of the key that its root file names")
		}
		if role == RoleFormer && !k.Revoked {
			k.Role = RoleReplaced
		}
		made, err := time.Parse(time.RFC3339, r.CreatedAt)
		if err != nil {
			return fault(StageFiles, err, "the root file has a time of making that cannot be read")
		}
		if !r.Adopted {
			// the adopted key's root file is held to the adoption in readFiles
			created, err := time.Parse(time.RFC3339, r.OpenPGPCreated)
			switch {
			case r.Test != st.Test:
				return fault(StageFiles, nil, "the root file of a born key does not have the test mark of %s", marked)
			case err != nil || !created.Equal(k.Created):
				return fault(StageFiles, err, "the root file of a born key states another creation time than its certificate")
			case !maps.Equal(r.Revocations, w.revocations[label]):
				return fault(StageFiles, nil, "the root file of a born key lists other revocations than the record of its birth does")
			}
		}
		if role == RolePublished && w.overlap != "" {
			if k.OverlapUntil, err = time.Parse(time.DateOnly, w.overlap); err != nil {
				return fault(StageFiles, err, "the record of the birth has a day of the overlap that cannot be read")
			}
		}
		k.Label, k.VouchedBy, k.MadeAt, k.Revocations = label, r.VouchedBy, made.UTC(), r.Revocations
		k.Delegations, k.Ended = w.bound[k.Fingerprint], st.Facts.ended(k.Fingerprint)
		k.TookOver = role == RoleStandby && k.Revoked && w.published[k.Fingerprint]
		if r.StoreRef != nil {
			k.CardSerial, k.Row = r.StoreRef.Serial, r.StoreRef.Row
		}
		st.MainKeys = append(st.MainKeys, *k)
	}
	for i := range st.MainKeys {
		// the birth of a new pair is the one ceremony in which the key that is replaced certifies the standby of its follower
		k := &st.MainKeys[i]
		for _, s := range st.MainKeys {
			if old := w.roots[k.VouchedBy]; old != nil && !old.Adopted && s.VouchedBy == k.Label {
				if _, pair := w.judged.Vouches[personalset.VouchName(s.Label, old.Label)]; pair {
					k.Replaces = old.Label
				}
			}
		}
	}
	active, adopted := st.Published(), st.Adopted()
	switch {
	case st.NoEarlierKey && (active == nil || adopted != nil):
		return fault(StageFiles, nil, "the main keys of a bundle that started with no earlier key are not a published key and its standby keys")
	case !st.NoEarlierKey && (active == nil || adopted == nil):
		return fault(StageFiles, nil, "the main keys of the bundle are not an adopted and a published key")
	}
	active.Active = true
	var err error
	if adopted != nil {
		if active.CertifiedAt, err = w.certifiedAt(adopted, active); err != nil {
			return err
		}
	}
	st.takeKey(active)
	if st.OldCards, err = st.oldCards(fsys, active); err != nil {
		return err
	}
	if st.LostCards, err = st.lostCards(fsys); err != nil {
		return err
	}
	listed := st.Facts.listedWithClosed(w.listed)
	for _, p := range st.open {
		listed[p] = true
	}
	return noUnlistedKeyFiles(fsys, listed)
}

// firstKey is the root file of the one key that says that the person had no key before it.
func (w *mainWalk) firstKey() (*files.RootJSON, time.Time, error) {
	var first *files.RootJSON
	for _, r := range w.roots {
		switch {
		case !r.NoEarlierKey:
		case first != nil:
			return nil, time.Time{}, fault(StageFiles, nil, "two root files say that the person had no key before")
		default:
			first = r
		}
	}
	if first == nil {
		return nil, time.Time{}, fault(StageFiles, nil, "a record says that the person had no key before, and no root file says so")
	}
	made, err := time.Parse(time.RFC3339, first.CreatedAt)
	if err != nil {
		return nil, time.Time{}, fault(StageFiles, err, "the root file has a time of making that cannot be read")
	}
	return first, made.UTC(), nil
}

// listedWithClosed adds to listed the files that the closing records of stopped births list.
func (f *Facts) listedWithClosed(listed map[string]bool) map[string]bool {
	for _, p := range f.ClosedFiles {
		listed[p] = true
	}
	return listed
}

// certifiedAt is the signed creation time of the first certification in the vouch file of the published key by the
// adopted key.
func (w *mainWalk) certifiedAt(adopted, published *MainKey) (time.Time, error) {
	const words = "the adopted key's certification of the published key cannot be read"
	var keys [2]*openpgp.ForeignKey
	for i, own := range [][]byte{adopted.OwnCertificate, published.OwnCertificate} {
		held, err := openpgp.ParseHeldDigest(files.Digest(own))
		if err == nil {
			keys[i], err = openpgp.ReadForeignCertificate(own, held)
		}
		if err != nil {
			return time.Time{}, fault(StageFiles, err, words)
		}
	}
	// A standby that was born after the adopted key was revoked has no certification of it.
	if _, ok := w.judged.Vouches[personalset.VouchName(published.Label, adopted.Label)]; !ok && adopted.Revoked {
		return time.Time{}, nil
	}
	name := personalset.VouchesDir + "/" + personalset.VouchName(published.Label, adopted.Label)
	certs, err := openpgp.ReadStoredCertificationFile(w.read[name], keys[0], keys[1])
	if err != nil || len(certs) == 0 {
		return time.Time{}, fault(StageFiles, err, words)
	}
	first := certs[0].Created()
	for _, c := range certs[1:] {
		if c.Created().Before(first) {
			first = c.Created()
		}
	}
	return first.UTC(), nil
}

// readMainKey takes the facts of one main key from its certificate, which may hold certifications of other keys.
func readMainKey(full []byte, role Role) (*MainKey, error) {
	const words = "the certificate of a main key is not of the form that ritueel writes"
	own := full
	if role != RoleAdopted {
		var err error
		if own, _, err = openpgp.SplitCertifications(full); err != nil {
			return nil, fault(StageFiles, err, words)
		}
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(own))
	if err != nil {
		return nil, fault(StageFiles, err, words)
	}
	key, err := openpgp.ReadForeignCertificate(own, held)
	if err != nil {
		return nil, fault(StageFiles, err, words)
	}
	var facts State
	if err := facts.takeFacts(key, full, files.Digest(full)); err != nil {
		return nil, err
	}
	k := &MainKey{
		Fingerprint: key.Primary.Fingerprint, Role: role, Created: key.Primary.Created.UTC(),
		End: facts.End, HasEnd: facts.HasEnd, Revoked: facts.Revoked,
		UserIDs: facts.UserIDs, PrimaryUserID: facts.PrimaryUserID, RetiredUserIDs: facts.RetiredUserIDs, Subkeys: facts.Subkeys,
		Certificate: facts.Certificate, CertificateSHA256: facts.CertificateSHA256, OwnCertificate: own,
	}
	if k.Revoked {
		k.Reason = revocationWords(key.KeySignatures)
	}
	return k, nil
}

// revocationWords says why a primary is revoked: compromise before any other reason.
func revocationWords(sigs []openpgp.ForeignSignature) string {
	out := ""
	for _, s := range sigs {
		// 0x20 is a key revocation (RFC 9580, section 5.2.1)
		if s.Type != 0x20 || !s.Status.Counts() {
			continue
		}
		word := "another reason"
		switch {
		case !s.HasReason || s.Reason == openpgp.NoReason.Code:
			word = "no reason given"
		case s.Reason == openpgp.Compromised.Code:
			return openpgp.Compromised.Text
		case s.Reason == openpgp.Superseded.Code:
			word = openpgp.Superseded.Text
		case s.Reason == openpgp.Retired.Code:
			word = openpgp.Retired.Text
		}
		if out == "" {
			out = word
		}
	}
	return out
}

// noUnlistedKeyFiles is [noUnlistedRoots] for a bundle with several main keys: every file under roots/ is one that a
// record lists.
func noUnlistedKeyFiles(fsys fsx.FS, listed map[string]bool) error {
	const words = "a file stands under roots/ that no ceremony record lists"
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		ents, err := listPlain(fsys, dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			p := dir + "/" + e.Name()
			switch {
			case e.IsDir() && depth < 2:
				if err := walk(p, depth+1); err != nil {
					return err
				}
			case !e.Type().IsRegular() || !listed[p]:
				return fault(StageFiles, nil, "%s", words)
			}
		}
		return nil
	}
	return walk("roots", 0)
}
