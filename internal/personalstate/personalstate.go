// Package personalstate reads the state of the adopted key of a personal bundle, from the bundle alone: no key
// directory, no key and no passphrase. It is the one reader that the commands which ask "what does this bundle say
// about the key" share (the restore check; later status, publish and a later apply), so that none of them reads the
// history, the root.json and the certificate in a way of its own.
//
// [Read] judges the history (it must be clean), finds the record of the adoption, reads the root.json that the record lists with
// the typed reader and holds it to the record, and then the personal trust sets: the one of the adoption and one for each change of the key (its
// user IDs or its subkeys) that follows it, each held to the digest that the RECORD lists for its certificate (never the digest of the file itself) and judged whole with package
// personalset. The key's user IDs, end and revocation state are those of the NEWEST set; the label, fingerprint, creation time, time of the adoption and
// revocations are the adoption's. The continuity of the sets is the business of the history check, which is clean when this reads. It writes nothing, and
// reads no clock.
package personalstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// State is what a bundle says of its adopted key. A State that [Read] returns with an error holds what was settled before
// the fault: see [Stage].
type State struct {
	// Records is the number of ceremony records, and Last the digest of the newest one: the end of the hash chain.
	Records int
	Last    string
	// AttemptOpen is true when a ceremony folder holds an attempt that no record and no closing record settles, and
	// Unfinished names those folders.
	AttemptOpen bool
	Unfinished  []string

	// CompletedApplies is how many records of the chain are of a completed apply, adoptions or not: a personal bundle with none has no
	// ceremony behind it, and one with some and no adoption holds a ceremony of another kind. A revoke is not counted.
	CompletedApplies int
	// Closed are the attempts that a closing record settled, in the order of the chain: the ceremony and the reason the person gave. Both are
	// bytes of the bundle, shown only escaped.
	Closed []ClosedAttempt
	// Chain are the digests of every ceremony record of the history, oldest first: a clean history has them all on one chain, so a
	// digest that is in Chain is the digest of a record of this bundle.
	Chain []string
	// NoEarlierKey is true for the bundle of a person who had no key before (record 0027): the record of the birth of its first two main keys
	// says so. No key is adopted, [State.Adopted] is nil, and that birth stands in the place of the adoption in AdoptedAt, Adoption and Sets.
	NoEarlierKey bool
	// ForSoftware is true for the bundle of a key for software, as the record of the birth of its two main keys says. It is only true with
	// NoEarlierKey.
	ForSoftware bool
	// AdoptedAt is when the adopted key was taken in: the time of the ceremony, as root.json holds it.
	AdoptedAt time.Time
	// Adoption is the folder of the newest completed record of an adoption, and AdoptionSHA256 its digest.
	Adoption       string
	AdoptionSHA256 string
	// Label is the label of the key, one upper-case letter.
	Label string
	// Fingerprint is the version 4 fingerprint of the primary, 40 lower-case hexadecimal digits, and Created its creation
	// time.
	Fingerprint string
	Created     time.Time
	// Test is true for a test key: the record of the adoption and the root.json hold the mark (record 0005, rule 26).
	Test bool
	// Revoked is true when the certificate carries a revocation of the primary.
	Revoked bool
	// End is the end of the key, and HasEnd is true only when the certificate states one; without it End is the zero time.
	End    time.Time
	HasEnd bool
	// UserIDs are the live user IDs of the certificate, in the order of the certificate. They are personal: a command shows
	// them to the person and never puts one in a log or a result.
	UserIDs []string
	// PrimaryUserID is the live user ID that is THE primary one, by the one rule of the certificate (among the live user IDs whose newest
	// self-signature carries the primary flag, the newest; a tie by the smaller text), and "" when no live user ID carries the flag. RetiredUserIDs
	// are the user IDs that the certificate holds revoked, in its order. Both are personal, as UserIDs is, and come only from the verified
	// certificate.
	PrimaryUserID  string
	RetiredUserIDs []string
	// Subkeys are the subkeys of the certificate, in its order: those that the key had when it was adopted, and those that a later ceremony bound.
	Subkeys []Subkey
	// CertificateSHA256 is the digest of the NEWEST certificate, the one that the newest completed record lists and that was verified: 64
	// lower-case hexadecimal digits.
	CertificateSHA256 string
	// Revocations are the digests of the revocation packets by reason, as root.json holds them and the record lists them.
	Revocations map[string]string
	// SetDir is the folder of the NEWEST personal trust set, trust/<n>-<8 characters>, and Certificate the bytes of its .pgp file, which have the
	// digest that the record lists. The user IDs, the end and the revocation state above are those of that certificate.
	SetDir      string
	Certificate []byte
	// Sets are the personal trust sets of the bundle in the order of the records that list them: the one of the adoption, then one for each change
	// of the user IDs. The last is the newest, the one that SetDir and Certificate are. Changes is how many changes there are, one less than the sets.
	Sets    []Set
	Changes int
	// MainKeys are the main keys of the person, by label. With one key it is the adopted key. With several (record
	// 0008, rule 19) the members above that are those of one key are those of the ACTIVE key: see [MainKey] and
	// [State.AdoptedState]. Test and AdoptedAt are always those of the adoption.
	MainKeys []MainKey
	// OldCards are the serials, with no leading zero, of the cards that a ceremony bound a subkey for, or
	// loaded an encryption key of, under a main key that is not the published one. A stopped ceremony counts. It is nil
	// without a published key.
	OldCards []string
	// LostCards are the serials, with no leading zero, of the cards for which a subkey was bound that is revoked now: a
	// card that was revoked, lost or not. It is nil without several main keys.
	LostCards []string

	// HistoryNotices is the number of notices that check history gives for this history: findings that do not fail it (a stray file or folder in
	// history/, a leftover temporary name). It is set once the history was judged clean.
	HistoryNotices int
	// Facts are what the history says of the ceremonies of the bundle: see [Facts]. It is set once the history was judged clean and its
	// records were read.
	Facts *Facts
	// filesStand is true when no adoption stands in the history and a file stands under roots/ or trust/ that no record lists.
	filesStand bool

	// judged is true once the history was judged clean.
	judged bool
	// open are the files under roots/ that an attempt which nothing settles writes: see [ReadWhileOpen].
	open []string
}

// Set is a personal trust set that a completed record lists.
type Set struct {
	// Dir is the folder of the set, trust/<n>-<8 characters>, and Sequence its trust sequence.
	Dir      string
	Sequence int64
	// CertificateSHA256 is the digest that the record lists for the certificate of the set.
	CertificateSHA256 string
	// Folder is the ceremony folder of the record that lists the set, and Kind says whether it is the adoption or a change.
	Folder string
	Kind   Kind
	// Standby is true for the birth of one new standby key.
	Standby bool
}

// Words names the ceremony of the set in fixed words that a person reads.
func (s Set) Words() string {
	if s.Standby && s.Kind == KindBirth {
		return "the birth of a new standby main key"
	}
	return s.Kind.Words()
}

// ClosedAttempt is an attempt that a closing record settled.
type ClosedAttempt struct {
	Ceremony string
	Reason   string
	// Set is the folder name of the trust set of the stopped run that the closing record lists, "trust/" not included, and "" when it lists none: a CLOSED SET,
	// which stands in the bundle and is not in use. SetNumber is the number in its name.
	Set       string
	SetNumber int64
	// BeforeAdoption says that the attempt was closed before the key was adopted. It made no subkey, and its set may be of another key.
	BeforeAdoption bool
	// Birth says that the attempt was a birth of main keys. Its set, if it left one, may be a part of a set of several
	// keys: [State.ClosedCertificate] does not read it.
	Birth bool
	// Settled says of a birth that a later completed birth was read, and that no slot in [Facts.HalfBorn] then named
	// this one. It does not say that each of its slots was used again. A later closed birth that made or deleted a key in
	// the same slot takes the entry. The slot stays listed under the later one, and the earlier one can be settled.
	Settled bool
	// certificate is the digest that the closing record lists for the certificate of that set.
	certificate string
	// files are the files of trust sets that the closing record lists.
	files []files.FileRef
}

// ClosedCertificate reads the certificate of the closed set of an attempt, which has a Set, of the main key that was
// active in it. A set of one key is of the adopted key, whatever key is active today, and is read as the sets of the
// completed records are read: the set is whole, and its certificate is the file that the closing record lists. A set
// with several keys gives the certificate of the key that was published when the set was written, held to the listed
// digest: the one whose certificate the name of the folder is of. The set stays no trust: a
// run that wrote it made its signatures, and no more follows from it.
func (st *State) ClosedCertificate(fsys fsx.FS, c ClosedAttempt) ([]byte, error) {
	const wrong = "the certificate of the closed set is not of the adopted key"
	if p := st.publishedIn(c); p != nil && !c.Birth && slices.ContainsFunc(c.files, isVouchFile) {
		file := "trust/" + c.Set + "/" + p.Fingerprint + personalset.CertificateExt
		i := slices.IndexFunc(c.files, func(f files.FileRef) bool { return f.Path == file })
		if i < 0 {
			return nil, fault(StageFiles, nil, "the closed set holds no certificate of the published key")
		}
		cert, err := fsx.ReadFile(fsys, file)
		if err != nil {
			return nil, fileFault("the certificate of the closed set", err)
		}
		if files.Digest(cert) != c.files[i].SHA256 {
			return nil, fault(StageFiles, nil, "the certificate is not the file that the record lists")
		}
		k, err := readMainKey(cert, RolePublished)
		if err != nil {
			return nil, err
		}
		if k.Fingerprint != p.Fingerprint {
			return nil, fault(StageFiles, nil, "the certificate of the closed set is not of the published key")
		}
		return cert, nil
	}
	cert, _, err := st.AdoptedState().readSet(fsys, Set{Dir: "trust/" + c.Set, Sequence: c.SetNumber, CertificateSHA256: c.certificate}, wrong)
	return cert, err
}

// publishedIn is the key that was published when the closed set was written: the born key whose certificate the name of
// the folder is of, and else the published key. That born key may be a former one, or a standby that was revoked after it
// had taken over.
func (st *State) publishedIn(c ClosedAttempt) *MainKey {
	for i := range st.MainKeys {
		k := &st.MainKeys[i]
		if k.Role == RoleAdopted {
			continue
		}
		file := "trust/" + c.Set + "/" + k.Fingerprint + personalset.CertificateExt
		if slices.ContainsFunc(c.files, func(f files.FileRef) bool {
			return f.Path == file && c.Set == personalset.SetName(c.SetNumber, f.SHA256)
		}) {
			return k
		}
	}
	return st.Published()
}

// isVouchFile reports whether the file is a vouch file of a trust set.
func isVouchFile(f files.FileRef) bool {
	parts := strings.Split(f.Path, "/")
	return len(parts) == 4 && parts[2] == personalset.VouchesDir
}

// Unverified is what [Read] had settled when it stopped, for a command that tells the person why. The history facts are of a
// history that was judged clean, but nothing here was held to the files of the adopted key: Label and Fingerprint are what the
// newest record of the adoption says and are not checked against root.json or the certificate, and a command shows them as
// the record's claim and never as the key of the bundle. It is empty for a fault that came before the history was read.
type Unverified struct {
	// Records is the number of ceremony records, and Last the digest of the newest one.
	Records int
	Last    string
	// AttemptOpen and Unfinished are as in [State], and CompletedApplies too.
	AttemptOpen      bool
	Unfinished       []string
	CompletedApplies int
	Closed           []ClosedAttempt
	// Label and Fingerprint are the claim of the record of the adoption, "" before that record was found.
	Label, Fingerprint string
	// HistoryNotices is as in [State], and is 0 before the history was judged clean.
	HistoryNotices int
	// FilesStand is true for a bundle whose history holds no completed apply and no open attempt, and in which a file stands under roots/ or
	// trust/ that no record lists. It is set only for the stage [StageApplicable] with [ErrNoAdoption].
	FilesStand bool
}

// Stage says where [Read] stopped.
type Stage uint8

// The stages of [Read], in the order of its steps.
const (
	// StageHistory: the history is not clean, or its order cannot be settled. Unverified holds only the open attempts, which the walk
	// finds whether the report is clean or not.
	StageHistory Stage = iota + 1
	// StageApplicable: the bundle is not personal, or has no completed adoption. Unverified holds the history facts.
	StageApplicable
	// StageFiles: root.json or the personal trust set is not what the record lists. Unverified holds the history facts and
	// the claim of the record of the adoption.
	StageFiles
)

// The kinds of a bundle that the state does not apply to. Each is the cause of an [*Error] of the stage
// [StageApplicable].
var (
	// ErrNotPersonal marks a bundle that is not a personal bundle: it has a root list.
	ErrNotPersonal = errors.New("this is not a personal bundle")
	// ErrNoAdoption marks a personal bundle in which no ceremony record of a completed adoption stands.
	ErrNoAdoption = errors.New("this personal bundle has no completed adoption of a key")
	// ErrNotJudged marks a personal bundle that holds a ceremony record that this version does not judge: a completed ceremony of another kind, a second
	// adoption, or a change of the key with no adoption before it. The key that such a bundle shows is not the key that its records leave, so no
	// verified state of the key is returned.
	ErrNotJudged = errors.New("a ceremony record stands that this version does not judge")
)

// Error is a bundle whose state cannot be read. Reason is in plain words.
type Error struct {
	Stage  Stage
	Reason string
	// Report is the report of the history, for the stage [StageHistory] when a finding fails it; nil otherwise.
	Report *history.Report
	// Unverified is what was settled before the fault, and is not a verified state: see [Unverified].
	Unverified Unverified
	// ReadFault is true for a read that failed after the history was judged clean (a file that cannot be read, a fault of the
	// disk): the stage is [StageFiles], the reason is fixed words, and the cause is reachable with errors.Unwrap. It is a fault of the
	// run and not a finding of the bundle: a command that must end with a failure for a fault of the run says so, and one that shows
	// what it knows (status) shows it as a state that could not be verified.
	ReadFault bool
	err       error
}

// Error returns the reason.
func (e *Error) Error() string { return e.Reason }

// Unwrap returns the cause: [ErrNotPersonal] or [ErrNoAdoption] for the stage [StageApplicable].
func (e *Error) Unwrap() error { return e.err }

func fault(stage Stage, cause error, format string, args ...any) *Error {
	return &Error{Stage: stage, Reason: fmt.Sprintf(format, args...), err: cause}
}

// Read reads the state of the adopted key of the bundle that fsys reads: the history is inspected once, and [ReadFrom] does the rest. It
// returns a State or an error, never both: on any error the State is nil. An error that is an [*Error] is a bundle that does not say what a
// state needs, with its stage and, in Unverified, what was settled; any other error is a fault of the run (a read that failed, a limit, the
// context).
func Read(ctx context.Context, fsys fsx.FS) (*State, error) {
	in, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	st, err := ReadFrom(fsys, in)
	var e *Error
	if errors.As(err, &e) && e.ReadFault && ctx.Err() != nil {
		// a read that failed while the context ended is a failure of the run, whatever it left known: nothing is judged from it
		return nil, e.Unwrap()
	}
	return st, err
}

// ReadFrom is [Read] for a history that was inspected already: it makes no second walk of the history. The inspection must be the one of fsys
// and is read, not changed. A read that failed after the history was judged clean is an [*Error] with ReadFault, unless the error says that the
// context was cancelled or timed out: that is a failure of the run, and no [*Error]. ([Read] also takes a read that fails while its context has ended
// for a failure of the run.)
func ReadFrom(fsys fsx.FS, in *history.Inspection) (*State, error) {
	st := &State{}
	err := st.read(fsys, in, nil)
	return st.result(err)
}

// ReadFromFacts is [ReadFrom] for a caller that has the [Facts] of the same inspection already: the records of the chain are not read again.
func ReadFromFacts(fsys fsx.FS, in *history.Inspection, facts *Facts) (*State, error) {
	st := &State{}
	err := st.read(fsys, in, facts)
	return st.result(err)
}

// result turns what read left into the return of the readers: the state, or the error with what was settled before it.
func (st *State) result(err error) (*State, error) {
	if err == nil {
		return st, nil
	}
	var e *Error
	if !errors.As(err, &e) && st.judged && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		// the history was judged clean, and a read after it failed: what is known stays known
		e = &Error{Stage: StageFiles, Reason: "the files of the adopted key could not be read", ReadFault: true, err: err}
		err = e
	}
	if e != nil {
		e.Unverified = Unverified{Records: st.Records, Last: st.Last, AttemptOpen: st.AttemptOpen, Unfinished: st.Unfinished, CompletedApplies: st.CompletedApplies, Closed: st.Closed, Label: st.Label, Fingerprint: st.Fingerprint, FilesStand: st.filesStand, HistoryNotices: st.HistoryNotices}
	}
	return nil, err
}

// read fills the state step by step and stops at the first fault, leaving the members that were settled.
func (st *State) read(fsys fsx.FS, in *history.Inspection, facts *Facts) error {
	if in == nil || in.Report == nil {
		return errors.New("personalstate: there is no inspection of the history")
	}
	st.Unfinished, st.AttemptOpen = in.Unfinished, len(in.Unfinished) > 0
	if !in.Report.Clean() {
		e := fault(StageHistory, nil, "the history is not clean: %d findings fail it", len(in.Report.Failing()))
		e.Report = in.Report
		return e
	}
	if in.State == nil {
		return fault(StageHistory, in.OrderErr, "the order of the records and of the trust sets cannot be settled")
	}
	hs := in.State
	st.judged = true
	st.HistoryNotices = len(in.Report.Notices())
	st.Records, st.Last = hs.Records, hs.End
	st.Unfinished = hs.Unfinished
	st.AttemptOpen = len(hs.Unfinished) > 0
	if facts == nil {
		var err error
		if facts, err = ReadFacts(fsys, hs); err != nil {
			if errors.Is(err, ErrTooManyApplies) {
				// a history that is over what this version reads is its own case, and no fault of a read: nothing is damaged
				return fault(StageApplicable, ErrTooManyApplies, "%s", HistoryTooLongWords)
			}
			return err
		}
	}
	st.Facts = facts
	st.Chain, st.Closed, st.CompletedApplies = facts.Chain, facts.Closed, facts.CompletedApplies
	if len(hs.Lists) > 0 {
		return fault(StageApplicable, ErrNotPersonal, "%s: it holds a root list, and only a personal bundle holds an adopted key", ErrNotPersonal)
	}
	if facts.NotJudged() {
		return fault(StageApplicable, ErrNotJudged, "%s", ErrNotJudged)
	}
	if i := slices.IndexFunc(facts.completed, func(c completedRecord) bool { return c.rec.NoEarlierKey }); i >= 0 {
		info := facts.completed[i].info
		st.NoEarlierKey, st.Adoption, st.AdoptionSHA256 = true, info.Folder, info.SHA256
		st.ForSoftware = facts.completed[i].rec.ForSoftware
		return st.readChanges(fsys, i, nil, nil, newMainWalk())
	}
	rec, info, err := facts.adoptionRecord()
	if err != nil {
		return err
	}
	if rec == nil {
		if ph := facts.Phase(); ph == PhaseFirst || ph == PhaseClosedOnly {
			path, err := facts.UnlistedFile(fsys)
			if err != nil {
				return err
			}
			st.filesStand = path != ""
		}
		return fault(StageApplicable, ErrNoAdoption, "%s", ErrNoAdoption)
	}
	st.Adoption, st.AdoptionSHA256 = info.Folder, info.SHA256
	st.Label, st.Fingerprint, st.Test = rec.Root.Label, rec.Root.OpenPGP, rec.Root.Test
	return st.readFiles(fsys, rec)
}

// adoptionRecord finds the newest completed record of an adoption in the chain, which [ReadFacts] read and held to the digest that the chain
// gives. It returns nil when there is none.
func (f *Facts) adoptionRecord() (*files.Record, Completed, error) {
	for i := len(f.completed) - 1; i >= 0; i-- {
		c := f.completed[i]
		if c.info.Kind != KindAdoption {
			continue
		}
		rec := c.rec
		if r := rec.Root; r != nil && r.OpenPGP != "" && r.Store == files.StoreSoftware && len(rec.Revocations) > 0 {
			return rec, c.info, nil
		}
	}
	return nil, Completed{}, nil
}

// readFiles reads root.json and the personal trust set that the record lists, and holds them to the record.
func (st *State) readFiles(fsys fsx.FS, rec *files.Record) error {
	rootPath := "roots/" + st.Label + "/" + files.RootJSONFile
	rootRef, ok := listed(rec, func(p string) bool { return p == rootPath })
	if !ok {
		return fault(StageFiles, nil, "the record lists no root file of the adopted key")
	}
	b, err := fsx.ReadFile(fsys, rootPath)
	if err != nil {
		return fileFault("the root file of the adopted key", err)
	}
	if files.Digest(b) != rootRef.SHA256 {
		return fault(StageFiles, nil, "the root file of the adopted key is not the file that the record lists")
	}
	root, err := files.ReadRootJSON(b)
	if err != nil {
		return fault(StageFiles, err, "the root file of the adopted key is not of the form that ritueel writes")
	}
	// With several main keys the files under roots/ are held once all the records were read: [noUnlistedKeyFiles].
	if !st.Facts.severalKeys {
		listed := st.Facts.listedWithClosed(map[string]bool{})
		for _, p := range st.open {
			listed[p] = true
		}
		// the folder of an open birth holds listed files, as that of a closed one
		if err := noUnlistedRoots(fsys, st.Label, listed, append(slices.Clone(st.Facts.ClosedLabels), st.openLabels()...)); err != nil {
			return err
		}
	}
	recorded := map[string]string{}
	for _, e := range rec.Revocations {
		if e.Label == st.Label && e.Reason != files.ReasonRootRemoval {
			recorded[e.Reason] = e.SHA256
		}
	}
	switch {
	case root.Test != st.Test:
		return fault(StageFiles, nil, "the root file and the record do not say the same about the test mark of the key")
	case !root.Adopted || root.Label != st.Label || root.Store != files.StoreSoftware || root.OpenPGPFingerprint != st.Fingerprint:
		return fault(StageFiles, nil, "the root file is not the one of the adopted key that the record names")
	case !maps.Equal(root.Revocations, recorded):
		return fault(StageFiles, nil, "the root file lists other revocations than the record does")
	}
	created, err := time.Parse(time.RFC3339, root.OpenPGPCreated)
	if err != nil {
		return fault(StageFiles, err, "the root file has a creation time that cannot be read")
	}
	st.Created, st.Revocations = created.UTC(), recorded
	adopted, err := time.Parse(time.RFC3339, root.CreatedAt)
	if err != nil {
		return fault(StageFiles, err, "the root file has a time of making that cannot be read")
	}
	st.AdoptedAt = adopted.UTC()

	if err := requestsFit(rec, KindAdoption); err != nil {
		return err
	}
	certRef, ok := listed(rec, func(p string) bool {
		dir, file := path.Split(p)
		return strings.HasPrefix(dir, "trust/") && strings.Count(dir, "/") == 2 && file == st.Fingerprint+personalset.CertificateExt
	})
	if !ok {
		return fault(StageFiles, nil, "the record lists no certificate of the key")
	}
	set := Set{Dir: path.Dir(certRef.Path), Sequence: rec.TrustSequence, CertificateSHA256: certRef.SHA256, Folder: st.Adoption, Kind: KindAdoption}
	cert, key, err := st.readSet(fsys, set, adoptedKeyWords)
	if err != nil {
		return err
	}
	st.Sets = []Set{set}
	walk := newMainWalk()
	if st.Facts.severalKeys {
		walk.roots[st.Label], walk.listed[rootPath] = root, true
	}
	after := 0
	for i, c := range st.Facts.completed {
		if c.info.Kind == KindAdoption {
			after = i + 1
		}
	}
	return st.readChanges(fsys, after, cert, key, walk)
}

// The words of the faults of a certificate that is not of the adopted key: the adoption's own and a change's.
const (
	adoptedKeyWords = "the certificate is not of the key that the root file names"
	changedKeyWords = "the certificate of %s is not of the adopted key: its fingerprint or its creation time differs"
)

// readSet judges the personal trust set that a record lists as a whole (package personalset), reads its certificate against the digest that the
// record lists, and holds it to the key that the root file names; wrong says what is wrong when it is not of that key.
func (st *State) readSet(fsys fsx.FS, set Set, wrong string) ([]byte, *openpgp.ForeignKey, error) {
	if _, err := personalset.Check(fsys, set.Dir, set.Sequence, set.CertificateSHA256); err != nil {
		var pe *personalset.Error
		if errors.As(err, &pe) {
			return nil, nil, fault(StageFiles, err, "the personal trust set is not whole: %s %s", setMember(pe.Member), pe.Reason)
		}
		return nil, nil, err
	}
	cert, err := fsx.ReadFile(fsys, set.Dir+"/"+st.Fingerprint+personalset.CertificateExt)
	if err != nil {
		return nil, nil, fileFault("the certificate of the trust set", err)
	}
	if files.Digest(cert) != set.CertificateSHA256 {
		return nil, nil, fault(StageFiles, nil, "the certificate is not the file that the record lists")
	}
	held, err := openpgp.ParseHeldDigest(set.CertificateSHA256)
	if err != nil {
		return nil, nil, fault(StageFiles, err, "the digest that the record holds for the certificate is not in its form")
	}
	key, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		return nil, nil, fault(StageFiles, err, "the certificate is not the one that the record holds, or is not of the form that ritueel writes")
	}
	if key.Primary.Fingerprint != st.Fingerprint || !key.Primary.Created.Equal(st.Created) {
		return nil, nil, fault(StageFiles, nil, "%s", wrong)
	}
	return cert, key, nil
}

// The words of the faults of a record of a change of the key, each fixed; the verb is [Kind.words].
const (
	changeRootWords  = "a record of %s lists a root file, and a change lists none"
	changeShapeWords = "a record of %s does not list exactly the two files of its trust set"
	changeOneWords   = "a record of %s lists a trust set of one key, and this bundle started with the birth of two main keys"
	changeSeqWords   = "the trust sequence of %s is not the number after the highest sequence of the trust sets that a record before it lists"
	requestsFitWords = "the requests of a record of %s do not fit the subkeys that it says were bound"
)

// requestsFit holds the requests of a record to its changes. A record with no requests passes: one that was written before the member holds none.
func requestsFit(rec *files.Record, kind Kind) error {
	if rec.Requests == nil {
		return nil
	}
	changes, err := rec.Changes()
	if err != nil {
		return fault(StageFiles, err, requestsFitWords, kind.Words())
	}
	if err := files.CheckRequestsFit(changes, rec.Requests); err != nil {
		return fault(StageFiles, err, requestsFitWords, kind.Words())
	}
	return nil
}

// readChanges reads the records of the changes of the key (its user IDs or its subkeys) that follow the adoption, in the order of the chain, and takes the facts of the key from
// the certificate of the newest completed record: the adoption's, or the newest change's. A change is acceptable only when it lists exactly the two
// files of its trust set and no root file, its trust sequence is exactly the number after the highest of every trust set that a record before it lists (a closed set counts: a number is never used twice and never skipped), and its certificate is the adopted key's by fingerprint
// and creation time. The continuity of the sets is the business of the history check, which was clean when this is read. cert and key are those of
// the adoption, and from is the place of the first change in the completed records. With NoEarlierKey the first change is the birth that the key
// starts with, there is no cert and no key, and every set has several keys: its certificate in Sets is that of the key that was published in it.
func (st *State) readChanges(fsys fsx.FS, from int, cert []byte, key *openpgp.ForeignKey, walk *mainWalk) error {
	f := st.Facts
	var prev int64
	if !st.NoEarlierKey {
		prev = f.completed[from-1].info.TrustSequence
	}
	for _, c := range f.completed[from:] {
		rec := c.rec
		if st.NoEarlierKey && !severalRecord(rec) {
			return fault(StageFiles, nil, changeOneWords, c.info.Kind.Words())
		}
		// The delegations of a set of one key are under the adopted key.
		if c.info.Kind == KindBinding && !severalRecord(rec) {
			if err := walk.bind(rec, st.Fingerprint); err != nil {
				return err
			}
		}
		// A set with several keys is judged as a whole. The history holds that no set of one key follows one.
		if severalRecord(rec) {
			if c.info.TrustSequence != max(prev, c.closedBefore)+1 {
				return fault(StageFiles, nil, changeSeqWords, c.info.Kind.Words())
			}
			if err := requestsFit(rec, c.info.Kind); err != nil {
				return err
			}
			if err := walk.rootFiles(fsys, rec); err != nil {
				return err
			}
			before := walk.judged // the set with several keys before this one
			dir, digest, adopted, err := walk.set(fsys, rec, c.info.TrustSequence, st.Fingerprint)
			if err != nil {
				return err
			}
			if c.info.Kind == KindBinding {
				if err := walk.bind(rec, walk.judged.Published); err != nil {
					return err
				}
			}
			if c.info.Kind == KindRevocation {
				if err := onlyRevokes(before, walk.judged); err != nil {
					return err
				}
			}
			if c.info.Kind == KindNamedKeys {
				if err := onlyAdds(before, walk.judged, rec); err != nil {
					return err
				}
			}
			if !st.NoEarlierKey { // [State.mainKeys] reads the certificate of every born key
				held, err := openpgp.ParseHeldDigest(digest)
				if err == nil {
					key, err = openpgp.ReadForeignCertificate(adopted, held)
				}
				if err != nil || key.Primary.Fingerprint != st.Fingerprint || !key.Primary.Created.Equal(st.Created) {
					return fault(StageFiles, err, changedKeyWords, c.info.Kind.Words())
				}
			}
			cert = adopted
			st.Sets = append(st.Sets, Set{Dir: dir, Sequence: c.info.TrustSequence, CertificateSHA256: digest, Folder: c.info.Folder, Kind: c.info.Kind, Standby: c.info.Standby})
			prev = c.info.TrustSequence
			continue
		}
		var certRef files.FileRef
		var dir string
		pgp, asc := 0, 0
		artifacts := rec.Artifacts
		if c.info.Kind == KindEncryption {
			_, artifacts = backupsOf(artifacts) // ReadFacts held the backup
		}
		for _, a := range artifacts {
			switch {
			case strings.HasPrefix(a.Path, "roots/"):
				return fault(StageFiles, nil, changeRootWords, c.info.Kind.Words())
			case path.Ext(a.Path) == personalset.CertificateExt:
				pgp++
				certRef, dir = a, path.Dir(a.Path)
			case path.Ext(a.Path) == personalset.ArmouredExt:
				asc++
			}
		}
		fp := st.Fingerprint
		if len(artifacts) != 2 || pgp != 1 || asc != 1 || certRef.Path != dir+"/"+fp+personalset.CertificateExt || !listedPath(rec, dir+"/"+fp+personalset.ArmouredExt) ||
			!strings.HasPrefix(dir, "trust/") || strings.Count(dir, "/") != 1 {
			return fault(StageFiles, nil, changeShapeWords, c.info.Kind.Words())
		}
		if c.info.TrustSequence != max(prev, c.closedBefore)+1 {
			return fault(StageFiles, nil, changeSeqWords, c.info.Kind.Words())
		}
		if err := requestsFit(rec, c.info.Kind); err != nil {
			return err
		}
		set := Set{Dir: dir, Sequence: c.info.TrustSequence, CertificateSHA256: certRef.SHA256, Folder: c.info.Folder, Kind: c.info.Kind, Standby: c.info.Standby}
		var err error
		if cert, key, err = st.readSet(fsys, set, fmt.Sprintf(changedKeyWords, c.info.Kind.Words())); err != nil {
			return err
		}
		st.Sets = append(st.Sets, set)
		prev = c.info.TrustSequence
	}
	st.Changes = len(st.Sets) - 1
	last := st.Sets[len(st.Sets)-1]
	st.SetDir = last.Dir
	if st.NoEarlierKey {
		return st.mainKeys(fsys, walk)
	}
	if err := st.takeFacts(key, cert, last.CertificateSHA256); err != nil {
		return err
	}
	if walk.judged != nil {
		return st.mainKeys(fsys, walk)
	}
	one := MainKey{
		Label: st.Label, Fingerprint: st.Fingerprint, Role: RoleAdopted, Active: true, Created: st.Created, MadeAt: st.AdoptedAt,
		End: st.End, HasEnd: st.HasEnd, Revoked: st.Revoked, UserIDs: st.UserIDs, PrimaryUserID: st.PrimaryUserID,
		RetiredUserIDs: st.RetiredUserIDs, Subkeys: st.Subkeys, Delegations: walk.bound[st.Fingerprint], Ended: st.Facts.ended(st.Fingerprint),
		Certificate: st.Certificate, OwnCertificate: st.Certificate, CertificateSHA256: st.CertificateSHA256, Revocations: st.Revocations,
	}
	if one.Revoked {
		one.Reason = revocationWords(key.KeySignatures)
	}
	st.MainKeys = []MainKey{one}
	return nil
}

// listedPath says whether the record lists the file at the path.
func listedPath(rec *files.Record, p string) bool {
	_, ok := listed(rec, func(q string) bool { return q == p })
	return ok
}

// noUnlistedRoots holds roots/ to the record, which lists the root file of the key and nothing else there. The folder of the label of the key holds
// root.json and nothing else. Any other entry of roots/ must be a folder that holds nothing but temporary names, as [FilesStand] judges it: a closed
// attempt may have left an empty folder of another label, and that is no file of the bundle. A file, a link or any entry that is not a folder is
// refused. A name that starts with the temporary prefix is not looked at, as the history skips it. A file that no record lists is a state that is
// not verified, and the reason names none of the names. closed are the labels of the closed births: the folder of such a label may also hold the
// files of listed and a folder attestation with files of listed, or nothing but temporary names.
func noUnlistedRoots(fsys fsx.FS, label string, listed map[string]bool, closed []string) error {
	const words = "a file stands under roots/ that no ceremony record lists"
	roots, err := listPlain(fsys, "roots")
	if err != nil {
		return err
	}
	for _, e := range roots {
		if !e.IsDir() {
			return fault(StageFiles, nil, "%s", words)
		}
		inner, err := listPlain(fsys, "roots/"+e.Name())
		if err != nil {
			return err
		}
		for _, f := range inner {
			p := "roots/" + e.Name() + "/" + f.Name()
			switch {
			case e.Name() == label && f.Name() == files.RootJSONFile:
			case !slices.Contains(closed, e.Name()):
				return fault(StageFiles, nil, "%s", words)
			case f.Type().IsRegular() && listed[p]:
			case f.IsDir() && f.Name() == "attestation":
				attestation, err := listPlain(fsys, p)
				if err != nil {
					return err
				}
				for _, a := range attestation {
					if !a.Type().IsRegular() || !listed[p+"/"+a.Name()] {
						return fault(StageFiles, nil, "%s", words)
					}
				}
			default:
				return fault(StageFiles, nil, "%s", words)
			}
		}
	}
	return nil
}

// readCertificate reads a certificate against the digest that a record holds, holds it to the key that the root file names, and takes the facts of the key
// from it.
func (st *State) readCertificate(cert []byte, digest string) error {
	held, err := openpgp.ParseHeldDigest(digest)
	if err != nil {
		return fault(StageFiles, err, "the digest that the record holds for the certificate is not in its form")
	}
	key, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		return fault(StageFiles, err, "the certificate is not the one that the record holds, or is not of the form that ritueel writes")
	}
	if key.Primary.Fingerprint != st.Fingerprint || !key.Primary.Created.Equal(st.Created) {
		return fault(StageFiles, nil, "%s", adoptedKeyWords)
	}
	return st.takeFacts(key, cert, digest)
}

// takeFacts takes the facts of the key from the certificate that was read: the revocation state, the end, the live and the retired user IDs and the primary
// one.
func (st *State) takeFacts(key *openpgp.ForeignKey, cert []byte, digest string) error {
	basis := key.SigningBasis()
	st.Revoked = key.Primary.Revoked || basis.Revoked
	if basis.ExpiryAny && !basis.ExpiryEarliest.IsZero() {
		st.End, st.HasEnd = basis.ExpiryEarliest.UTC(), true
	}
	for _, u := range basis.UserIDs {
		switch {
		case u.Revoked:
			st.RetiredUserIDs = append(st.RetiredUserIDs, u.Text)
		default:
			st.UserIDs = append(st.UserIDs, u.Text)
			if u.IsPrimary {
				st.PrimaryUserID = u.Text
			}
		}
	}
	for _, s := range key.Subkeys {
		st.Subkeys = append(st.Subkeys, SubkeyOf(s))
	}
	st.CertificateSHA256 = digest
	st.Certificate = bytes.Clone(cert)
	return nil
}

// Subkey is a subkey of the certificate of the adopted key, as its newest binding says.
type Subkey struct {
	// Fingerprint is the version 4 fingerprint: 40 lower-case hexadecimal digits.
	Fingerprint string
	// Capabilities are what the subkey may do, in fixed words: certify, sign, encrypt and authenticate. It is empty when the binding says nothing.
	Capabilities []string
	// Created is when the subkey was made, and BoundAt when the binding was.
	Created, BoundAt time.Time
	// End is the end of the subkey, and HasEnd is true only when its binding states one; without it End is the zero time.
	End     time.Time
	HasEnd  bool
	Revoked bool
}

// SubkeyOf gives the facts of a subkey that a certificate or a copy of one shows.
func SubkeyOf(s openpgp.ForeignSubkey) Subkey {
	return Subkey{Fingerprint: s.Fingerprint, Capabilities: capabilities(s.Flags), Created: s.Created.UTC(), BoundAt: s.BoundAt.UTC(), End: s.Expires.UTC(), HasEnd: !s.Expires.IsZero(), Revoked: s.Revoked}
}

// capabilities are the words of the first octet of the key flags of a binding (RFC 9580, section 5.2.3.29).
func capabilities(flags uint8) []string {
	var out []string
	for _, c := range []struct {
		bits uint8
		word string
	}{{0x01, "certify"}, {0x02, "sign"}, {0x04 | 0x08, "encrypt"}, {0x20, "authenticate"}} {
		if flags&c.bits != 0 {
			out = append(out, c.word)
		}
	}
	return out
}

// listed finds the artifact of the record whose path the test accepts.
func listed(rec *files.Record, is func(path string) bool) (files.FileRef, bool) {
	for _, a := range rec.Artifacts {
		if is(a.Path) {
			return a, true
		}
	}
	return files.FileRef{}, false
}

// fileFault turns the failure to read a file of the bundle into the plain words of a stage, when the file is the cause, and
// leaves any other failure as it is.
func fileFault(what string, err error) error {
	switch {
	case errors.Is(err, fsx.ErrLink), errors.Is(err, fsx.ErrNotRegular), errors.Is(err, fsx.ErrTooLarge):
		return fault(StageFiles, err, "%s is not a plain file of a size that is read", what)
	case errors.Is(err, fs.ErrNotExist):
		return fault(StageFiles, err, "%s is not there", what)
	}
	return err
}

// setMember names a file of the personal trust set in fixed words, so that no name built from a fingerprint is in a reason: the
// member is "" for the folder, and the name of the certificate or of its armoured form otherwise.
func setMember(member string) string {
	switch {
	case member == "":
		return "its folder"
	case strings.HasSuffix(member, personalset.ArmouredExt):
		return "its armoured copy"
	}
	return "its certificate"
}
