package ceremony

import (
	"bytes"
	"cmp"
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
)

// The words of the member ran_on of a record: where the ceremony ran (record 0005, rule 3; the
// names are Proposed on the page).
const (
	// RanOnWorkstation is a ceremony that ran on a workstation, with its attempt in files.
	RanOnWorkstation = "workstation"
	// RanOnOfflineSystem is a ceremony that ran on the offline system of the stick.
	RanOnOfflineSystem = "offline-system"
)

const (
	// maxArtifacts is the most artifacts that one record lists.
	maxArtifacts = 1000
	// maxFolderBytes is the most bytes that [Folder.Record] reads in all: the plan, the copies,
	// the attempt, the journals, the transcript and the artifacts.
	maxFolderBytes = 256 << 20
	// maxCopiesBytes is the most bytes that the copies of the wanted files hold together, the limit
	// of [Folder.WritePlan] and of [Folder.Adopt]. It is half of [maxFolderBytes] and not all of it:
	// Record reads the copies and also everything else of the folder under the one limit of
	// [maxFolderBytes], so a folder whose copies took all of it would be accepted by WritePlan and
	// then could not be recorded, after the keys exist. The other half is left for the plan, the
	// attempt, the journals, the transcript and the artifacts.
	maxCopiesBytes = maxFolderBytes / 2
)

// RecordIn is what the engine knows of the ceremony when it asks for the record. It holds no
// digest: [Folder.Record] takes every digest from the bytes it reads back from the disk, and takes
// what the plan says (the wanted files, what it applies and leaves out, the trust sequence) from
// the plan.json that it reads back. A zero RecordIn is refused.
type RecordIn struct {
	// Command is the command of the ceremony: [files.CommandApply]. The record of a closing
	// ceremony is not written yet.
	Command string
	// Outcome is the outcome: [files.OutcomeCompleted].
	Outcome string
	// PrevRecordSHA256 is the digest of the ceremony record before this one in the chain, and ""
	// for the first. It must be the plan's last_record_sha256: a plan is made against the end of
	// the history, and a ceremony that ends elsewhere is not the ceremony that was planned.
	PrevRecordSHA256 string
	// StartedAt is when the attempt was written; left out of the record when "".
	StartedAt string
	// FinishedAt is when the record is written; left out of the record when "".
	FinishedAt string
	// Root is the root key that signed, with the fingerprints that are known now; nil leaves it out.
	// It is the plan's root (see [Folder.Record]): the plan names a root exactly when this is not nil,
	// and a fingerprint that the plan's root gives is given here as it is. A fingerprint that the plan
	// does not give may be added.
	Root *files.PlanRoot
	// Confirmation is how and when the plan was confirmed; nil leaves it out.
	Confirmation *files.Confirmation
	// RanOn is [RanOnWorkstation] or [RanOnOfflineSystem]; "" leaves the member out.
	RanOn string
	// LimitShown is true when the accepted limit was printed in this run.
	LimitShown bool
	// Artifacts are the paths in the bundle of every file the ceremony wrote other than its own
	// folder: the root.json of each key, the files of the trust set, the answers. Each is read
	// back from the disk and listed with its digest, in the byte order of the path text. Nothing
	// under history/ is an artifact, and two paths that differ only in the case of letters are
	// refused, wherever they stand in the list.
	Artifacts []string
	// Revocations lists, in the order of the plan's signatures, one entry for each signature of the
	// plan of the kind primary-revocation (the digest of the packet, with its reason) and one for
	// each of the kind root-removal (the digest of the text of the removal authorisation, with the
	// reason root-removal). It holds only digests: never a signature. It is required when the plan
	// has a signature of the kind primary-revocation, and optional when it has none; when it is
	// given, [Folder.Record] reads every file it relies on back from the disk and holds each
	// entry to the journal and to the root.json of its label (see [Folder.Record]). It is copied
	// first, like the rest of the input.
	Revocations []files.RevocationEntry
	// Requests is one entry for each subkey that the ceremony bound, with the digests of the bytes of the request that were checked and bound. It is
	// required when the plan has a change bind-subkey, and it must fit those changes. [Folder.Record] reads the two files of each request from the disk
	// and refuses one that does not have the digest that is given.
	Requests []files.RecordRequest
	// CardFirmware is the firmware that the root card said it has, for a plan with card_adoption and no other: the plan names the rest of the
	// member card_adoption of the record.
	CardFirmware string
	// CloudRoot is what the ceremony read of the keys in the cloud key service that it signed with. It is required for the
	// plan of a birth and of a renewal there and is refused for any other. [Folder.Record] holds its names to the journal of births, and its keys to
	// those of the plan of a renewal.
	CloudRoot *files.CloudRoot
	// CloudSigningKey is what the ceremony read of the signing key in the cloud key service that it bound. It is required for a plan with
	// cloud_signing_key and refused for any other.
	CloudSigningKey *files.CloudSigningKey
}

// Record writes record.json, the last file of the ceremony folder, and returns its bytes (the
// canonical form, with no line feed at the end). It reads back from the disk, once each, plan.json,
// every copy under wanted/, attempt.json, the two journals, transcript.txt and every artifact, and
// takes every digest from the bytes it read: the record says what is on the disk. It refuses (and
// writes nothing) when
//
//   - the requests are not one for each change bind-subkey of the plan, in its order, or a file of a request does not have the digest given;
//   - a file is missing, is a link or not a regular file, or is longer than fsx.MaxReadSize;
//   - plan.json is not the plan the folder holds, or the attempt does not name it, or a copy does
//     not have the digest that the plan lists;
//   - a journal ends in a half line or holds a line that its reader refuses, or the lines of the
//     journal of signatures are not those of the plan's signatures, one for each, in the order of n,
//     of the same kind and the same key;
//   - the transcript breaks the rules of the page;
//   - a journal of births does not hold one line for each birth of the plan, in the order of the
//     plan, with the label, purpose, store and place that the plan gives;
//   - an artifact path is not a plain path of the bundle, is under history/, is given twice or
//     twice in letters of another case, or the artifacts are more than 1,000;
//   - the root names a fingerprint that is not of the form of the page: 64 lower-case hexadecimal
//     digits for an X.509 key, 40 for an OpenPGP key; or a label that is not one upper-case letter,
//     or a store that is not one of piv, openpgp-card, aws-kms and software;
//   - the root is not the plan's: the plan names no root, or the label or the store that the plan's
//     root gives, or the X.509 or OpenPGP fingerprint that the plan's root gives, or test, or
//     copyable, is another or is left out; the plan names a root and the input gives none; or the X.509 fingerprint is not the
//     public_key_sha256 of the line of births.jsonl for the label of the root (an empty X.509
//     fingerprint is not compared);
//   - the plan names requests (the record of an answer is not written yet) or the input is not as
//     [RecordIn] says;
//   - the root names an OpenPGP fingerprint that is not the key of the line of signatures.jsonl for
//     the self-signature of its label, or the plan has such a signature for the label and the root
//     names no OpenPGP fingerprint;
//   - the list of revocations is missing and the plan has a signature of the kind primary-revocation;
//     or is given and is not exactly one entry for each signature of the plan of the kind
//     primary-revocation and root-removal, in the order of the plan, with the label (the subject of
//     the signature) and the reason of that signature (root-removal for a removal authorisation); or
//     an entry of a revocation signature has a digest other than the signature_sha256 of the line of
//     signatures.jsonl for it; or the root.json of a label that the list names is not among the
//     artifacts, is refused by files.ReadRootJSON, or holds for that reason a digest other than the
//     entry's (revocations[reason] for a signature, removal_sha256 for root-removal).
//
// The record it writes has the member signature_sha256 in each signature of the plan, and the key
// that signed in each signature the plan did not name it for; a key that the plan names by its label stays the label. The artifacts stand in the byte
// order of the path text. It is read back with [files.ReadRecord] before it is written and after.
//
// Record can return an error while record.json is on disk: the file is renamed into place, and a
// cut at the flush of the folder after the rename is an error of the call although the file is
// there. A caller that gets an error from Record looks at the folder before it says that there is
// no record.
func (f *Folder) Record(in RecordIn) ([]byte, error) {
	if f == nil {
		return nil, newError("record", ErrOutOfOrder, nil, "the folder was not made by NewFolder")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	const op = "record"
	if err := f.begin(op, stateTranscribed); err != nil {
		return nil, err
	}
	in = copyRecordIn(in)
	if err := checkRecordIn(op, in); err != nil {
		return nil, err
	}
	rd := &recordReader{f: f, op: op}
	rec, err := rd.build(in)
	if err != nil {
		return nil, err
	}
	b, err := rec.Canonical()
	if err != nil {
		return nil, newError(op, ErrInvalidInput, err, "the record cannot be written")
	}
	if err := f.checkRecordBytes(op, b); err != nil {
		return nil, err
	}
	if err := f.w.WriteFile(f.dir()+"/"+files.RecordFile, b, fileMode); err != nil {
		return nil, f.stop(op, err, "record.json could not be written")
	}
	if err := f.verifyFile(op, files.RecordFile, b); err != nil {
		return nil, err
	}
	f.state = stateRecorded
	return slices.Clone(b), nil
}

// copyRecordIn takes one copy of what the caller gave: the root, the confirmation and the list of
// artifacts. Record judges and uses only this copy, so a caller that changes its input while Record
// runs cannot put into the record a value that no check saw.
func copyRecordIn(in RecordIn) RecordIn {
	if in.Root != nil {
		root := *in.Root
		in.Root = &root
	}
	if in.Confirmation != nil {
		c := *in.Confirmation
		in.Confirmation = &c
	}
	in.Artifacts = slices.Clone(in.Artifacts)
	in.Revocations = slices.Clone(in.Revocations)
	in.Requests = slices.Clone(in.Requests)
	if in.CloudRoot != nil {
		c := *in.CloudRoot
		c.Keys = slices.Clone(c.Keys)
		in.CloudRoot = &c
	}
	if in.CloudSigningKey != nil {
		k := *in.CloudSigningKey
		in.CloudSigningKey = &k
	}
	return in
}

// checkRecordBytes reads the bytes of a record with the reader that judges it and requires the
// canonical form and the folder's name.
func (f *Folder) checkRecordBytes(op string, b []byte) error {
	r, err := files.ReadRecord(b)
	if err != nil {
		return newError(op, ErrInvalidInput, err, "the record is refused by its reader")
	}
	if ok, err := canonjson.IsCanonical(b); err != nil || !ok {
		return newError(op, ErrInvalidInput, err, "the record is not in the canonical form of RFC 8785")
	}
	if r.Ceremony != f.name {
		return newError(op, ErrInvalidInput, nil, "the record is of another ceremony than its folder")
	}
	return nil
}

// checkRecordIn judges the part of the input that needs no file.
func checkRecordIn(op string, in RecordIn) error {
	if in.Command != files.CommandApply || in.Outcome != files.OutcomeCompleted {
		return newError(op, ErrInvalidInput, nil, "this version writes the record of a completed apply only")
	}
	if in.PrevRecordSHA256 != "" && !files.IsDigest(in.PrevRecordSHA256) {
		return newError(op, ErrInvalidInput, nil, "prev_record_sha256 is not a SHA-256 digest of 64 lower-case hexadecimal characters")
	}
	if in.StartedAt != "" && files.CheckTime(in.StartedAt) != nil {
		return newError(op, ErrInvalidInput, nil, "started_at is not a time of the form YYYY-MM-DDThh:mm:ssZ")
	}
	if in.FinishedAt != "" && files.CheckTime(in.FinishedAt) != nil {
		return newError(op, ErrInvalidInput, nil, "finished_at is not a time of the form YYYY-MM-DDThh:mm:ssZ")
	}
	if in.RanOn != "" && in.RanOn != RanOnWorkstation && in.RanOn != RanOnOfflineSystem {
		return newError(op, ErrInvalidInput, nil, "ran_on is %s, not one of the two words the page gives", jsonset.Quote(in.RanOn))
	}
	if in.Root != nil {
		if in.Root.Label != "" && !isRootLabel(in.Root.Label) {
			return newError(op, ErrInvalidInput, nil, "the label of the root is %s, not one upper-case letter", jsonset.Quote(in.Root.Label))
		}
		if in.Root.Store != "" && !slices.Contains(rootStores, in.Root.Store) {
			return newError(op, ErrInvalidInput, nil, "the store of the root is %s, not one of %s", jsonset.Quote(in.Root.Store), strings.Join(rootStores, ", "))
		}
		if in.Root.X509 != "" && !files.IsDigest(in.Root.X509) {
			return newError(op, ErrInvalidInput, nil, "the X.509 fingerprint of the root is not 64 lower-case hexadecimal digits")
		}
		if in.Root.OpenPGP != "" && !isLowerHex(in.Root.OpenPGP, 40) {
			return newError(op, ErrInvalidInput, nil, "the OpenPGP fingerprint of the root is not 40 lower-case hexadecimal digits")
		}
	}
	if len(in.Artifacts) > maxArtifacts {
		return newError(op, ErrInvalidInput, nil, "%d artifacts are more than the %d that a record lists", len(in.Artifacts), maxArtifacts)
	}
	if len(in.Revocations) > files.MaxRevocations {
		return newError(op, ErrInvalidInput, nil, "%d revocation entries are more than the %d that a record lists", len(in.Revocations), files.MaxRevocations)
	}
	for i, e := range in.Revocations {
		if err := files.CheckRevocationEntry(e); err != nil {
			return newError(op, ErrInvalidInput, err, "the revocation entry %d is refused by its reader", i+1)
		}
	}
	return nil
}

// rootStores are the key stores that a root can live in: the words that the reader of the wanted
// files accepts for a store (piv, openpgp-card, aws-kms and software).
var rootStores = []string{"piv", "openpgp-card", "aws-kms", "software"}

// isRootLabel reports whether s is a label of a root key, the rule of the label of a line of the
// birth journal: one upper-case letter.
func isRootLabel(s string) bool { return len(s) == 1 && s[0] >= 'A' && s[0] <= 'Z' }

// isLowerHex reports whether s is n lower-case hexadecimal digits.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// recordReader reads the files of the folder once each and keeps the total it read.
type recordReader struct {
	f     *Folder
	op    string
	total int
	// pins holds, for each label of the birth journal, the public_key_sha256 of its line of the
	// purpose x509-root: the pin of the X.509 key. It is filled by births, from the bytes that were
	// read.
	pins map[string]string
	// selfKeys holds, for each label that the plan gives a signature of the kind
	// primary-self-signature, the key of the line of signatures.jsonl for it: the fingerprint of the
	// primary that signed. The label is the subject of the signature up to a slash, since the subject
	// of a signature on a user ID is <label>/user-id-<k>; one label has one key. It is filled by
	// signatures, from the bytes that were read.
	selfKeys map[string]string
	// labelKeys holds, for each label that a signature of the plan names as its key, the key of the lines of
	// signatures.jsonl for those signatures: one key, and a second for its X.509 key when it has one. It is filled by
	// signatures.
	labelKeys map[labelledKey]string
	// rootJSONs holds the bytes of each root.json among the artifacts, by label. It is filled by
	// artifacts, from the bytes that were read, so that a file is read once.
	rootJSONs map[string][]byte
	// planned, when it is set, is the folder that the files are read from instead of the bundle ([Folder.preview]).
	planned fsx.FS
}

// preview returns the bytes of the record that [Folder.Record] would write if the folder fsys were the bundle, and writes
// nothing: a caller that has files to write yet judges the bundle as it would stand. state is what the folder must be now.
func (f *Folder) preview(in RecordIn, fsys fsx.FS, state folderState) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const op = "record"
	if err := f.begin(op, state); err != nil {
		return nil, err
	}
	in = copyRecordIn(in)
	if err := checkRecordIn(op, in); err != nil {
		return nil, err
	}
	rec, err := (&recordReader{f: f, op: op, planned: fsys}).build(in)
	if err != nil {
		return nil, err
	}
	b, err := rec.Canonical()
	if err != nil {
		return nil, newError(op, ErrInvalidInput, err, "the record cannot be written")
	}
	return b, f.checkRecordBytes(op, b)
}

// read reads the file at path (relative to the bundle) once, through fsx, and counts it.
func (r *recordReader) read(path string, what string) ([]byte, error) {
	fsys := r.planned
	if fsys == nil {
		fsys = r.f.w.FS
	}
	b, err := fsx.ReadFile(fsys, path)
	if err != nil {
		return nil, newError(r.op, nil, err, "%s cannot be read", what)
	}
	r.total += len(b)
	if r.total > maxFolderBytes {
		return nil, newError(r.op, ErrInvalidInput, nil, "the files of the record are more than %d bytes in all", maxFolderBytes)
	}
	return b, nil
}

func (r *recordReader) mismatch(format string, args ...any) error {
	return newError(r.op, ErrDiskMismatch, nil, format, args...)
}

// build reads everything and makes the record.
func (r *recordReader) build(in RecordIn) (*files.Record, error) {
	f := r.f
	dir := f.dir() + "/"
	planBytes, err := r.read(dir+files.PlanFile, "plan.json")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(planBytes, f.plan) {
		return nil, r.mismatch("plan.json on disk is not the plan of the folder")
	}
	p, err := f.checkPlan(r.op, planBytes)
	if err != nil {
		return nil, err
	}
	if len(p.Requests) > 0 {
		return nil, newError(r.op, ErrInvalidInput, nil, "the plan answers requests; the record of an answer is not written yet")
	}
	if in.PrevRecordSHA256 != p.LastRecordSHA256 {
		return nil, newError(r.op, ErrInvalidInput, nil, "the record follows another record than the one the plan was made against")
	}
	rec := &files.Record{
		Version:          files.FormatVersion,
		Ceremony:         f.name,
		Command:          in.Command,
		Outcome:          in.Outcome,
		PlanSHA256:       files.Digest(planBytes),
		PrevRecordSHA256: in.PrevRecordSHA256,
		StartedAt:        in.StartedAt,
		FinishedAt:       in.FinishedAt,
		RootReason:       p.RootReason,
		RanOn:            in.RanOn,
		LimitShown:       in.LimitShown,
		Arguments:        p.Arguments,
		Applied:          p.Applies,
		LeftOut:          p.LeavesOut,
		WithoutRequests:  p.WithoutRequests,
	}
	// in is the copy that Record made, so the record takes its pointers as they are.
	rec.Root = in.Root
	rec.Confirmation = in.Confirmation
	rec.CertificateOnly = p.CompanyBirth != nil && p.CompanyBirth.CertificateOnly || p.CloudBirth != nil && p.CloudBirth.CertificateOnly ||
		p.CompanyAdd != nil && p.CompanyAdd.CertificateOnly || p.CompanyRetire != nil && p.CompanyRetire.CertificateOnly
	inCloud := p.Renewal != nil && p.Renewal.Cloud != nil
	if (in.CloudRoot != nil) != (p.CloudBirth != nil || inCloud) {
		return nil, newError(r.op, ErrInvalidInput, nil, "the record says what was read of the keys in the cloud key service exactly when the plan makes them or signs with them")
	}
	if inCloud && !slices.Equal(in.CloudRoot.Keys, p.Renewal.Cloud.Keys) {
		return nil, newError(r.op, ErrInvalidInput, nil, "the keys that were read in the cloud key service are not those of the plan, with the digests that it names")
	}
	rec.CloudRoot = in.CloudRoot
	if err := r.cloudSigningKey(p.CloudSigningKey, in.CloudSigningKey); err != nil {
		return nil, err
	}
	rec.CloudSigningKey = in.CloudSigningKey
	if p.TrustSequence != nil {
		rec.TrustSequence = *p.TrustSequence
	}
	if a := p.CardAdoption; a != nil {
		rec.CardAdoption = &files.CardAdoption{Card: a.Card, Serial: a.Serial, Firmware: in.CardFirmware, Generation: a.Generation, Row: a.Row}
	}
	if b := p.MainKeyBirth; b != nil {
		// a later birth, of one standby, is not what the key of the bundle starts with, so its record does not say it
		rec.OverlapUntil, rec.NoEarlierKey = b.OverlapUntil, b.NoEarlierKey && b.Certifier == nil
		rec.ForSoftware = b.ForSoftware && rec.NoEarlierKey
	}
	if a := p.CompanyAdd; a != nil {
		rec.OverlapUntil = a.OverlapUntil
	}
	rec.Version = rec.LowestVersion()
	if a := p.CardSecretsAnswer; a != nil {
		if err := r.cardAnswer(a, rec); err != nil {
			return nil, err
		}
	}
	if err := r.attempt(rec, p); err != nil {
		return nil, err
	}
	if err := r.copies(p, rec); err != nil {
		return nil, err
	}
	if err := r.journals(p, rec); err != nil {
		return nil, err
	}
	if err := r.root(in.Root, p); err != nil {
		return nil, err
	}
	tb, err := r.read(dir+files.TranscriptFile, "transcript.txt")
	if err != nil {
		return nil, err
	}
	if err := checkTranscript(tb); err != nil {
		return nil, newError(r.op, ErrDiskMismatch, err, "transcript.txt on disk breaks the rules of the page")
	}
	rec.TranscriptSHA256 = files.Digest(tb)
	if err := r.artifacts(in.Artifacts, rec); err != nil {
		return nil, err
	}
	// the birth of a new pair of main keys is told by the vouch files of its set, so the artifacts have a part in the version
	rec.Version = rec.LowestVersion()
	if err := r.labelledKeys(); err != nil {
		return nil, err
	}
	if err := r.requests(in.Requests, rec); err != nil {
		return nil, err
	}
	if err := r.revocations(in.Revocations, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// requests holds the requests that the caller gives to the changes of the plan, and reads the files of each one from the disk: a file that does not
// have the digest of the bytes that were bound is not recorded.
func (r *recordReader) requests(in []files.RecordRequest, rec *files.Record) error {
	changes, err := rec.Changes()
	if err != nil {
		// a plan whose changes are not of the form of a change binds nothing
		changes = nil
	}
	if err := files.CheckRequestsFit(changes, in); err != nil {
		return newError(r.op, ErrInvalidInput, err, "the requests do not fit the changes of the plan")
	}
	if len(in) == 0 {
		return nil
	}
	for _, q := range in {
		for _, f := range q.Inputs() {
			b, err := r.read(f.Path, "a file of a request")
			if err != nil {
				// its own words, so that the words of a stop name the file
				return ownErr(err, "the file %s of a request cannot be read", jsonset.EscapeExact(f.Path))
			}
			if files.Digest(b) != f.SHA256 {
				// not a mismatch of the ceremony folder, so the words of a stop are these and no others
				return ownf("the file %s on disk is not the file that was checked and bound", jsonset.EscapeExact(f.Path))
			}
		}
	}
	rec.Requests = in
	return nil
}

// attempt reads attempt.json: it must be the attempt of this ceremony and name the plan.
func (r *recordReader) attempt(rec *files.Record, p *files.Plan) error {
	b, err := r.read(r.f.dir()+"/"+files.AttemptFile, "attempt.json")
	if err != nil {
		return err
	}
	a, err := files.ReadAttempt(b)
	if err != nil {
		return newError(r.op, ErrDiskMismatch, err, "attempt.json on disk is refused by its reader")
	}
	if ok, err := canonjson.IsCanonical(b); err != nil || !ok {
		return newError(r.op, ErrDiskMismatch, err, "attempt.json on disk is not in the canonical form")
	}
	if a.Ceremony != r.f.name || a.PlanSHA256 != rec.PlanSHA256 {
		return r.mismatch("attempt.json on disk does not name this ceremony and this plan")
	}
	if err := files.CheckBirthAttempt(a, p); err != nil {
		return newError(r.op, ErrDiskMismatch, err, "attempt.json on disk is not the attempt of a birth")
	}
	rec.AttemptSHA256 = files.Digest(b)
	return nil
}

// copies reads each copy under wanted/ and requires the digest the plan lists. The record's wanted
// list is the plan's.
func (r *recordReader) copies(p *files.Plan, rec *files.Record) error {
	base := r.f.dir() + "/" + files.WantedDir + "/"
	rec.Wanted = make([]files.FileRef, 0, len(p.Wanted))
	for _, w := range p.Wanted {
		b, err := r.read(base+w.Path, "a copy of a wanted file")
		if err != nil {
			return err
		}
		d := files.Digest(b)
		if d != w.SHA256 {
			return r.mismatch("the copy %s on disk does not have the digest that the plan lists", jsonset.Quote(w.Path))
		}
		rec.Wanted = append(rec.Wanted, files.FileRef{Path: w.Path, SHA256: d})
	}
	return nil
}

// journals reads the two journals, judges every line and fills the digests and the signatures.
func (r *recordReader) journals(p *files.Plan, rec *files.Record) error {
	dir := r.f.dir() + "/"
	bb, err := r.read(dir+files.BirthsFile, "births.jsonl")
	if err != nil {
		return err
	}
	// The record of a set-up of a card, of a load or of an adoption of a root card holds no digest of a journal: both journals are empty, and it says
	// nothing of them.
	if p.CardSetup != nil || p.CardLoad != nil || p.CardAdoption != nil || p.CardSecretsAnswer != nil {
		sb, err := r.read(dir+files.SignaturesFile, "signatures.jsonl")
		if err != nil {
			return err
		}
		if len(bb) != 0 || len(sb) != 0 {
			return r.mismatch("a journal of a ceremony with a card holds a line, and a set-up or a load makes no key and signs nothing")
		}
		return nil
	}
	lines, ok := journalLines(bb)
	if !ok {
		return r.mismatch("births.jsonl ends in a half line, holds an empty line, or is longer than %d lines", MaxJournalLines)
	}
	switch k := p.CloudSigningKey; {
	case p.CloudBirth != nil:
		err = r.cloudBirths(p.CloudBirth, rec.CloudRoot, lines)
	case k != nil && k.KeyARN == "":
		err = r.cloudSigningBirth(k, rec, lines)
	default:
		err = r.births(p, lines)
	}
	if err != nil {
		return err
	}
	rec.BirthsSHA256 = files.Digest(bb)
	sb, err := r.read(dir+files.SignaturesFile, "signatures.jsonl")
	if err != nil {
		return err
	}
	slines, ok := journalLines(sb)
	if !ok {
		return r.mismatch("signatures.jsonl ends in a half line, holds an empty line, or is longer than %d lines", MaxJournalLines)
	}
	sigs, err := r.signatures(p, slines)
	if err != nil {
		return err
	}
	rec.Signatures = sigs
	rec.SignaturesSHA256 = files.Digest(sb)
	return nil
}

// births compares the lines of the birth journal with the births of the plan: one line for each
// birth of the plan, in the order of the plan, with the same value in each of the members label,
// purpose, store and place that the plan gives. A pair of label and purpose is born once; a label
// may be born twice, once for each purpose. A missing line, a line too many and a line for a label
// that the plan does not list are an error. The plan always names the label of a birth.
func (r *recordReader) births(p *files.Plan, lines [][]byte) error {
	births := p.Births
	// the plan of a birth of main keys names its births in main_key_birth
	if b := p.MainKeyBirth; b != nil {
		births = nil
		var err error
		if lines, err = r.halfBornLines(b, lines); err != nil {
			return err
		}
		for _, k := range b.Keys {
			births = append(births, map[string]any{"label": k.Label, "purpose": mainKeyPurpose, "store": files.StorePIV, "place": k.Serial + "/" + k.Slot})
		}
	}
	// the plan of a company's birth names its births in births, and its journal holds lines of its own beside them; so does
	// that of an added root key
	b := p.CompanyBirth
	if a := p.CompanyAdd; a != nil {
		b = birthOfAdded(a)
	}
	if b != nil {
		var err error
		if lines, err = r.companyLines(b, lines); err != nil {
			return err
		}
	}
	if len(lines) != len(births) {
		return r.mismatch("births.jsonl holds %d lines and the plan lists %d births", len(lines), len(births))
	}
	seen := make(map[birthKey]bool, len(lines))
	r.pins = make(map[string]string, len(lines))
	for i, raw := range lines {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			return newError(r.op, ErrDiskMismatch, err, "a line of births.jsonl is refused by its reader")
		}
		k := birthKey{l.Label, l.Purpose, l.Step}
		if seen[k] {
			return r.mismatch("births.jsonl holds the key %s twice for the purpose %s", l.Label, l.Purpose)
		}
		seen[k] = true
		if l.Purpose == purposeX509Root {
			r.pins[l.Label] = l.PublicKeySHA256
		}
		planned, ok := births[i].(map[string]any)
		if !ok {
			return r.mismatch("birth %d of the plan is not an object", i+1)
		}
		if _, has := planned["label"].(string); !has {
			return r.mismatch("birth %d of the plan names no label", i+1)
		}
		for _, m := range []struct{ name, got string }{
			{"label", l.Label}, {"purpose", l.Purpose}, {"store", l.Store}, {"place", l.Place},
		} {
			v, has := planned[m.name]
			if !has {
				continue
			}
			if s, _ := v.(string); s != m.got {
				return r.mismatch("birth %d: the %s of the journal is not the %s of the plan", i+1, m.name, m.name)
			}
		}
	}
	return nil
}

// root judges the root that the caller gives against the plan and the births that were read. The
// record says "root: as in the plan", so the root is the plan's: the label and the store, when the
// plan's root gives them, are the plan's; test and copyable are the plan's (a plan that leaves one
// out says false); the plan has a root exactly when the caller gives one, so a record never loses a
// root that the plan names; the X.509 and the OpenPGP fingerprint, when the plan's root gives them,
// are the plan's, and a caller that leaves one out differs. When the journal of births
// has a line for the label of the root, the X.509 fingerprint is the public_key_sha256 of that
// line; an empty X.509 fingerprint is not compared. The form of each member was judged by
// checkRecordIn. An error names the member that differs, with the two values escaped.
func (r *recordReader) root(in *files.PlanRoot, p *files.Plan) error {
	pr := p.Root
	if in == nil {
		if pr != nil {
			return newError(r.op, ErrInvalidInput, nil, "the plan names a root, and the record is given none")
		}
		return nil
	}
	if pr == nil {
		return newError(r.op, ErrInvalidInput, nil, "the plan names no root, and the record is given one")
	}
	if pr.Label != "" && in.Label != pr.Label {
		return newError(r.op, ErrInvalidInput, nil, "the label of the root is %s and the plan's root has %s", jsonset.Quote(in.Label), jsonset.Quote(pr.Label))
	}
	if pr.Store != "" && in.Store != pr.Store {
		return newError(r.op, ErrInvalidInput, nil, "the store of the root is %s and the plan's root has %s", jsonset.Quote(in.Store), jsonset.Quote(pr.Store))
	}
	if in.Test != pr.Test {
		return newError(r.op, ErrInvalidInput, nil, "the test member of the root is %t and the plan's root has %t", in.Test, pr.Test)
	}
	if in.Copyable != pr.Copyable {
		return newError(r.op, ErrInvalidInput, nil, "the copyable member of the root is %t and the plan's root has %t", in.Copyable, pr.Copyable)
	}
	if pr.X509 != "" && in.X509 != pr.X509 {
		return newError(r.op, ErrInvalidInput, nil, "the X.509 fingerprint of the root is %s and the plan's root has %s", jsonset.Quote(in.X509), jsonset.Quote(pr.X509))
	}
	if pr.OpenPGP != "" && in.OpenPGP != pr.OpenPGP {
		return newError(r.op, ErrInvalidInput, nil, "the OpenPGP fingerprint of the root is %s and the plan's root has %s", jsonset.Quote(in.OpenPGP), jsonset.Quote(pr.OpenPGP))
	}
	if pin, born := r.pins[in.Label]; born && in.X509 != "" && in.X509 != pin {
		return newError(r.op, ErrInvalidInput, nil, "the X.509 fingerprint of the root is %s and the line of births.jsonl for the key %s has %s", jsonset.Quote(in.X509), jsonset.Quote(in.Label), jsonset.Quote(pin))
	}
	// A root whose label has a self-signature of a primary in this ceremony names that primary: the
	// key of the line of the journal of signatures is the OpenPGP fingerprint of the root, and a
	// root that names none, or another, is not the key that signed.
	if key, signed := r.selfKeys[in.Label]; signed && in.OpenPGP != key {
		return newError(r.op, ErrInvalidInput, nil, "the OpenPGP fingerprint of the root is %s and the line of signatures.jsonl for the self-signature of the key %s has %s", jsonset.Quote(in.OpenPGP), jsonset.Quote(in.Label), jsonset.Quote(key))
	}
	return nil
}

// signatures makes the record's list: the plan's signatures, each with the digest of the signature
// that was made and, when the plan did not name it (a key born in the ceremony), the key that signed.
// The journal must hold one line for each, in the order of n, of the same kind.
func (r *recordReader) signatures(p *files.Plan, lines [][]byte) ([]any, error) {
	if len(lines) != len(p.Signatures) {
		return nil, r.mismatch("signatures.jsonl holds %d lines and the plan lists %d signatures", len(lines), len(p.Signatures))
	}
	out := make([]any, 0, len(p.Signatures))
	r.selfKeys = make(map[string]string)
	subjects := make(map[string]bool)
	for i, raw := range lines {
		l, err := files.ReadSignatureLine(raw)
		if err != nil {
			return nil, newError(r.op, ErrDiskMismatch, err, "a line of signatures.jsonl is refused by its reader")
		}
		planned, ok := p.Signatures[i].(map[string]any)
		if !ok {
			return nil, r.mismatch("signature %d of the plan is not an object", i+1)
		}
		if n, _ := planned["n"].(int64); n != int64(i)+1 || l.N != int64(i)+1 {
			return nil, r.mismatch("signature %d: the numbers of the plan and of the journal are not %d", i+1, i+1)
		}
		if kind, _ := planned["kind"].(string); kind != l.Kind {
			return nil, r.mismatch("signature %d: the kind of the journal is not the kind of the plan", i+1)
		}
		if l.Kind == files.KindPrimarySelfSignature {
			subject, _ := planned["subject"].(string)
			if subject == "" || subjects[subject] {
				return nil, r.mismatch("signature %d: the plan gives no single subject for a self-signature of a primary", i+1)
			}
			subjects[subject] = true
			// The key is held by the label: the subject of a signature on a user ID is the label, a slash and
			// the place of the user ID, so that an adoption has several self-signatures for one label.
			label, _, _ := strings.Cut(subject, "/")
			if key, has := r.selfKeys[label]; has && key != l.Key {
				return nil, r.mismatch("signature %d: the self-signatures of one key are not all made by one key", i+1)
			}
			r.selfKeys[label] = l.Key
		}
		m := maps.Clone(planned)
		if label, byLabel := files.SignerLabel(planned); byLabel {
			// The record keeps the label, as the plan has it: the fingerprint is in the journal and in root.json.
			if (p.CompanyBirth != nil || p.CloudBirth != nil || p.CompanyAdd != nil || p.CompanyRetire != nil) && len(l.Key) != companyKeyDigits(l.Kind) {
				return nil, r.mismatch("signature %d: the key of the journal is not the pin of the X.509 key or the fingerprint of the OpenPGP key that its kind asks", i+1)
			}
			if err := r.labelKey(i+1, label, l.Kind, l.Key); err != nil {
				return nil, err
			}
		} else if key, has := m["key"]; has {
			if k, _ := key.(string); k != l.Key {
				return nil, r.mismatch("signature %d: the key of the journal is not the key of the plan", i+1)
			}
		} else {
			m["key"] = l.Key
		}
		m["signature_sha256"] = l.SignatureSHA256
		out = append(out, m)
	}
	return out, nil
}

// labelledKey is one key of a label. x509 is true for its X.509 key: a signature of an X.509 kind whose key in the
// journal has the 64 digits of an X.509 key. Every other signature is of the other key of the label.
type labelledKey struct {
	label string
	x509  bool
}

// x509Digits is the length of the key of an X.509 key in the journal of signatures.
const x509Digits = 64

// labelKey holds the lines of the signatures of one key of a label to one key of the journal, and that to one key of a
// label.
func (r *recordReader) labelKey(n int, label, kind, key string) error {
	if r.labelKeys == nil {
		r.labelKeys = make(map[labelledKey]string)
	}
	x509Kind := isX509Kind(kind)
	this := labelledKey{label: label, x509: x509Kind && len(key) == x509Digits}
	for other, k := range r.labelKeys {
		if (other == this) != (k == key) {
			return r.mismatch("signature %d: the journal does not give each key that the plan names one key of its own", n)
		}
	}
	r.labelKeys[this] = key
	return nil
}

// isX509Kind reports whether a signature of the kind is made by an X.509 key.
func isX509Kind(kind string) bool {
	switch kind {
	case kindRootCertificate, kindRootRemoval, kindRootList, kindCrossCertificate, kindCRL:
		return true
	}
	return false
}

// companyKeyDigits is the length of the key of a company's signature of the kind in the journal: a pin or a fingerprint.
func companyKeyDigits(kind string) int {
	if isX509Kind(kind) {
		return x509Digits
	}
	return 40
}

// cloudBirths holds the journal of births of a root in the cloud key service to its plan, and what the record says of the keys to the journal.
func (r *recordReader) cloudBirths(b *files.CloudBirthPlan, cloud *files.CloudRoot, lines [][]byte) error {
	born, err := files.ReadCloudBirths(b, lines)
	if err != nil {
		return newError(r.op, ErrDiskMismatch, err, "births.jsonl is not the journal of the birth of the plan")
	}
	if !slices.EqualFunc(born, cloud.Keys, func(k files.CloudBorn, in files.CloudRootKey) bool {
		return k.Purpose == in.Purpose && k.KeyARN == in.KeyARN && k.ReplicaARN == in.ReplicaARN
	}) {
		return newError(r.op, ErrInvalidInput, nil, "the keys that the record is given are not those of births.jsonl")
	}
	r.pins = map[string]string{b.Label: born[0].PublicKeySHA256}
	return nil
}

// cloudSigningKey holds what the caller read of a signing key in the cloud key service to the plan.
func (r *recordReader) cloudSigningKey(p *files.CloudSigningPlan, in *files.CloudSigningKey) error {
	switch {
	case (in != nil) != (p != nil):
		return newError(r.op, ErrInvalidInput, nil, "the record says what was read of a signing key in the cloud key service exactly when the plan binds one")
	case p == nil:
		return nil
	case !files.SessionOfRole(in.RoleSession, p.AdminRole):
		return newError(r.op, ErrInvalidInput, nil, "the session that read the signing key is not one of the admin role of the plan")
	case p.KeyARN != "" && in.KeyARN != p.KeyARN:
		return newError(r.op, ErrInvalidInput, nil, "the signing key that was read is not the one of the plan")
	}
	return nil
}

// cloudSigningBirth holds the journal of births of a signing key in the cloud key service to its plan, and the record to the journal.
func (r *recordReader) cloudSigningBirth(p *files.CloudSigningPlan, rec *files.Record, lines [][]byte) error {
	if rec.Root == nil {
		return newError(r.op, ErrInvalidInput, nil, "a signing key is bound under a main key, and the record names none")
	}
	born, err := files.ReadCloudSigningBirth(p, rec.Root.Label, lines)
	if err != nil {
		return newError(r.op, ErrDiskMismatch, err, "births.jsonl is not the journal of the birth of the plan")
	}
	if born.KeyARN != rec.CloudSigningKey.KeyARN {
		return newError(r.op, ErrInvalidInput, nil, "the signing key that the record is given is not the one of births.jsonl")
	}
	return nil
}

// companyLines takes out of the journal of a company's birth the lines of the deletes, held to the plan, and after the
// line of each backup recovery key the line that says that this key was proven, which must be there. It returns the
// other lines, which are those of the births of the plan.
func (r *recordReader) companyLines(b *files.CompanyBirthPlan, lines [][]byte) ([][]byte, error) {
	var targets []slotTarget
	for _, k := range b.Keys {
		for _, h := range companyHalfBorn(k) {
			targets = append(targets, h.target)
		}
	}
	lines, err := r.deleteLines(targets, lines)
	if err != nil {
		return nil, err
	}
	var born [][]byte
	for i := 0; i < len(lines); i++ {
		born = append(born, lines[i])
		key, err := files.ReadBirthLine(lines[i])
		if err != nil || key.Purpose != port.PurposeBackupRecovery {
			continue // the reader of the births judges it
		}
		var proven *files.BirthLine
		if i+1 < len(lines) {
			proven, err = files.ReadBirthLine(lines[i+1])
		}
		if proven == nil || err != nil || proven.Purpose != files.PurposeRecoveryProven || proven.Label != key.Label ||
			proven.Store != key.Store || proven.Place != key.Place || proven.PublicKeySHA256 != key.PublicKeySHA256 {
			return nil, r.mismatch("births.jsonl does not say after the line of the recovery key of %s that this key was proven", key.Label)
		}
		i++
	}
	return born, nil
}

// labelledKeys holds the keys of the journal of each label whose root.json is among the artifacts, keys that this
// ceremony makes, to that file: the X.509 key to its pin, and the other to its OpenPGP fingerprint.
func (r *recordReader) labelledKeys() error {
	byLabel := func(a, b labelledKey) int {
		return cmp.Or(strings.Compare(a.label, b.label), strings.Compare(r.labelKeys[a], r.labelKeys[b]))
	}
	for _, k := range slices.SortedFunc(maps.Keys(r.labelKeys), byLabel) {
		raw, ok := r.rootJSONs[k.label]
		if !ok {
			continue // a key of an earlier ceremony: check history holds it
		}
		rj, err := files.ReadRootJSON(raw)
		if err != nil {
			return newError(r.op, ErrDiskMismatch, err, "the root.json of the key %s on disk is refused by its reader", jsonset.Quote(k.label))
		}
		switch {
		case k.x509 && rj.X509SPKISHA256 != r.labelKeys[k]:
			return r.mismatch("the root.json of the key %s has another X.509 pin than its lines of signatures.jsonl", k.label)
		case !k.x509 && rj.OpenPGPFingerprint != r.labelKeys[k]:
			return r.mismatch("the root.json of the key %s has another OpenPGP fingerprint than its lines of signatures.jsonl", k.label)
		}
	}
	return nil
}

// artifacts reads each artifact once and lists it with its digest, in the byte order of the path text.
// Every path is judged, with a set of the paths in lower case, before the first file is read.
func (r *recordReader) artifacts(paths []string, rec *files.Record) error {
	sorted := slices.Clone(paths)
	slices.Sort(sorted)
	own := historyDir + "/"
	rec.Artifacts = make([]files.FileRef, 0, len(sorted))
	lower := make(map[string]string, len(sorted))
	for _, p := range sorted {
		if err := files.CheckPath(p); err != nil {
			return newError(r.op, ErrInvalidInput, nil, "the artifact path %s %s", jsonset.Quote(p), err)
		}
		if strings.HasPrefix(strings.ToLower(p), own) {
			return newError(r.op, ErrInvalidInput, nil, "the artifact %s is under history/; the files of a ceremony folder are not artifacts", jsonset.Quote(p))
		}
		key := strings.ToLower(p)
		if first, dup := lower[key]; dup {
			if first == p {
				return newError(r.op, ErrInvalidInput, nil, "the artifact %s is given twice", jsonset.Quote(p))
			}
			return newError(r.op, ErrInvalidInput, nil, "the artifacts %s and %s differ only in the case of letters", jsonset.Quote(first), jsonset.Quote(p))
		}
		lower[key] = p
	}
	r.rootJSONs = make(map[string][]byte)
	for _, p := range sorted {
		b, err := r.read(p, "an artifact")
		if err != nil {
			return err
		}
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: p, SHA256: files.Digest(b)})
		if label, ok := rootJSONLabel(p); ok {
			r.rootJSONs[label] = b
		}
	}
	return nil
}

// rootJSONLabel returns the label of a path of the form roots/<label>/root.json, with the label one
// upper-case letter, and false for any other path.
func rootJSONLabel(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, rootsDir+"/")
	if !ok {
		return "", false
	}
	label, file, ok := strings.Cut(rest, "/")
	if !ok || file != files.RootJSONFile || !isRootLabel(label) {
		return "", false
	}
	return label, true
}

// revocations judges the list of revocations that the caller gives against the plan, the journal of
// signatures and the root.json files that were read back, and sets it in the record. The plan's
// signatures of the kinds primary-revocation and root-removal, each with the digest of its journal
// line, are what the list must be. A list that is not given is refused when the plan has a
// signature of the kind primary-revocation, and leaves the record without the member otherwise.
func (r *recordReader) revocations(given []files.RevocationEntry, rec *files.Record) error {
	type want struct {
		label, reason, journalDigest string
		isSignature                  bool
	}
	var wants []want
	for i, s := range rec.Signatures {
		m, _ := s.(map[string]any)
		kind, _ := m["kind"].(string)
		if kind != files.KindPrimaryRevocation && kind != files.KindRootRemoval {
			continue
		}
		label, _ := m["subject"].(string)
		if !isRootLabel(label) {
			return r.mismatch("signature %d of the plan names no key as its subject", i+1)
		}
		w := want{label: label, reason: files.ReasonRootRemoval}
		if kind == files.KindPrimaryRevocation {
			reason, _ := m["reason"].(string)
			w.reason, w.isSignature = reason, true
			w.journalDigest, _ = m["signature_sha256"].(string)
		}
		wants = append(wants, w)
	}
	hasRevocation := slices.ContainsFunc(wants, func(w want) bool { return w.isSignature })
	if len(given) == 0 {
		if hasRevocation {
			return newError(r.op, ErrInvalidInput, nil, "the plan makes revocation signatures and the record is given no list of them")
		}
		return nil
	}
	if len(given) != len(wants) {
		return newError(r.op, ErrInvalidInput, nil, "the list of revocations has %d entries and the plan has %d signatures of the kinds primary-revocation and root-removal", len(given), len(wants))
	}
	for i, e := range given {
		w := wants[i]
		if e.Label != w.label || e.Reason != w.reason {
			return newError(r.op, ErrInvalidInput, nil, "revocation entry %d is the key %s and the reason %s and the plan's signature there is the key %s and the reason %s", i+1, jsonset.Quote(e.Label), jsonset.Quote(e.Reason), jsonset.Quote(w.label), jsonset.Quote(w.reason))
		}
		if w.isSignature && e.SHA256 != w.journalDigest {
			return newError(r.op, ErrInvalidInput, nil, "revocation entry %d (the key %s, the reason %s) does not hold the digest of the line of signatures.jsonl for that signature", i+1, jsonset.Quote(e.Label), jsonset.Quote(e.Reason))
		}
		raw, ok := r.rootJSONs[e.Label]
		if !ok {
			return newError(r.op, ErrInvalidInput, nil, "revocation entry %d names the key %s and the root.json of that key is not among the artifacts", i+1, jsonset.Quote(e.Label))
		}
		rj, err := files.ReadRootJSON(raw)
		if err != nil {
			return newError(r.op, ErrDiskMismatch, err, "the root.json of the key %s on disk is refused by its reader", jsonset.Quote(e.Label))
		}
		held := rj.RemovalSHA256
		if w.isSignature {
			held = rj.Revocations[e.Reason]
		}
		if rj.Label != e.Label || held != e.SHA256 {
			return newError(r.op, ErrInvalidInput, nil, "revocation entry %d (the key %s, the reason %s) is not the digest that the root.json of that key holds", i+1, jsonset.Quote(e.Label), jsonset.Quote(e.Reason))
		}
	}
	rec.Revocations = slices.Clone(given)
	return nil
}
