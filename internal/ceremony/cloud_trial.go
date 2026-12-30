package ceremony

import (
	"maps"
	"path"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
)

// This file is the trial of the record. A signature of a root cannot be taken back, so a run with a root in the cloud key service makes its record
// once before the service is asked for the first one: from the files that stand, and from files made up in memory for those that the run has yet to
// write. Whoever refuses the record at the end (its form, the plan, the copies, the journals, the request) refuses it here, and nothing was signed.
//
// The trial cannot see what is not there yet: a disk that gets full, or a file that changes later. The run on root cards has no trial.

// trialSetDigits stand for the digits of a trust set's name, which come from a list that is not signed yet.
const trialSetDigits = "00000000"

// trialSignature is a signature that is not made yet, as its line in the journal will name it.
type trialSignature struct {
	n         int64
	kind, key string
	// sha stands for the digest of the signature.
	sha string
}

// trialDigest stands for the digest of a signature that is not made yet. Each name has its own.
func trialDigest(name string) string { return digestHex([]byte("ritueel: not made yet: " + name)) }

// trialPath is a path of the plan with a made-up name for the trust set, whose name the plan leaves open.
func trialPath(p string) string { return strings.Replace(p, "-*/", "-"+trialSetDigits+"/", 1) }

// trialFiles are the files that the plan writes at these paths, with made-up content.
func trialFiles(paths []string) []CompanyFile {
	var out []CompanyFile
	for _, p := range paths {
		p = trialPath(p)
		out = append(out, CompanyFile{Path: p, Data: []byte("not made yet: " + p)})
	}
	return out
}

// trialRecord makes the record from in, on the bundle as it would stand with the signatures and with the files of planned. state is what the folder of
// the ceremony is now.
func (r *run) trialRecord(in RecordIn, state folderState, signatures []trialSignature, planned map[string][]byte) error {
	dir := historyDir + "/" + r.plan.Name + "/"
	view := &plannedFS{in: r.in.Writer.FS, files: maps.Clone(planned)}
	script, err := r.console.Transcript()
	if err != nil {
		return ownErr(err, "a line could not be shown")
	}
	view.files[dir+files.TranscriptFile] = script
	var journal []byte
	for _, x := range signatures {
		line, err := (&files.SignatureLine{At: r.confirmed, N: x.n, Kind: x.kind, Key: x.key, SignatureSHA256: x.sha}).Canonical()
		if err != nil {
			return ownErr(err, "the line of signature %d could not be written: %s", x.n, causeText(err))
		}
		journal = append(append(journal, line...), '\n')
	}
	view.files[dir+files.SignaturesFile] = journal
	_, err = r.folder.preview(in, view, state)
	return err
}

// takesFiles refuses a folder of the bundle whose permissions let nobody write into it. One that is not there yet is made by the run.
func (r *run) takesFiles(dir string) error {
	name := path.Base(dir)
	ents, err := fsx.ReadDir(r.in.Writer.FS, path.Dir(dir)) // "." is the bundle
	if err != nil {
		return ownErr(err, "the folder of %s/ cannot be listed", jsonset.EscapeExact(dir))
	}
	for _, e := range ents {
		if e.Name() != name {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return ownErr(err, "the folder %s/ cannot be looked at", jsonset.EscapeExact(dir))
		}
		if info.Mode().Perm()&0o200 == 0 {
			return ownf("the folder %s/ cannot be written", jsonset.EscapeExact(dir))
		}
	}
	return nil
}

// untried says that nothing was signed, because the end of the ceremony would fail.
func untried(err error) error {
	if err == nil {
		return nil
	}
	return ownErr(err, "the record of this ceremony could not be written at its end, so nothing was signed: %s", causeText(err))
}

// trial makes the record of the run before its attempt. A root on cards has none.
func (s *companyRenewRun) trial() error {
	if !s.inCloud() {
		return nil
	}
	return untried(s.tryRecord())
}

func (s *companyRenewRun) tryRecord() error {
	made := &CompanyMade{Files: trialFiles(s.plan.Plan.Renewal.Writes)}
	folders := []string{trustDir}
	if in := s.plan.Plan.Intermediate; in != nil {
		made.Answer = trialFiles(in.Writes)
		folders = append(folders, path.Dir(in.Writes[0]))
	}
	for _, dir := range folders {
		if err := s.takesFiles(dir); err != nil {
			return err
		}
	}
	attempt := files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, Root: s.due.label, StartedAt: s.confirmed}
	text, err := attempt.Canonical()
	if err != nil {
		return ownErr(err, "the attempt could not be written: %s", causeText(err))
	}
	dir := historyDir + "/" + s.plan.Name + "/"
	planned := map[string][]byte{dir + files.AttemptFile: text, dir + files.BirthsFile: {}}
	for _, f := range append(made.Files, made.Answer...) {
		planned[f.Path] = f.Data
	}
	var signatures []trialSignature
	for _, x := range s.plan.CompanyRenewal {
		signatures = append(signatures, trialSignature{n: x.N, kind: x.Kind, key: x.Key, sha: trialDigest(x.Kind)})
	}
	in, err := s.recordIn(made, s.confirmed, s.confirmed)
	if err != nil {
		return err
	}
	return s.trialRecord(in, statePlanned, signatures, planned)
}

// takesBundle refuses folders of the bundle that take no file, before a key is made.
func (s *cloudRun) takesBundle() error {
	for _, dir := range []string{rootsDir, trustDir} {
		if err := s.takesFiles(dir); err != nil {
			return untried(err)
		}
	}
	return nil
}

// trial makes the record of the birth after its keys were made and checked: what was read of the keys is a part of the record.
func (s *cloudRun) trial() error { return untried(s.tryRecord()) }

func (s *cloudRun) tryRecord() error {
	x := s.key(port.PurposeX509Root)
	if x == nil {
		return ownf("the keys of the root are not whole")
	}
	made := &CompanyMade{Outside: []CompanyFile{{Path: x.pin + ".removal.jws", Data: []byte("not made yet")}}}
	for _, f := range trialFiles(s.birth.Writes) {
		if strings.HasPrefix(f.Path, trustDir+"/") {
			made.Files = append(made.Files, f)
		}
	}
	signed := map[[3]string]string{}
	var signatures []trialSignature
	for _, c := range planCompanySignatures([]string{s.birth.Label}, *s.plan.Plan.TrustSequence, s.birth.CertificateOnly) {
		k := s.key(c.Purpose)
		if k == nil {
			return ownf("signature %d is of no made key", c.N)
		}
		sha := trialDigest(c.Kind + " " + c.Reason)
		signed[[3]string{c.Label, c.Kind, c.Reason}] = sha
		signatures = append(signatures, trialSignature{n: int64(c.N), kind: c.Kind, key: k.name, sha: sha})
	}
	about, bundle, err := s.describe(made, signed)
	if err != nil {
		return err
	}
	planned := map[string][]byte{}
	for _, f := range bundle {
		planned[f.Path] = f.Data
	}
	return s.trialRecord(s.recordIn(about, bundle, s.confirmed), stateStarted, signatures, planned)
}
