package ceremony

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
)

// This file is what a run that signs an intermediate does beside the renewal of the key that signs (company_renew_run.go): it
// writes the files of the answer beside the request, after the trust set and before the record.
//
// A run that stops between them leaves a certificate that a real root signed and that no record lists. Its trust set is dead,
// so it is no answer; close names the file, and the next apply refuses until a person took it out ([noAnswerStands]).

// writeAnswer writes the files of the answer, the certificate first, and reads each back.
func (s *companyRenewRun) writeAnswer() error {
	for _, f := range s.made.Answer {
		s.console.Err("writes: %s", jsonset.EscapeExact(f.Path))
		s.answerTried = true
		if err := s.in.Writer.WriteFile(f.Path, f.Data, fileMode); err != nil {
			return err
		}
		if err := s.verify(f.Path, f.Data); err != nil {
			return err
		}
	}
	return nil
}

// requestStands reads the files of the request again: the record names them, so a record of other files would spoil the history. A
// plain request that got a proof while the card signed is found too.
func (s *companyRenewRun) requestStands() error {
	if err := s.plainStands(); err != nil {
		return err
	}
	for _, f := range s.plan.Plan.Inputs {
		data, err := fsx.ReadFile(s.in.Writer.FS, f.Path)
		if err != nil || files.Digest(data) != f.SHA256 {
			return ownErr(errBundleChanged, "the request changed since the yes: %s is not the file that the plan names", jsonset.EscapeExact(f.Path))
		}
	}
	return nil
}

// recordedRequests is the request of the intermediate as the record holds it, with the files of the answer in made.
func (s *companyRenewRun) recordedRequests(made *CompanyMade) []files.RecordRequest {
	if s.sign == nil {
		return nil
	}
	q := s.sign.recorded
	q.Artifacts = []files.FileRef{}
	for _, f := range made.Answer {
		q.Artifacts = append(q.Artifacts, files.FileRef{Path: f.Path, SHA256: files.Digest(f.Data)})
	}
	return []files.RecordRequest{q}
}

// answerWords says what to give to the service, or "".
func (s *companyRenewRun) answerWords() string {
	switch len(s.made.Answer) {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf("give the service %s its certificate %s, after the trust set is published. It is the whole answer: a plain request gets no result file. "+
			"Where the service needs the certificate of the root too, take it from %s/ca-bundle.pem",
			jsonset.EscapeExact(s.sign.delegation), jsonset.EscapeExact(s.made.Answer[0].Path), s.made.SetDir)
	}
	return fmt.Sprintf("give the service %s its answer, %s and %s, after the trust set is published: the service checks the answer against the new root list",
		jsonset.EscapeExact(s.sign.delegation), jsonset.EscapeExact(s.made.Answer[0].Path), jsonset.EscapeExact(s.made.Answer[1].Path))
}

// crlPublishWords names the CRLs of the new trust set for the words about publishing, or "".
func (s *companyRenewRun) crlPublishWords() string {
	var names []string
	for _, f := range s.made.Files {
		if name := strings.TrimPrefix(f.Path, s.made.SetDir+"/"); strings.HasPrefix(name, "crl-") {
			names = append(names, s.made.SetDir+"/"+name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return ", with " + strings.Join(names, " and ") + " (what the root revoked)"
}

// leftAnswer are the files of the answer that stand after a run that stopped, with their digests; the plan names their paths. A
// file that cannot be read has no digest.
func leftAnswer(fsys fsx.FS, p *files.Plan) []files.FileRef {
	if p == nil || p.Intermediate == nil {
		return nil
	}
	var out []files.FileRef
	dir := "requests/" + p.Intermediate.Stem
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		return nil
	}
	for _, path := range p.Intermediate.Writes {
		if !slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return dir+"/"+e.Name() == path }) {
			continue
		}
		ref := files.FileRef{Path: path}
		if data, err := fsx.ReadFile(fsys, path); err == nil {
			ref.SHA256 = files.Digest(data)
		}
		out = append(out, ref)
	}
	return out
}

// leftAnswerStop says what a run that stops leaves of its answer, or "": when no file of it stands, or when the record stands,
// which lists both.
func (s *companyRenewRun) leftAnswerStop() string {
	if !s.answerTried || s.record == written {
		return ""
	}
	left := leftAnswer(s.in.Writer.FS, s.plan.Plan)
	if len(left) == 0 {
		return ""
	}
	var names []string
	for _, f := range left {
		names = append(names, jsonset.EscapeExact(f.Path))
	}
	when := "it is no answer"
	if s.record == writeTried {
		when = "if record.json does not stand, it is no answer"
	}
	return fmt.Sprintf("%s stands: %s, and after the close it has to be taken out of the bundle before the next apply; delete nothing else by hand", strings.Join(names, " and "), when)
}

// leftAnswerWords says what a stopped run left of its answer and what to do with it. It is empty when nothing stands.
func leftAnswerWords(left []files.FileRef) []string {
	if len(left) == 0 {
		return nil
	}
	lines := []string{"the stopped run left files of an answer beside the request. They are no answer: the certificate in them was signed by the real root, no record lists it, and it is not to be given to anybody"}
	for _, f := range left {
		digest := "it cannot be read"
		if f.SHA256 != "" {
			digest = "digest " + f.SHA256
		}
		lines = append(lines, "  "+jsonset.EscapeExact(f.Path)+", "+digest)
	}
	return append(lines, "take these files out of the bundle before the next apply, and keep them apart: no ceremony replaces a file, and the next one refuses while they stand")
}
