package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
)

// This file is the words of a stop of a company's birth: what stands on the cards and on the disk, and what to do next. They promise no more
// than what the close of an attempt does.

// stopCompany is the stop of a step of a company's birth. It is a [*StoppedError] whatever the cause is.
func (s *companyRun) stopCompany(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	s.probeCompany()
	parts := []string{fmt.Sprintf("the ceremony history/%s stopped at %s: %s", jsonset.EscapeExact(s.plan.Name), step, causeText(err)),
		s.cardWords(), s.diskWords(), s.outsideWords(), s.softwareWords(), "nothing is published", "nothing was retried: delete nothing by hand", s.nextWords(), s.stoppedAddWords()}
	if s.shown && s.record != written {
		parts = append(parts, s.sheetsWords())
	}
	msg := strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), "; ")
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: s.attempt != notWritten && s.record != written, Msg: jsonset.Escape(msg), err: err}
}

// probeCompany looks at the disk for what a failed write leaves open.
func (s *companyRun) probeCompany() {
	look := func(state *int, name string) {
		if *state != writeTried {
			return
		}
		switch _, err := fsx.ReadFile(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+name); {
		case err == nil:
			*state = written
		case errors.Is(err, fs.ErrNotExist):
			*state = notWritten
		}
	}
	look(&s.attempt, files.AttemptFile)
	look(&s.record, files.RecordFile)
	if s.prep == nil {
		return
	}
	// a sealed file whose write was only tried: it is not there, it is the one that was sealed, or it is another
	s.prep.sealed = slices.DeleteFunc(s.prep.sealed, func(f companySealed) bool {
		if f.file != writeTried || f.misnamed {
			return false
		}
		_, err := fsx.ReadFile(s.in.Writer.FS, f.ref.Path)
		return errors.Is(err, fs.ErrNotExist)
	})
	for i := range s.prep.sealed {
		f := &s.prep.sealed[i]
		if f.file != writeTried || f.misnamed {
			continue
		}
		switch data, err := fsx.ReadFile(s.in.Writer.FS, f.ref.Path); {
		case err != nil:
		case files.Digest(data) == f.ref.SHA256:
			f.file = written
		default:
			f.misnamed = true
		}
	}
}

// cardWords says what stands on the cards, and which signatures were made.
func (s *companyRun) cardWords() string {
	var words []string
	m := s.keys
	if m != nil {
		for _, d := range m.Deleted {
			words = append(words, fmt.Sprintf("the half-born key in slot %s of the card %s was deleted", jsonset.EscapeExact(d.Slot), jsonset.EscapeExact(d.Card)))
		}
		if d := m.DeleteUnknown; d != nil {
			words = append(words, fmt.Sprintf("it is not known whether the key in slot %s of the card %s was deleted",
				jsonset.EscapeExact(d.Slot), jsonset.EscapeExact(d.Card)))
		}
		for _, k := range m.Keys {
			at := "slot " + jsonset.EscapeExact(k.Slot) + " of the card " + jsonset.EscapeExact(k.Card) + ", serial " + jsonset.EscapeExact(k.Serial)
			what := "the " + companyKind(k.Purpose) + " of the label " + jsonset.EscapeExact(k.Label)
			switch k.Stands {
			case CompanyKeyExists:
				words = append(words, what+" exists in "+at+", public key SHA-256 "+k.Pin)
			case CompanyKeyMayExist:
				words = append(words, what+" may exist in "+at)
			default:
				words = append(words, "the certificate that marks "+at+" may stand, and "+what+" was not made")
			}
		}
		if m.Unknown != "" {
			words = append(words, "it is not known whether this happened: "+m.Unknown)
		}
	}
	if len(words) == 0 {
		words = append(words, "no key was made or deleted on a root card")
	}
	if n := len(s.lines); n > 0 {
		words = append(words, plural(int64(n), "signature was made", "signatures were made"))
	}
	if x := s.current; x != nil {
		words = append(words, fmt.Sprintf("signature %d may have been made", x.N))
	}
	return strings.Join(words, ", ")
}

// diskWords says what stands in the bundle.
func (s *companyRun) diskWords() string {
	name := "history/" + jsonset.EscapeExact(s.plan.Name)
	switch {
	case s.record == written:
		return name + " holds the whole ceremony"
	case s.attempt == notWritten:
		return "the plan folder " + name + " may hold some or all of its files, and no attempt was written"
	case s.attempt == writeTried:
		return "the plan folder " + name + " stands, and attempt.json may or may not stand in it"
	}
	words := []string{name + " holds an attempt that is open, and no record"}
	if s.prep != nil {
		for _, f := range s.prep.sealed {
			path := jsonset.EscapeExact(f.ref.Path)
			switch {
			case f.misnamed:
				words = append(words, "the file "+path+" stands and is not what was sealed")
			case f.file == written:
				words = append(words, "the sealed file "+path+" stands")
			default:
				words = append(words, "the sealed file "+path+" may stand")
			}
		}
	}
	if s.bundleTried {
		words = append(words, "files under roots/ and trust/ may stand, which no record lists, so they are not trust")
	}
	if s.scriptTried {
		words = append(words, "transcript.txt may stand")
	}
	if s.record == writeTried {
		words = append(words, "record.json may or may not stand")
	}
	return strings.Join(words, ", ")
}

// outsideWords says which files of this run stand in the folder outside the bundle.
func (s *companyRun) outsideWords() string {
	if s.made == nil {
		if len(s.lines) == 0 && s.current == nil {
			return ""
		}
		if s.birth.CertificateOnly {
			return "no removal authorisation was written: those that were signed are lost with this run"
		}
		return "no revocation file and no removal authorisation was written: those that were signed are lost with this run"
	}
	words := s.outside.words(s.outsideFiles(), s.record == written)
	if s.add != nil {
		words = strings.NewReplacer("a birth", "a run", "this birth", "this run").Replace(words)
	}
	if s.birth.CertificateOnly {
		// the folder of a certificate root takes removal authorisations alone
		words = strings.ReplaceAll(words, "revocation file", "removal authorisation")
	}
	return words
}

// nextWords says what to do next.
func (s *companyRun) nextWords() string {
	name := jsonset.EscapeExact(s.plan.Name)
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\""
	switch {
	case s.record == written:
		return "the ceremony has its record: run ritueel check history and read what it says"
	case s.record == writeTried:
		return "if record.json stands, it closes the attempt, and ritueel check history says so; keep the bundle as it is"
	case s.attempt == notWritten:
		return "no attempt was opened, so nothing needs closing; run ritueel apply again"
	case s.attempt == writeTried:
		return "if attempt.json stands, " + closing + "; if not, run ritueel apply again"
	case s.prep != nil && slices.ContainsFunc(s.prep.sealed, func(f companySealed) bool { return f.misnamed }):
		// no record can list such a file, and the card keeps the secrets of its answer
		return "move the file that is not what was sealed out of the bundle and keep it, then " + closing + "; then make a new plan"
	}
	return closing + "; then make a new plan"
}
