package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
)

// This file is the words of a stop of a birth in the cloud key service: which keys stand in the account, what stands on the disk, and what to do next.
// They promise no more than what the close of an attempt does.

// stopCloud is the stop of a step of the birth. It is a [*StoppedError] whatever the cause is.
func (s *cloudRun) stopCloud(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	s.probe()
	parts := []string{fmt.Sprintf("the ceremony history/%s stopped at %s: %s", jsonset.EscapeExact(s.plan.Name), step, causeText(cloudCause(err))),
		s.keyWords(err), s.diskWords(), s.outsideWords(), "nothing is published", "nothing was retried: delete nothing by hand", s.nextWords()}
	msg := strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), "; ")
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: s.attempt != notWritten && s.record != written, Msg: jsonset.Escape(msg), err: err}
}

// cloudCause is the cause that stopped the making of the keys. What it left is said by [cloudRun.keyWords], so it is said once.
func cloudCause(err error) error {
	var stop *cloudroot.StopError
	if errors.As(err, &stop) {
		return fmt.Errorf("%s: %w", stop.Step, stop.Cause)
	}
	return err
}

// probe looks at the disk for what a failed write leaves open.
func (s *cloudRun) probe() {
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
}

// keyWords says which keys stand in the account, and which signatures were made.
func (s *cloudRun) keyWords(err error) string {
	var left []string
	unknown := false
	var stop *cloudroot.StopError
	if errors.As(err, &stop) {
		left, unknown = stop.Left, stop.Unknown
	}
	for _, k := range s.keys {
		left = append(left, k.Born.KeyARN, k.Born.ReplicaARN)
	}
	var words []string
	switch {
	case s.record == written:
	case len(left) > 0:
		words = append(words, "these keys were made, or may have been, and are no root: "+jsonset.Escape(strings.Join(left, " ")))
	case !unknown:
		words = append(words, "no key was made")
	}
	if unknown {
		words = append(words, "one more key may exist whose name did not come back")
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
func (s *cloudRun) diskWords() string {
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
func (s *cloudRun) outsideWords() string {
	if s.made == nil {
		if len(s.lines) == 0 && s.current == nil {
			return ""
		}
		if s.birth.CertificateOnly {
			return "no removal authorisation was written: one that was signed is lost with this run"
		}
		return "no revocation file and no removal authorisation was written: those that were signed are lost with this run"
	}
	words := s.outside.words(s.outsideFiles(), s.record == written)
	if s.birth.CertificateOnly {
		// the folder of a certificate root takes the removal authorisation alone
		words = strings.ReplaceAll(words, "revocation file", "removal authorisation")
	}
	return words
}

// nextWords says what to do next.
func (s *cloudRun) nextWords() string {
	name := jsonset.EscapeExact(s.plan.Name)
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\", which names each key again and says how the holder ends it"
	switch {
	case s.record == written:
		return "the ceremony has its record: run ritueel check history and read what it says"
	case s.record == writeTried:
		return "if record.json stands, it closes the attempt, and ritueel check history says so; keep the bundle as it is"
	case s.attempt == notWritten:
		return "no attempt was opened, so nothing needs closing; run ritueel apply again"
	case s.attempt == writeTried:
		return "if attempt.json stands, " + closing + "; if not, run ritueel apply again"
	}
	return closing + "; then make a new plan"
}
