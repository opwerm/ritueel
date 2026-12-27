package ceremony

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
)

// This file is what the record of an answer to a request for card secrets says, and what close says of a stopped one.

// cardAnswer fills the member card_secrets_answer of the record from the files that stand: the request, which must be the one of the plan, and the
// answer.
func (r *recordReader) cardAnswer(a *files.CardSecretsAnswerPlan, rec *files.Record) error {
	request, err := r.read(a.Request.Path, "the request for card secrets")
	if err != nil {
		return err
	}
	if files.Digest(request) != a.Request.SHA256 {
		return r.mismatch("the request on disk is not the one that the plan answers")
	}
	answer, err := r.read(a.Writes, "the answer")
	if err != nil {
		return err
	}
	rec.CardSecretsAnswer = &files.CardSecretsAnswer{Card: a.Card, Serial: a.Serial, RequestSHA256: a.Request.SHA256, AnswerSHA256: files.Digest(answer)}
	return nil
}

// answers reports whether the closed ceremony is an answer to a request for card secrets.
func (f *closeFacts) answers() bool { return f.plan.CardSecretsAnswer != nil }

// answerTemporaryWords say that a cut write of the answer at writes may have left a sealed copy of it under a temporary name.
func answerTemporaryWords(writes string) string {
	return "a sealed copy with the card's secrets may lie in " + jsonset.EscapeExact(path.Dir(writes)) + "/ under a temporary name (a name that starts with " +
		fsx.TempPrefix + "): delete it by hand"
}

// mayHoldTemporaryName reports whether the folder dir holds a temporary name, or cannot be listed.
func mayHoldTemporaryName(fsys fsx.FS, dir string) bool {
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	return slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return fsx.HasTempPrefix(e.Name()) })
}

// cardAnswerLines say what the stopped answer was of. close does not look at the answer: it may or may not stand.
func (f *closeFacts) cardAnswerLines() []string {
	a, esc := f.plan.CardSecretsAnswer, jsonset.EscapeExact
	return []string{
		"the stopped ceremony answers " + esc(a.Request.Path) + " with the secrets of the root card " + esc(a.Card),
		"if " + esc(a.Writes) + " stands, delete it by hand: no record names it, and it holds the card secrets",
		answerTemporaryWords(a.Writes),
		"the closing record lists no file",
	}
}

// cardAnswerWayOn says how to go on after the close of an answer.
func (f *closeFacts) cardAnswerWayOn(way *closeWay) []string {
	answer := jsonset.EscapeExact(f.plan.CardSecretsAnswer.Writes)
	lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
	switch {
	case way != nil && way.known && len(way.words) == 0:
		return append(lines, "delete "+answer+" by hand if it stands, then run ritueel apply again in this bundle: it makes a new plan")
	case way != nil && way.known:
		return append(lines, "ritueel apply cannot be run again in this bundle yet: "+strings.Join(way.words, "; "))
	}
	return append(lines, "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says")
}
