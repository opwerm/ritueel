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
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether a request of a second bundle for the secrets of a root card waits for its answer
// (record 0003, rules 9 and 27).

// AnswersCardSecrets reports whether the plan that this Found makes answers a request for card secrets.
func (f *Found) AnswersCardSecrets() bool { return f != nil && f.cardAnswer != nil }

// dueCardAnswer is a request for card secrets that has no answer, and the card file of this bundle that answers it.
type dueCardAnswer struct {
	name    string
	request files.CardSecretsRequest
	ref     files.FileRef
	card    *wanted.Card
	sealed  personalstate.SealedRootCard
}

// planCardAnswer turns found into the answer to the first request by name that is due, when there is nothing else to apply. It comes after every
// other plan: while other work is due, or for the requests after the first, a note says that they wait. A request that cannot be answered refuses
// the apply only when no other can be planned.
func planCardAnswer(found *Found, fsys fsx.FS, cardFiles []*wanted.Card, facts *personalstate.Facts) error {
	folders, err := listRequests(fsys)
	if err != nil {
		return err
	}
	var due []*dueCardAnswer
	var refusals []error
	var refusedNames []string
	note := func(name, what string) {
		found.Notes = append(found.Notes, "the request for card secrets requests/"+jsonset.EscapeExact(name)+" "+what)
	}
	for _, name := range folders.cardSecrets {
		d, answeredBy, err := dueCardAnswerOf(fsys, name, found.Root, cardFiles, facts)
		switch {
		case err != nil:
			refusals, refusedNames = append(refusals, err), append(refusedNames, name)
		case d != nil:
			due = append(due, d)
		case answeredBy != "":
			note(name, "was answered by the ceremony history/"+jsonset.EscapeExact(answeredBy)+". For a second answer, in the asking bundle: raise "+
				"admin_pin_generation in its card file, move its folder requests/"+jsonset.EscapeExact(name)+" out and keep it, and run apply, "+
				"which writes a new request. Copy that over the request here, delete the old answer here if it stands, and run apply")
		}
	}
	busy := len(found.Applies) > 0
	if !busy && len(due) == 0 {
		if len(refusals) > 0 {
			return refusals[0]
		}
		return nil
	}
	for i, d := range due {
		if busy || i > 0 {
			note(d.name, "waits for its answer: run apply again after this ceremony")
		}
	}
	for i, err := range refusals {
		note(refusedNames[i], "is not answered: "+strings.TrimSuffix(err.Error(), "; nothing was written"))
	}
	if busy {
		return nil
	}
	d := due[0]
	_, answer, err := files.CardSecretsRequestPaths(d.name)
	if err != nil {
		return err
	}
	// the plan of an answer leaves nothing out, so what the other work left out is said beside it
	for _, l := range found.LeavesOut {
		found.Notes = append(found.Notes, "left out "+jsonset.EscapeExact(l.Object)+": "+jsonset.Escape(l.Reason))
	}
	found.LeavesOut = nil
	found.Applies = []Change{{Change: files.ChangeAnswerCardSecrets, Object: files.CardObjectPrefix + d.card.Name}}
	found.cardAnswer = &files.CardSecretsAnswerPlan{Card: d.card.Name, Serial: d.request.Serial, ForCard: d.request.Card,
		Generation: d.request.Generation, Source: d.sealed.File, Request: d.ref, Writes: answer, Needs: files.NeedsOfCardSecretsAnswer()}
	found.Wanted = []wanted.File{found.Settings.File, d.card.File}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	return nil
}

// dueCardAnswerOf reads the folder requests/<name>: nil and no error when nothing is to be done. An answer that a record names is done, also when
// it was deleted since, and answeredBy is then the ceremony of that record.
func dueCardAnswerOf(fsys fsx.FS, name string, root *wanted.Root, cardFiles []*wanted.Card, facts *personalstate.Facts) (due *dueCardAnswer, answeredBy string, _ error) {
	request, answer, err := files.CardSecretsRequestPaths(name)
	if err != nil {
		return nil, "", err
	}
	data, err := fsx.ReadFileMax(fsys, request, files.MaxCardSecretsRequestSize)
	if err != nil {
		return nil, "", refused(ReasonRequestRefused, "the file %s cannot be read, or is longer than a request: take it again from the second bundle",
			jsonset.EscapeExact(request))
	}
	r, err := files.ReadCardSecretsRequest(name, data)
	if err != nil {
		return nil, "", refused(ReasonRequestRefused, "the file %s is not a request for card secrets: %s; take it again from the second bundle",
			jsonset.EscapeExact(request), jsonset.Escape(err.Error()))
	}
	d := &dueCardAnswer{name: name, request: r, ref: files.FileRef{Path: request, SHA256: files.Digest(data)}}
	stands, err := fsx.ReadFile(fsys, answer)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		i := slices.IndexFunc(facts.CardAnswers, func(a personalstate.AnsweredCardSecrets) bool { return a.RequestSHA256 == d.ref.SHA256 })
		if i >= 0 {
			return nil, facts.CardAnswers[i].Ceremony, nil
		}
	case err != nil:
		return nil, "", refused(ReasonRequestRefused, "the answer %s cannot be read: move it out of the bundle and keep it, then run apply again",
			jsonset.EscapeExact(answer))
	default:
		digest := files.Digest(stands)
		i := slices.IndexFunc(facts.CardAnswers, func(a personalstate.AnsweredCardSecrets) bool { return a.AnswerSHA256 == digest })
		switch {
		case i < 0:
			return nil, "", refused(ReasonRequestRefused, "the answer %s stands, and no record names it: delete it, then run apply again",
				jsonset.EscapeExact(answer))
		case facts.CardAnswers[i].RequestSHA256 != d.ref.SHA256:
			return nil, "", refused(ReasonRequestRefused, "the answer %s is the one that history/%s records for an earlier request: delete it, then run apply again",
				jsonset.EscapeExact(answer), jsonset.EscapeExact(facts.CardAnswers[i].Ceremony))
		}
		return nil, facts.CardAnswers[i].Ceremony, nil
	}
	asked := ""
	if i := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.SerialKey() == r.Serial }); i >= 0 {
		asked = jsonset.EscapeExact(cardFiles[i].Name)
	}
	s, known := facts.RootCards[r.Serial]
	switch {
	case !known || s.Current == nil && len(s.Stopped) == 0:
		return nil, "", refused(ReasonCardUnknown, "%s asks for %s, and this bundle has not adopted it as a root card: %s",
			jsonset.EscapeExact(request), theCard(asked), jsonset.Escape(notAdoptedYet(root, r.Serial, cardFiles, s)))
	case s.Current == nil:
		return nil, "", refused(ReasonCardUnknown, "%s asks for %s, whose adoption as a root card stopped: %s",
			jsonset.EscapeExact(request), theCard(asked), jsonset.Escape(notAdoptedYet(root, r.Serial, cardFiles, s)))
	}
	i := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == s.Current.Card && c.SerialKey() == r.Serial })
	if i < 0 {
		return nil, "", refused(ReasonCardUnknown, "%s asks for a root card that this bundle adopted under the name %s, and want/cards/%s.yaml is not of that card",
			jsonset.EscapeExact(request), jsonset.EscapeExact(s.Current.Card), jsonset.EscapeExact(s.Current.Card))
	}
	d.card, d.sealed = cardFiles[i], *s.Current
	return d, "", nil
}

// notAdoptedYet says what a person does before a request for the secrets of a card that this bundle has not adopted is
// answered.
func notAdoptedYet(root *wanted.Root, serial string, cardFiles []*wanted.Card, s personalstate.RootCardSealed) string {
	i := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.SerialKey() == serial })
	if i < 0 {
		return "when it is your card and no other bundle adopted it, write its card file in " + wanted.CardsDir + " here, without other_rows, and run apply again, which adopts the card first"
	}
	if why := askedCardProblem(root, cardFiles[i], s); why != "" {
		return "the file " + cardFiles[i].File.Path + " is there, and " + why
	}
	return "its adoption comes first, from " + cardFiles[i].File.Path + "; run apply again after it"
}

// cardAnswerSource is what the history says of the sealed file that the answer is made from.
func cardAnswerSource(facts *personalstate.Facts, a *files.CardSecretsAnswerPlan) (personalstate.SealedRootCard, error) {
	if s := facts.RootCards[a.Serial].Current; s != nil && s.File == a.Source {
		return *s, nil
	}
	return personalstate.SealedRootCard{}, fmt.Errorf("the sealed file that the plan opens is not the one of the card now; nothing was written")
}
