package ceremony

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/recoverypair"
)

// This file is the paper half of each backup recovery key of a company's birth (record 0015): a seed is made, shown once
// and typed back twice. It happens before the attempt, so a wrong paper costs no key. A seed, a line of it and what the
// person types go to the screen of the paper only: never to the console, an error, a journal or a file.

// PaperScreen is the alternate screen of the terminal, on which a paper is shown and typed back.
type PaperScreen interface {
	// Page clears the screen and writes the text.
	Page(text []byte) error
	// Say writes the text below what stands.
	Say(text []byte) error
	// ReadLine returns a typed line without its ending, as bytes that the caller wipes. The end of the input and an
	// interrupt are errors.
	ReadLine() ([]byte, error)
	// Close clears the screen and leaves it. It is safe to call twice.
	Close() error
}

// CompanyPaperPrompts is what a birth with backup recovery keys needs of the terminal.
type CompanyPaperPrompts interface {
	// CheckPaperScreen refuses a terminal that is none, or that has no alternate screen. It asks nothing.
	CheckPaperScreen() error
	// PaperScreen switches to the alternate screen.
	PaperScreen(ctx context.Context) (PaperScreen, error)
}

const (
	// paperNew is what the person types in the place of a line to throw the paper away.
	paperNew = "new"

	// sheetsWords are the last words of a birth that stopped after a paper was shown, and of its close. The first part alone
	// is for a stopped adding of a root key, after which no birth follows.
	sheetsDeadWords = "destroy the sheets of this run: they open nothing"
	sheetsWords     = sheetsDeadWords + ", and the next birth makes new ones"

	// paperMinutes is an estimate of the time for the paper of one key.
	paperMinutes = 10
)

// errPaperNew says that the person threw the paper away.
var errPaperNew = errors.New("the paper was thrown away")

// companyRecovery reports whether the birth makes backup recovery keys.
func companyRecovery(b *files.CompanyBirthPlan) bool {
	return slices.ContainsFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.Slots.BackupRecovery != "" })
}

// checkPaperScreen refuses a birth with recovery keys on a terminal that cannot show a paper, before any question.
func (s *companyRun) checkPaperScreen() error {
	if !companyRecovery(s.birth) {
		return nil
	}
	if err := guardPrompt(s.input.Prompts.CheckPaperScreen); err != nil {
		what := "birth"
		if s.add != nil {
			what = "ceremony"
		}
		return &UsageError{Msg: "this " + what + " shows the paper of each recovery key on the alternate screen of a terminal, and this one cannot: " +
			jsonset.Escape(causeText(err)) + "; nothing was written"}
	}
	return nil
}

// makePapers makes the pair in software, then the paper of each recovery key, one label after the other, and keeps the typed seed of each.
func (s *companyRun) makePapers() error {
	if !companyRecovery(s.birth) {
		return nil
	}
	s.console.Err("next: the papers of the recovery keys, one for each key. Have two sheets of paper and a pen ready for each paper")
	s.console.Err("write each paper by hand, two copies; never print or photograph it. Writing and typing back takes about %d minutes for each key",
		paperMinutes)
	s.console.Err("each paper is shown once, on the alternate screen of this terminal; no line of it enters the transcript")
	s.seeds = map[string][]byte{}
	// before the first paper: a pair in software that cannot be made costs no sheet
	// A pair that is taken over was opened and tested with the passphrases.
	switch {
	case s.add != nil: // a company has its pair from its birth
	case s.birth.TakesSoftwarePair():
		if s.soft = s.prep.taken; s.soft == nil {
			return ownf("the pair in software that this birth takes over was not opened; nothing was written")
		}
	default:
		if err := guardMake("backup recovery pair in software", s.makeSoftwarePair); err != nil {
			return err
		}
	}
	for _, k := range s.birth.Keys {
		if k.Slots.BackupRecovery == "" {
			continue
		}
		if err := s.stands(); err != nil {
			return err
		}
		if err := guardMake("paper of a recovery key", func() error { return s.paper(k.Label) }); err != nil {
			return err
		}
	}
	return nil
}

// stands is the look at the context and at the console before a paper.
func (s *companyRun) stands() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	return s.checkConsole()
}

// paper shows the paper of the label and reads it back, until one seed is typed right twice.
func (s *companyRun) paper(label string) (err error) {
	name := jsonset.EscapeExact(label)
	// the cause is kept for errors.Is and is not shown
	failed := func(cause error) error {
		if ended := s.ctx.Err(); ended != nil {
			return ended
		}
		return ownErr(cause, "the paper of the recovery key %s was not typed back: the input ended, it was interrupted, or the screen failed, "+
			"so the run stopped; nothing was written", name)
	}
	screen, err := s.input.Prompts.PaperScreen(s.ctx)
	if err != nil || isNilValue(screen) {
		return failed(err)
	}
	defer func() {
		// an interrupt between the last line and the end of the screen stops the run too
		if closed := screen.Close(); closed != nil && err == nil {
			err = failed(closed)
		}
	}()
	before := ""
	for {
		seed, err := s.onePaper(screen, label, before)
		switch {
		case errors.Is(err, errPaperNew):
			s.console.Err("the paper of the recovery key %s is thrown away: destroy both sheets of it", name)
			before = "That paper is thrown away: destroy both of its sheets. A new one follows.\n\n"
			continue
		case err != nil:
			return failed(err)
		}
		head, err := recoverypair.HeadOf(label, seed)
		if err != nil {
			recoverypair.Wipe(seed)
			return ownErr(err, "the typed paper of the key %s is not a seed", name)
		}
		s.seeds[label] = seed
		// the last line of the head is "public half: " and eight characters, none of which is secret
		s.console.Err("done: the paper of the recovery key %s was typed back, both copies fit; %s", name,
			head[strings.LastIndex(strings.TrimSuffix(head, "\n"), "\n")+1:len(head)-1])
		return nil
	}
}

// onePaper makes a seed, shows its paper once and returns the typed seed of the second copy. The seed that was made is
// wiped on return.
func (s *companyRun) onePaper(screen PaperScreen, label, before string) ([]byte, error) {
	seed := make([]byte, recoverypair.SeedSize)
	defer recoverypair.Wipe(seed)
	_, _ = rand.Read(seed) // never fails
	head, err := recoverypair.HeadOf(label, seed)
	if err != nil {
		return nil, err
	}
	lines, err := recoverypair.Lines(seed)
	if err != nil {
		return nil, err
	}
	defer recoverypair.Wipe(lines...)
	name := jsonset.EscapeExact(label)
	if err := screen.Page(fmt.Appendf(nil, "%sThe paper of the recovery key %s.\nHave two sheets of paper and a pen ready. Write the paper by hand, two copies.\n"+
		"Never print or photograph it. Writing and typing it back takes about %d minutes.\nIt is shown once. Press Enter to see it: ",
		before, name, paperMinutes)); err != nil {
		return nil, err
	}
	if err := waitEnter(screen); err != nil {
		return nil, err
	}
	// one buffer of a fixed size, so that no copy of a line stays behind
	page := make([]byte, 0, 1024)
	defer recoverypair.Wipe(page[:cap(page)])
	page = append(append(page, head...), '\n')
	for i, line := range lines {
		page = append(append(append(strconv.AppendInt(page, int64(i+1), 10), ' ', ' '), line...), '\n')
	}
	page = append(page, "\nWrite the head and all 8 lines on each of the two sheets.\nWhen both copies are written, press Enter. The paper is not shown again: "...)
	// from here on somebody may have written it down
	s.shown = true
	if err := screen.Page(page); err != nil {
		return nil, err
	}
	if err := waitEnter(screen); err != nil {
		return nil, err
	}
	first, err := typeCopy(screen, name, 1, seed)
	if err != nil {
		return nil, err
	}
	recoverypair.Wipe(first)
	return typeCopy(screen, name, 2, seed)
}

func waitEnter(screen PaperScreen) error {
	line, err := screen.ReadLine()
	recoverypair.Wipe(line)
	return err
}

// typeCopy reads the eight lines of one copy, until the whole copy is the seed. A wrong line is named at once.
func typeCopy(screen PaperScreen, name string, number int, seed []byte) (typed []byte, err error) {
	title := fmt.Sprintf("Recovery key %s, copy %d: type the 8 lines from your sheet. Type %s to throw this paper away.\n", name, number, paperNew)
	note := ""
	out := make([]byte, 0, recoverypair.SeedSize)
	defer func() {
		if err != nil {
			recoverypair.Wipe(out[:cap(out)])
		}
	}()
	for {
		out = out[:0]
		if err := screen.Page([]byte(note + title)); err != nil {
			return nil, err
		}
		for line := 1; line <= recoverypair.LineCount; {
			if err := screen.Say(fmt.Appendf(nil, "line %d: ", line)); err != nil {
				return nil, err
			}
			entry, err := screen.ReadLine()
			if err != nil {
				recoverypair.Wipe(entry)
				return nil, err
			}
			if bytes.EqualFold(bytes.TrimSpace(entry), []byte(paperNew)) {
				recoverypair.Wipe(entry)
				return nil, errPaperNew
			}
			data, wrong := recoverypair.ReadLine(line, entry)
			recoverypair.Wipe(entry)
			if wrong != nil {
				// fixed words: the text of the refusal quotes a character that was typed
				why := "its check digits do not fit"
				switch {
				case errors.Is(wrong, recoverypair.ErrLength):
					why = "it has not 16 characters"
				case errors.Is(wrong, recoverypair.ErrCharacter):
					why = "it has a character that the line cannot have (no U; the first character is 0 to 9 or A to F)"
				}
				if err := screen.Page(fmt.Appendf(nil, "%sLine %d is wrong: %s. Compare it with the other copy and type it again, or type %s.\n",
					title, line, why, paperNew)); err != nil {
					return nil, err
				}
				continue
			}
			out = append(out, data...)
			recoverypair.Wipe(data)
			line++
		}
		// the whole copy: the check digits and the public half do not see every error
		if subtle.ConstantTimeCompare(out, seed) == 1 {
			return out, nil
		}
		var differ []string
		for i := range recoverypair.LineCount {
			from, to := i*recoverypair.LineSize, (i+1)*recoverypair.LineSize
			if subtle.ConstantTimeCompare(out[from:to], seed[from:to]) != 1 {
				differ = append(differ, strconv.Itoa(i+1))
			}
		}
		recoverypair.Wipe(out)
		note = fmt.Sprintf("Copy %d is not the paper that was shown: line %s differs. Compare with the other copy, and type all 8 lines again,\n"+
			"or type %s.\n\n", number, strings.Join(differ, ", "), paperNew)
	}
}
