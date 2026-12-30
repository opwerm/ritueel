package ceremony

import (
	"bufio"
	"errors"
	"io"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The words of the member by of a confirmation on the command line in the record (docs/reference/ceremony-record.md, "The
// record"). The words of the window are in package files.
const (
	// ConfirmedTyped is a plan that a person confirmed by typing the first eight characters of its
	// digest.
	ConfirmedTyped = files.ConfirmedTyped
	// ConfirmedFlag is a plan that a script confirmed with --confirm and the whole digest.
	ConfirmedFlag = files.ConfirmedFlag
)

// maxTypedLine is the most bytes that the typed line may hold, not counting its line ending: the eight characters
// and room for a mistake, so that a whole digest of 64 characters is a line that is judged and not a failure to read
// one. A line longer than this is not a confirmation (record 0005, rule 9).
const maxTypedLine = 64

// typedLineEnd is the most bytes of the line ending that are read beyond the limit: a carriage return and a line feed.
const typedLineEnd = 2

// typedLength is the number of characters that a person types: the first eight of the digest.
const typedLength = 8

// Confirm is how the plan is confirmed. The zero value is the typed confirmation, which is read only
// from a terminal: a Confirm that holds nothing confirms nothing without a person.
type Confirm struct {
	// Flag is true when the confirmation is the flag --confirm: a script, with the whole digest.
	Flag bool
	// Digest is the value of --confirm. It is read only when Flag is true, and it confirms only when
	// it is exactly the plan digest in 64 lower-case hexadecimal digits: a value that is missing,
	// empty, malformed or wrong is not a confirmation (exit code 5).
	Digest string
	// Window is set when a person says yes in the window of the app. Nothing is read from a terminal then. It does not go
	// together with Flag.
	Window Window
	// said is the word of the record for the yes that the window gave.
	said string
}

// errTwoConfirmations is a caller that gives the flag and the window for one plan.
var errTwoConfirmations = errors.New("ceremony: a plan is confirmed with --confirm or in the window, not with both, and nothing was written")

// by is the word of the record for this confirmation.
func (c Confirm) by() string {
	switch {
	case c.Window != nil:
		return c.said
	case c.Flag:
		return ConfirmedFlag
	}
	return ConfirmedTyped
}

// confirm judges the confirmation against the plan digest, after the plan in words and the digest were
// printed. It returns nil for a confirmation and [ErrNotConfirmed] for anything else, and prints the
// reason on the console first, so a person sees why. It writes no file. A typed confirmation is read
// only when standard input is a terminal (record 0005, rule 9; record 0010, rule 13): a line from a pipe
// is not a person. The typed line is not printed again. What confirmed the plan, the whole digest or the typed
// line, is kept in the run for the make step of an adoption, which holds it to the plan again.
func (r *run) confirm() error {
	c := r.in.Confirm
	out := r.in.Env.Out
	if c.Window != nil {
		if c.Flag {
			return errTwoConfirmations
		}
		if err := r.askWindow(); err != nil {
			return err
		}
		return r.stampConfirmed()
	}
	if c.Flag {
		if c.Digest != r.plan.SHA256 {
			out.Err("not confirmed: --confirm is not the digest of this plan, which is the 64 digits above")
			return ErrNotConfirmed
		}
		out.Err("confirmed with --confirm, the whole plan digest")
		r.confirmedText = c.Digest
		return r.stampConfirmed()
	}
	if !r.in.Env.InIsTerminal || r.in.Env.In == nil {
		out.Err("not confirmed: standard input is not a terminal: a script passes --confirm DIGEST")
		return ErrNotConfirmed
	}
	out.Err("type the first %d characters of the plan digest, and nothing more, and press Enter:", typedLength)
	line, err := readTypedLine(r.in.Env.In)
	if err != nil {
		out.Err("not confirmed: no line of at most %d bytes was read", maxTypedLine)
		return ErrNotConfirmed
	}
	if !typedMatches(line, r.plan.SHA256) {
		out.Err("not confirmed: what was typed is not the first %d characters of the plan digest", typedLength)
		return ErrNotConfirmed
	}
	out.Err("confirmed by typing the first %d characters of the plan digest", typedLength)
	r.confirmedText = line
	return r.stampConfirmed()
}

// readTypedLine reads one line of at most [maxTypedLine] bytes, not counting its line ending, from in and
// returns it without its line feed and without the carriage return before it. At most [maxTypedLine] and
// [typedLineEnd] bytes are taken from in. A line that has no line feed within them or is longer than the limit,
// an empty reader and a reader that fails are errors: a key press that is not a line is not a confirmation.
func readTypedLine(in io.Reader) (string, error) {
	br := bufio.NewReaderSize(io.LimitReader(in, maxTypedLine+typedLineEnd), maxTypedLine+typedLineEnd)
	line, err := br.ReadString('\n')
	if err != nil {
		return "", errors.New("no whole line was read")
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if len(line) > maxTypedLine {
		return "", errors.New("the line is longer than the limit")
	}
	return line, nil
}

// typedMatches reports whether line is the first eight characters of digest, in hexadecimal digits of
// either case and nothing more.
func typedMatches(line, digest string) bool {
	if len(line) != typedLength || len(digest) < typedLength {
		return false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return strings.EqualFold(line, digest[:typedLength])
}

// stampConfirmed takes the time of the confirmation at the confirmation, for the run of an adoption or of a change of the
// adopted key, which asks for passphrases after it and must not date the confirmation at the end of the prompts. The run of
// any other plan takes it when it writes its plan folder, as before.
func (r *run) stampConfirmed() error {
	if r.adopt == nil && r.change == nil {
		return nil
	}
	now, err := r.in.Env.now()
	if err != nil {
		return err
	}
	r.confirmed = timeText(now)
	return nil
}
