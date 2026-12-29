package question

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The ends of a question that gave no answer. None of them holds what was typed.
var (
	// ErrNo marks a person who said no. A window that was closed is a no too: [ErrClosed] is one.
	ErrNo = errors.New("question: the person said no")
	// ErrClosed marks a window that has ended, or a browser that has.
	ErrClosed = fmt.Errorf("%w: the window was closed", ErrNo)
	// ErrBusy marks a second question while one is open. Nothing was shown.
	ErrBusy = errors.New("question: another question is open")
	// ErrUnsafe marks a window that may not ask for a secret now. The page says why, and no field was shown, or it
	// was taken away.
	ErrUnsafe = errors.New("question: the window cannot ask for a secret")
	// ErrPlanChanged marks a plan that is not the one that was shown.
	ErrPlanChanged = errors.New("question: the plan changed after it was shown, so nothing starts")
	// ErrWrongName marks a person who typed another name than that of the root, in all the tries.
	ErrWrongName = fmt.Errorf("%w: what was typed is not the name of the root", ErrNo)
	// ErrTooLong marks an entry above [MaxSecret] bytes.
	ErrTooLong = errors.New("question: the entry is too long")
	// ErrCharacter marks an entry with a character that cannot be seen, such as a tab.
	ErrCharacter = errors.New("question: the entry has a character that cannot be seen, such as a tab")
	// ErrLost marks an entry of which the page and the program counted a different number of characters.
	ErrLost = errors.New("question: a key press was lost between the window and the program")
	// ErrInvalid marks a question that the program made wrongly.
	ErrInvalid = errors.New("question: the question is not complete")
)

// MaxSecret is the most bytes of a PIN or a passphrase.
const MaxSecret = 4096

// NameTries is how often a person may type the name of the root for one yes.
const NameTries = 3

// Secret is a question for a PIN or a passphrase. The caller judges what comes back, and asks again with a Note.
type Secret struct {
	// Title is the question, as one line.
	Title string
	// Lines say what the secret opens and what a wrong one costs, one sentence each.
	Lines []string
	// Label names the field, such as "PIN of the root card".
	Label string
	// Note says why the person is asked again. It is empty the first time.
	Note string
	// MayBeEmpty accepts an answer with nothing in it. A line should say what that means.
	MayBeEmpty bool
}

func (s Secret) check() error {
	if s.Title == "" || s.Label == "" {
		return fmt.Errorf("%w: a secret needs a title and the name of its field", ErrInvalid)
	}
	return nil
}

// Card is a card that a plan uses.
type Card struct{ Name, Serial string }

// Plan is a question for the yes to a plan.
type Plan struct {
	// Root is the name that the person types, so it is a name that can be copied from the page: printable ASCII with no
	// backslash, and with single spaces only between two words.
	Root string
	// Words is the plan in words, one line for each thing that it does. The names in it are as they are in the plan: the
	// page itself escapes them.
	Words []string
	// Signatures is how many signatures the root key makes.
	Signatures int
	// Cards are the cards that the plan uses.
	Cards []Card
	// Digest is the whole digest of the plan, 64 lower-case hexadecimal digits.
	Digest string
	// Again reads the plan once more from where it is kept and returns its digest. It is called after the yes. The yes is
	// for the bytes that Again hashed: the engine keeps them and runs exactly those. It must not read the plan a third
	// time, because the file can change after Again.
	Again func(context.Context) (string, error)
}

func (p Plan) check() error {
	strange := func(r rune) bool { return r < 0x20 || r > 0x7E || r == '\\' }
	switch {
	case p.Root == "" || strings.ContainsFunc(p.Root, strange) || strings.Join(strings.Fields(p.Root), " ") != p.Root:
		return fmt.Errorf("%w: a plan needs the name of its root", ErrInvalid)
	case len(p.Words) == 0 || p.Signatures < 0:
		return fmt.Errorf("%w: a plan needs its words", ErrInvalid)
	case len(p.Digest) != 64 || strings.Trim(p.Digest, "0123456789abcdef") != "":
		return fmt.Errorf("%w: a plan needs its digest", ErrInvalid)
	case p.Again == nil:
		return fmt.Errorf("%w: a plan needs a way to read it again", ErrInvalid)
	}
	return nil
}

// button is what the button of the yes says.
func (p Plan) button() string {
	switch p.Signatures {
	case 0:
		return "Start: no signature"
	case 1:
		return "Start: 1 signature"
	}
	return fmt.Sprintf("Start: %d signatures", p.Signatures)
}

// parts says how long the plan is.
func (p Plan) parts() string {
	if len(p.Words) == 1 {
		return "This plan has 1 part."
	}
	return fmt.Sprintf("This plan has %d parts.", len(p.Words))
}

// unchanged reads the plan again and compares its digest with the one that was shown.
func (p Plan) unchanged(ctx context.Context) error {
	now, err := p.Again(ctx)
	if err != nil {
		return fmt.Errorf("question: the plan could not be read again, so nothing starts: %w", err)
	}
	if now != p.Digest {
		return ErrPlanChanged
	}
	return nil
}

func (p Plan) clone() Plan {
	p.Words, p.Cards = slices.Clone(p.Words), slices.Clone(p.Cards)
	return p
}
