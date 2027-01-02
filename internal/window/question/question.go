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
	// ErrWrongName marks a person who typed something else than the name that the page asked for, in all the tries.
	ErrWrongName = fmt.Errorf("%w: what was typed is not the name that the page asked for", ErrNo)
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

// NameTries is how often a person may type the name for one yes.
const NameTries = 3

// maxName is the most characters of a name that a person types.
const maxName = 256

// Card is a card that a plan uses.
type Card struct{ Name, Serial string }

// Plan is a question for the yes to a plan that signs. The person types a name (record 0018, rule 7).
type Plan struct {
	// Title is the question, as one line. An empty one becomes "Say yes to this plan."
	Title string
	// Name is what the person types: the name of the root, the person or the project.
	Name string
	// Email is the e-mail address of the key. The person types it when the page cannot show the Name as it is, because it
	// has a letter such as é. Every other plan may leave it out.
	Email string
	// Words is the plan in words, one line for each thing that it does. The names in it are as they are in the plan: the
	// page itself escapes them.
	Words []string
	// Warn marks the words that stand out, by their place in Words. It may be shorter than Words.
	Warn []bool
	// Destroys is the yes to a deletion: the page says so in place of "signed", and the name cannot be pasted.
	Destroys bool
	// Signatures is how many signatures the plan makes with the root or the main key.
	Signatures int
	// Cards are the cards that the plan uses.
	Cards []Card
	// Digest is the whole digest of the plan, 64 lower-case hexadecimal digits.
	Digest string
	// Again reads the plan once more from where it is kept and returns its digest. It is called after the yes. The yes is
	// for the bytes that Again hashed: the engine keeps them and runs exactly those. It must not read the plan a third
	// time, because the file can change after Again.
	Again func(context.Context) (string, error)
	// Typed, when it is set, gets what the person typed, once and just before the yes: for an engine that compares it
	// itself. It is a name and no secret, and the window keeps it nowhere.
	Typed func(string)
}

// Typable reports whether a name can be the Name of a [Plan] that the person types: see canBeTyped.
func Typable(name string) bool { return canBeTyped(name) }

// canBeTyped reports whether a person can copy a name from the page letter by letter: printable ASCII with no backslash,
// which the page shows as it is, and single spaces only between two words.
func canBeTyped(name string) bool {
	strange := func(r rune) bool { return r < 0x20 || r > 0x7E || r == '\\' }
	return name != "" && len(name) <= maxName && !strings.ContainsFunc(name, strange) && strings.Join(strings.Fields(name), " ") == name
}

// typed is what the person types for the yes.
func (p Plan) typed() string {
	if canBeTyped(p.Name) {
		return p.Name
	}
	return p.Email
}

// ByEmail reports whether the person types the Email and not the Name. The record of the ceremony says which (record 0029).
func (p Plan) ByEmail() bool { return p.typed() != p.Name }

func (p Plan) check() error {
	switch {
	case p.Name == "":
		return fmt.Errorf("%w: a plan needs the name of its root or its owner", ErrInvalid)
	case !canBeTyped(p.typed()):
		return fmt.Errorf("%w: a plan needs a name or an e-mail address that the page can show", ErrInvalid)
	case len(p.Words) == 0 || p.Signatures < 0:
		return fmt.Errorf("%w: a plan needs its words", ErrInvalid)
	case !isDigest(p.Digest):
		return fmt.Errorf("%w: a plan needs its digest", ErrInvalid)
	case p.Again == nil:
		return fmt.Errorf("%w: a plan needs a way to read it again", ErrInvalid)
	}
	return nil
}

func isDigest(text string) bool {
	return len(text) == 64 && strings.Trim(text, "0123456789abcdef") == ""
}

// parts says how long the plan is.
func (p Plan) parts() string {
	if len(p.Words) == 1 {
		return "This plan has 1 part."
	}
	return fmt.Sprintf("This plan has %d parts.", len(p.Words))
}

func (p Plan) clone() Plan {
	p.Words, p.Cards, p.Warn = slices.Clone(p.Words), slices.Clone(p.Cards), slices.Clone(p.Warn)
	return p
}

// unchanged reads a plan again and compares its digest with the one that was shown.
func unchanged(ctx context.Context, digest string, again func(context.Context) (string, error)) error {
	now, err := again(ctx)
	if err != nil {
		return fmt.Errorf("question: the plan could not be read again, so nothing starts: %w", err)
	}
	if now != digest {
		return ErrPlanChanged
	}
	return nil
}

// Step is a question for a step that signs nothing. A button is enough for it: the page says so. A plan that signs is a
// [Plan], whatever its length.
type Step struct {
	// Title is what the step does, as one line.
	Title string
	// Lines say what happens, one sentence each.
	Lines []string
	// Button is what the button says, such as "Make root-a ready".
	Button string
	// Digest and Again are those of a [Plan], for a step that has a plan of its own. A step without one leaves out both.
	Digest string
	Again  func(context.Context) (string, error)
}

func (s Step) check() error {
	switch {
	case s.Title == "" || len(s.Lines) == 0 || s.Button == "":
		return fmt.Errorf("%w: a step needs a title, its words and the words of its button", ErrInvalid)
	case (s.Digest == "") != (s.Again == nil) || s.Digest != "" && !isDigest(s.Digest):
		return fmt.Errorf("%w: a step needs the digest of its plan and a way to read it again, or neither", ErrInvalid)
	}
	return nil
}
