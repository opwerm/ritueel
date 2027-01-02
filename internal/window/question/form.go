package question

import (
	"crypto/subtle"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/keystore/software"
)

// Secret is a question for a PIN or a passphrase whose rules the page does not know, such as the passphrase of an old key.
// The caller judges what comes back, and asks again with a Note.
type Secret struct {
	// Title is the question, as one line.
	Title string
	// Lines say what the secret opens and what a wrong one costs, one sentence each.
	Lines []string
	// Label names the field, such as "Passphrase of the old key".
	Label string
	// Note says why the person is asked again. It stands at the field, and it is empty the first time.
	Note string
	// MayBeEmpty accepts an answer with nothing in it. A line should say what that means.
	MayBeEmpty bool
}

// What is a secret whose rules the page knows. It refuses one that breaks them before anything else gets it.
type What int

// The secrets. The zero value is none of them.
const (
	// RootCardPIN is the PIN of a root card, for all root keys on it: 6 to 8 characters.
	RootCardPIN What = iota + 1
	// GPGPIN is the GPG PIN of a day-to-day card: 6 to 127 characters.
	GPGPIN
	// Passphrase is a passphrase that ritueel locks a file with (record 0002, rule 28).
	Passphrase
)

// Choice is a question for a new secret, which the person types twice. The page asks again until both are the same and the
// secret keeps its rules, or until the person says no.
type Choice struct {
	What What
	// Card is the name of the card that gets the PIN. A passphrase has none.
	Card string
	// Digits are the last digits of the number that is printed on the card, when it is known. They are for the page in the
	// window only: an asker at a terminal does not print them.
	Digits string
	// Title is the question, as one line.
	Title string
	// Lines say what the secret is for, one sentence each.
	Lines []string
	// Note says why the caller asks again, such as a PIN that the card refused under a rule of its own.
	Note string
	// Button is what the button says. An empty one becomes "Go on".
	Button string
}

// CardPIN is a PIN that a card has already.
type CardPIN struct {
	// What is [RootCardPIN] or [GPGPIN].
	What What
	// Card is the name of the card.
	Card string
	// Tries is how many tries the card says are left, at least one: a card without one takes no PIN.
	Tries int
	// Wrong is true when the card refused the PIN that was typed before.
	Wrong bool
}

// PINs is a question for the PINs of one step, one after the other on one page.
type PINs struct {
	// Title is the question, as one line.
	Title string
	// Lines say what the PINs are for, one sentence each.
	Lines []string
	// PINs are one or two PINs, in the order in which they are typed.
	PINs []CardPIN
	// Button is what the button says. An empty one becomes "Go on".
	Button string
}

// maxFields is the most fields of one page.
const maxFields = 2

// rule is what a secret takes, and the words about it.
type rule struct {
	name        string
	least, most int // characters; most is 0 where the page cannot count it
	fresh       string
	short, long string
	signs       string
}

const (
	rootLength    = "6 to 8 characters: the card accepts no other length."
	paperAndTries = "Not the PIN you use for websites. Write it on paper, not on the card. After 3 wrong tries the card locks."
	plainSigns    = "Use only letters without accents, digits and the signs of a plain keyboard."
	noTry         = " No try is spent"
)

// The PIN limits are also in internal/rootcard and internal/daycard, which judge a PIN once more before a card gets it.
var rules = map[What]rule{
	RootCardPIN: {
		name: "PIN", least: 6, most: 8,
		fresh: rootLength + " One PIN for all root keys on this card. " + paperAndTries,
		short: "Too short. " + rootLength,
		long:  "Too long. " + rootLength,
		signs: plainSigns,
	},
	GPGPIN: {
		name: "GPG PIN", least: 6, most: 127,
		fresh: "At least 6 characters: gpg accepts no shorter one. Letters too. " + paperAndTries,
		short: "Too short: gpg itself accepts no PIN under 6 characters. Four is enough only for the PIN that you use for websites.",
		long:  "Too long: the card accepts no GPG PIN over 127 characters.",
		signs: plainSigns,
	},
	Passphrase: {
		name: "Passphrase", least: software.MinPassphraseChars,
		fresh: fmt.Sprintf("%d characters or more. Six random words are best. ritueel cannot check that they are random.", software.MinPassphraseChars),
		short: fmt.Sprintf("Too short: a passphrase has %d characters or more.", software.MinPassphraseChars),
		long:  "Too long: ritueel takes no passphrase of this length.",
		signs: "Use no character that cannot be seen, such as a tab.",
	},
}

func (w What) isPIN() bool { return w == RootCardPIN || w == GPGPIN }

// refusal says in one sentence what is wrong with an entry, or nothing. It holds no part of the entry.
func (w What) refusal(entry []byte) string {
	r := rules[w]
	if w == Passphrase {
		switch {
		case software.CheckPassphrase(entry) == nil:
			return ""
		case len(entry) > software.MaxPassphraseBytes:
			return r.long
		case utf8.RuneCount(entry) < r.least:
			return r.short
		}
		return r.signs
	}
	switch {
	// The characters come first: a letter with an accent is more than one byte, and its length would be told wrong.
	case slices.ContainsFunc(entry, func(b byte) bool { return b < 0x20 || b > 0x7E }):
		return r.signs
	case len(entry) < r.least:
		return r.short
	case len(entry) > r.most:
		return r.long
	}
	return ""
}

// field is one field for a secret. Its sentences are about the entry as a whole, so the page can say none, short and long
// from its own count of characters, before anything is sent as ready. The program judges the entry again.
type field struct {
	label, hint       string
	problem           string // why it is asked again
	none, short, long string // none is empty for a field that may stay empty; long is also for an entry above [MaxSecret]
	least, most       int    // 0 where the page does not count
}

// form is a page with fields for secrets.
type form struct {
	title, button string
	lines         []string
	// digits are the last digits of the number on the card that gets the secret, or nothing.
	digits string
	fields []field
	// judge says for each field what is wrong with its entry. It is nil where the caller judges.
	judge func(entries [][]byte) []string
	// lost says it for an entry of which a key press was lost.
	lost string
	// give is how many entries the caller gets, from the first one.
	give int
}

func orGoOn(button string) string {
	if button == "" {
		return "Go on"
	}
	return button
}

func (s Secret) form() (form, error) {
	if s.Title == "" || s.Label == "" {
		return form{}, fmt.Errorf("%w: a secret needs a title and the name of its field", ErrInvalid)
	}
	f := field{label: s.Label, problem: s.Note, none: "Nothing is typed yet."}
	if s.MayBeEmpty {
		f.none = ""
	}
	return form{title: s.Title, button: orGoOn(""), lines: slices.Clone(s.Lines), fields: []field{f}, give: 1}, nil
}

const lostKey = "A key press was lost on the way. Type it again."

func (c Choice) form() (form, error) {
	r, known := rules[c.What]
	switch {
	case !known || c.Title == "":
		return form{}, fmt.Errorf("%w: a new secret needs a title, and what it is", ErrInvalid)
	case c.What.isPIN() != (c.Card != "") || c.Card != "" && !canBeTyped(c.Card):
		return form{}, fmt.Errorf("%w: a new PIN needs the name of its card, and a passphrase has none", ErrInvalid)
	case c.Digits != "" && !c.What.isPIN() || strings.Trim(c.Digits, "0123456789") != "":
		return form{}, fmt.Errorf("%w: the number of a card has digits only, and a passphrase has none", ErrInvalid)
	}
	label, again, none := r.name+" for "+c.Card, "The same PIN again", "Choose a PIN."
	if !c.What.isPIN() {
		label, again, none = r.name, "The same passphrase again", "Choose a passphrase."
	}
	return form{
		title: c.Title, button: orGoOn(c.Button), lines: slices.Clone(c.Lines), digits: c.Digits,
		fields: []field{
			{label: label, hint: r.fresh, problem: c.Note, none: none, short: r.short, long: r.long, least: r.least, most: r.most},
			{label: again, none: "Type it here once more.", long: r.long},
		},
		judge: func(entries [][]byte) []string {
			if why := c.What.refusal(entries[0]); why != "" {
				return []string{why, ""}
			}
			if subtle.ConstantTimeCompare(entries[0], entries[1]) != 1 {
				return []string{"", "The two are not the same. Type both again."}
			}
			return nil
		},
		lost: lostKey, give: 1,
	}, nil
}

func (p PINs) form() (form, error) {
	if p.Title == "" || len(p.PINs) == 0 || len(p.PINs) > maxFields {
		return form{}, fmt.Errorf("%w: a step asks for one PIN or two, and has a title", ErrInvalid)
	}
	pins := slices.Clone(p.PINs)
	f := form{title: p.Title, button: orGoOn(p.Button), lines: slices.Clone(p.Lines), give: len(pins), lost: lostKey + noTry + "."}
	for i, pin := range pins {
		same := func(other CardPIN) bool { return other.What == pin.What && other.Card == pin.Card }
		switch {
		case !pin.What.isPIN() || !canBeTyped(pin.Card):
			return form{}, fmt.Errorf("%w: a PIN needs its kind and the name of its card", ErrInvalid)
		case pin.Tries < 1:
			return form{}, fmt.Errorf("%w: a card with no try left takes no PIN", ErrInvalid)
		case slices.ContainsFunc(pins[:i], same):
			return form{}, fmt.Errorf("%w: one PIN is asked twice", ErrInvalid)
		}
		f.fields = append(f.fields, pin.field())
	}
	f.judge = func(entries [][]byte) []string {
		out, bad := make([]string, len(pins)), false
		for i, pin := range pins {
			if why := pin.What.refusal(entries[i]); why != "" {
				out[i], bad = why+pin.spent(), true
			}
		}
		if !bad {
			return nil
		}
		return out
	}
	return f, nil
}

// left says how many tries the card has left.
func (p CardPIN) left() string {
	if p.Tries == 1 {
		return "1 try left."
	}
	return fmt.Sprintf("%d tries left.", p.Tries)
}

// spent ends a refusal of the page. After a wrong PIN the tries stood in the sentence that this one replaces.
func (p CardPIN) spent() string {
	if p.Wrong {
		return noTry + ": " + p.left()
	}
	return noTry + "."
}

func (p CardPIN) field() field {
	const notWebsites = "Not the PIN you use for websites."
	r := rules[p.What]
	f := field{
		label: r.name + " of " + p.Card, hint: p.left() + " " + notWebsites, none: "Type the " + r.name + " of " + p.Card + ".",
		short: r.short + p.spent(), long: r.long + p.spent(), least: r.least, most: r.most,
	}
	// At the last try ritueel says to stop first.
	const stop = "One try left. Stop and look up the PIN."
	if p.Tries == 1 {
		f.hint = stop + " " + notWebsites
	}
	if p.Wrong {
		f.hint, f.problem = notWebsites, "Wrong "+r.name+". "+p.left()
		if p.Tries == 1 {
			f.problem = "Wrong " + r.name + ". " + stop + " If the next try is wrong, the card locks."
		}
	}
	return f
}
