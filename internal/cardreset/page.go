package cardreset

import (
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/cardview"
)

// Page is what a person reads before they say yes. Make it with [Question.Page], show all of it with [Page.Text], and give it
// back to [Named.Yes].
type Page struct {
	// Card is the name of the card, the first thing to type.
	Card string
	// Act is what the yes is for, as one sentence.
	Act string
	// State says which PINs are blocked, whether the part is switched off, and what that means for its keys.
	State string
	// Unknown is the number of keys that are deleted and that ritueel does not know.
	Unknown int
	// Lines are the places that hold a key, the unknown keys first, and Summary is the sentence after them, "" when there
	// is none.
	Lines   []cardview.Line
	Summary string
	// Deletes says what is lost and what stays.
	Deletes string
	Notes   []string
	// CardFiles are the card files in which admin_pin_generation goes up before the reset.
	CardFiles []CardFile
	// SecondLine is the second thing to type, "" for the normal yes.
	SecondLine string

	// of is the question that gave the page: [Named.Yes] takes no other one.
	of *Question
}

// CardFile is a card file in the folder of an owner.
type CardFile struct{ Owner, Folder, Card string }

func (c CardFile) where() string {
	return cardFileName(c.Card) + " in the folder " + c.Folder + " of " + c.Owner
}

// TextLine is one line of a page.
type TextLine struct {
	Text string
	// Warning marks a key that ritueel does not know, or a place that it could not see. The line stands out.
	Warning bool
}

// Text is the whole page in the order in which a person reads it. The window and the command line both show these lines, all
// of them, so that neither leaves something out. The last ones say what to type.
func (p Page) Text() []TextLine {
	var out []TextLine
	add := func(text string) {
		if text != "" {
			out = append(out, TextLine{Text: text})
		}
	}
	add("The card is " + p.Card + ".")
	add(p.Act)
	add(p.State)
	switch {
	case p.Unknown == 1:
		out = append(out, TextLine{Text: "ritueel does not know 1 key on it.", Warning: true})
	case p.Unknown > 1:
		out = append(out, TextLine{Text: fmt.Sprintf("ritueel does not know %d keys on it.", p.Unknown), Warning: true})
	}
	for _, l := range p.Lines {
		out = append(out, TextLine{Text: l.Text, Warning: l.Answer == cardview.UnknownKey || l.Answer == cardview.CouldNotSee})
	}
	add(p.Summary)
	add(p.Deletes)
	for _, n := range p.Notes {
		add(n)
	}
	for _, f := range p.CardFiles {
		add("Before that, ritueel raises admin_pin_generation in " + f.where() + ". The next ceremony there then asks which Admin PIN this card has.")
	}
	add("To say yes, type the name of the card: " + p.Card)
	if p.SecondLine != "" {
		add("Then type this line too: " + p.SecondLine)
	}
	return out
}

// Page is what the person reads.
func (q *Question) Page() Page {
	p := q.page
	p.Lines, p.Notes, p.CardFiles = slices.Clone(p.Lines), slices.Clone(p.Notes), slices.Clone(p.CardFiles)
	p.of = q
	return p
}
