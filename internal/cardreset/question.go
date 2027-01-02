package cardreset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Options say which part of which card, and where the folders are.
type Options struct {
	// Home and Settings are those of owners.Open.
	Home, Settings string
	// Serial is the serial number of the card, and Port the USB port that it is in, as package usbreader names it.
	Serial uint32
	Port   string
	// Part is the part to empty. This version empties [cardview.PartOpenPGP] only.
	Part cardview.Part
	// NeverEmpty says whether the card is marked in the list as one that is never emptied. It is asked at the question and
	// again under the locks, so it reads the list each time. Only [cardview.No] lets a card through; nil is unknown.
	NeverEmpty func(serial uint32) cardview.Tri
	// PINs is what this run remembers of refused PINs, nil when it remembers none.
	PINs *daycard.PINMemory
	// ReadPIV reads the PIV part of the card with the serial number from the card itself, at each call, and lets go of the
	// card before it returns. It sends reads only. A key in use there stops the reset of every part, so nil refuses
	// every card.
	ReadPIV func(ctx context.Context, serial uint32) (PIVReading, error)
	// OpenGPG is nil for the cards of this computer. Only a test sets it. It claims the card at the port alone, as
	// mgmtapp.OpenForReset does.
	OpenGPG func(port string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error)
}

const notShown = "(not shown)"

// Format prints a fixed text for every verb: the options hold a serial number.
func (Options) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("cardreset.Options" + notShown)) }

// Page is what a person reads before they say yes. All of it is shown.
type Page struct {
	// Card is the name of the card, the first thing to type.
	Card string
	// Lines are the places that hold a key, the unknown keys first, and Summary is the sentence after them, "" when there
	// is none.
	Lines   []cardview.Line
	Summary string
	// State says which PINs are blocked, whether the part is switched off, and what that means for its keys.
	State string
	// Deletes says what is lost and what stays.
	Deletes string
	Notes   []string
	// Unknown is the number of keys that ritueel does not know.
	Unknown int
	// SecondLine is the second thing to type, "" for the normal yes.
	SecondLine string
	// CardFiles are the card files in which admin_pin_generation goes up before the reset.
	CardFiles []CardFile
}

// CardFile is a card file in the folder of an owner.
type CardFile struct{ Owner, Folder, Card string }

// Question is one card as it was read, with the yes that it needs. Make it with [Look].
type Question struct {
	o       Options
	page    Page
	digest  [sha256.Size]byte
	folders []cardfacts.Place
}

// Format prints a fixed text for every verb.
func (*Question) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("cardreset.Question" + notShown))
}

// Look reads the card and the folders, and gives the question to the person. It writes nothing and changes nothing on the
// card. A card that may not be emptied is an [*Error], and no answer of a person opens it. When ctx ends, the error is that
// of ctx.
func Look(ctx context.Context, o Options) (*Question, error) {
	if !built(o.Part) {
		return nil, refused(refuseNotBuilt)
	}
	r, err := o.reading(ctx)
	if err != nil {
		return nil, err
	}
	r.held.close()
	return &Question{o: o, page: r.page, digest: r.digest, folders: r.folders}, nil
}

// Page is what the person reads.
func (q *Question) Page() Page {
	p := q.page
	p.Lines, p.Notes, p.CardFiles = slices.Clone(p.Lines), slices.Clone(p.Notes), slices.Clone(p.CardFiles)
	return p
}

var (
	// ErrName is the answer of [Question.Yes] to a first line that is not the name of the card.
	ErrName = errors.New("cardreset: this is not the name of the card, and nothing was deleted")
	// ErrSecondLine is the answer to a second line that is not the one of the page.
	ErrSecondLine = errors.New("cardreset: the second line is not the one that is asked for, and nothing was deleted")
)

// IsName reports whether the typed text is the name of the card, to the letter. A terminal asks for the second line only
// then.
func (q *Question) IsName(typed string) bool { return q.page.Card != "" && typed == q.page.Card }

// Yes compares what the person typed with the page, to the letter, and gives the yes. second is "" when the page asks for no
// second line. Nothing is sent.
func (q *Question) Yes(name, second string) (*Yes, error) {
	if !q.IsName(name) {
		return nil, ErrName
	}
	if second != q.page.SecondLine {
		return nil, ErrSecondLine
	}
	return &Yes{q: q}, nil
}

// Yes is the yes of a person to one question: one card, one part, and all that was read then. It is used once.
type Yes struct {
	q    *Question
	used atomic.Bool
}

// Format prints a fixed text for every verb.
func (*Yes) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("cardreset.Yes" + notShown)) }

// reading is everything that was read of a card that may be emptied. The card is held until held is closed.
type reading struct {
	held    heldPart
	page    Page
	digest  [sha256.Size]byte
	folders []cardfacts.Place
	raises  []raise
}

// reading reads the card and the folders and judges them. The question and the act use this one way, so that the two can be
// compared. With an error nothing is held.
func (o Options) reading(ctx context.Context) (out *reading, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	if o.Serial == 0 || o.ReadPIV == nil {
		return nil, refused(refuseNotRead)
	}
	piv, err := o.ReadPIV(ctx, o.Serial)
	switch {
	case err == nil:
	case errors.Is(err, ErrNoCard):
		return nil, &Error{Refusals: []cardview.Refusal{refuseNotThere}, judged: true}
	case errors.Is(err, ErrOldCard):
		return nil, refused(refuseTooOld)
	default:
		return nil, refused(refuseNotRead)
	}
	held, refusal := o.hold()
	if refusal != nil {
		return nil, refusal
	}
	defer func() {
		if out == nil {
			held.close()
		}
	}()
	card := cardview.Card{Serial: o.Serial, PIV: piv.Places}
	// Both readings came to their end without an error, and both are of this card.
	card.Whole = held.facts(&card) && piv.Serial == o.Serial && hasEveryPlace(piv.Places)

	facts := cardfacts.Read(ctx, o.Home, o.Settings, card)
	never := cardview.Unknown
	if o.NeverEmpty != nil {
		never = o.NeverEmpty(o.Serial)
	}
	view := cardview.Of(facts.Input)
	part := view.Part(o.Part)

	var refusals []cardview.Refusal
	switch never {
	case cardview.No:
	case cardview.Yes:
		refusals = append(refusals, refuseNeverEmpty)
	default:
		refusals = append(refusals, refuseMarkUnknown)
	}
	refusals = append(refusals, part.Verdict.Refusals...)
	if len(refusals) == 0 {
		refusals = held.judge()
	}
	if len(refusals) == 0 && part.Verdict.Kind != cardview.NormalYes && part.Verdict.Kind != cardview.StrongerYes {
		refusals = append(refusals, refuseNotRead) // a verdict that gives no reason is a refusal all the same
	}
	if len(refusals) == 0 && facts.Input.CardName == "" {
		refusals = append(refusals, refuseNoName)
	}
	if len(refusals) > 0 {
		return nil, &Error{Refusals: refusals, NotRead: withoutNumbers(facts.NotRead), judged: true}
	}
	files, err := raises(ctx, facts.Folders, o.Serial)
	if err != nil {
		return nil, refused(refuseRecords)
	}

	r := &reading{held: held, folders: facts.Folders, raises: files}
	r.page = Page{
		Card: facts.Input.CardName, Lines: part.Lines, Summary: part.Summary, Notes: part.Verdict.Notes,
		Unknown: part.Verdict.Unknown, SecondLine: part.Verdict.SecondLine, CardFiles: cardFiles(files),
	}
	held.show(&r.page)
	r.digest, err = digestOf(
		[]any{o.Serial, o.Port, o.Part, never, piv, held.read(), facts, view.Digest, part, r.page, files}...)
	if err != nil {
		return nil, refused(refuseNotRead)
	}
	return r, nil
}

// hasEveryPlace reports whether each of the 24 places of the PIV part is there once. The verdict of the GPG part does not
// look for a place that is left out, and a key in use can be in it.
func hasEveryPlace(places []cardview.Place) bool {
	ids := evidencepiv.Slots()
	for _, p := range places {
		i := slices.Index(ids, p.ID)
		if i < 0 {
			return false
		}
		ids = slices.Delete(ids, i, i+1)
	}
	return len(ids) == 0
}

func cardFiles(list []raise) []CardFile {
	var out []CardFile
	for _, r := range list {
		out = append(out, CardFile{Owner: r.Owner, Folder: r.Folder, Card: r.Name})
	}
	return out
}

// digestOf is over every exported member of the values, in a form that is the same each time in one run of the program. It
// stays in memory: the serial number can be found from it.
func digestOf(values ...any) (out [sha256.Size]byte, err error) {
	h := sha256.New()
	e := gob.NewEncoder(h)
	for _, v := range values {
		if err := e.Encode(v); err != nil {
			return out, err
		}
	}
	return [sha256.Size]byte(h.Sum(nil)), nil
}

// Outcome is what is known of the part after [Yes.Empty].
type Outcome int

// The outcomes. The zero value is the careful one.
const (
	// OutcomeNotKnown: a command that changes the card was sent, and what the part holds now could not be read.
	OutcomeNotKnown Outcome = iota
	// OutcomeNothingSent: no command that changes the card was sent.
	OutcomeNothingSent
	// OutcomeUnfinished: the part was read again and is not empty.
	OutcomeUnfinished
	// OutcomeEmpty: the part was read again and holds no key.
	OutcomeEmpty
)

// Result is what [Yes.Empty] did, whatever its error is.
type Result struct {
	Outcome Outcome
	// Words say it to the person: what the part is now, as it was read, and what the changed card files mean.
	Words string
	// CardFiles are the card files in which admin_pin_generation went up.
	CardFiles []CardFile
}

// Empty deletes everything in the part, when nothing differs from what the person read. The steps are in the documentation
// of the package.
//
// Nil means that the part was read again and is empty. Any other answer is an [*Error], or the error of ctx when it ended
// before the first command that changes the card. The result is filled in with every error, and is read first.
func (y *Yes) Empty(ctx context.Context) (Result, error) {
	out := Result{Outcome: OutcomeNothingSent, Words: "Nothing was deleted."}
	if y == nil || y.q == nil || !y.used.CompareAndSwap(false, true) {
		return out, refused(refuseUsed)
	}
	q := y.q
	if err := ctx.Err(); err != nil {
		return out, err
	}
	folders, refusal := lock(q.folders)
	if refusal != nil {
		return out, refusal
	}
	defer folders.free()
	now, err := q.o.reading(ctx)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.judged {
			e.Refusals = append([]cardview.Refusal{refuseChanged}, e.Refusals...)
		}
		return out, err
	}
	defer now.held.close()
	if now.digest != q.digest {
		return out, refused(refuseChanged)
	}
	type file struct {
		in   *fsx.Writer
		name string
	}
	written := map[file]bool{} // the list can hold one folder under two paths
	for _, r := range now.raises {
		if ctx.Err() != nil {
			break
		}
		at := file{folders.writer(r.Folder), r.Name}
		if written[at] {
			continue
		}
		if at.in == nil || r.write(at.in) != nil {
			out.Words = nothingSent(out.CardFiles)
			return out, refused(refuseCardFile)
		}
		written[at] = true
		out.CardFiles = append(out.CardFiles, cardFiles([]raise{r})...)
	}
	if err := ctx.Err(); err != nil {
		out.Words = nothingSent(out.CardFiles)
		return out, err
	}

	end := now.held.empty(ctx)
	out.Outcome, out.Words = end.outcome, end.words
	switch end.outcome {
	case OutcomeNothingSent:
		out.Words = nothingSent(out.CardFiles)
		if err := ctx.Err(); err != nil {
			return out, err
		}
	case OutcomeEmpty:
		if q.o.PINs != nil {
			q.o.PINs.ForgetCard(openpgpapp.Serial(q.o.Serial))
		}
		out.Words += asks(out.CardFiles)
	default:
		out.Words += asks(out.CardFiles)
	}
	if end.refusal != nil {
		return out, refused(*end.refusal)
	}
	return out, nil
}

// nothingSent says that the card is as it was, and what a card file that was changed already means.
func nothingSent(changed []CardFile) string {
	words := "Nothing was deleted." + asks(changed)
	if len(changed) > 0 {
		words += " The card still has the Admin PIN of before."
	}
	return words
}

// asks says what the next ceremony does in the folders whose card file was changed.
func asks(changed []CardFile) string {
	if len(changed) == 0 {
		return ""
	}
	var owners []string
	for _, c := range changed {
		if !slices.Contains(owners, c.Owner) {
			owners = append(owners, c.Owner)
		}
	}
	return " The next ceremony for " + strings.Join(owners, ", ") + " asks which Admin PIN this card has, before it uses the card."
}

// sentence makes a sentence of words of a lower layer.
func sentence(s string) string { return string(bytes.ToUpper([]byte(s[:1]))) + s[1:] + "." }
