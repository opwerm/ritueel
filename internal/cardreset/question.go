package cardreset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Options say which part of which card, and where the folders are.
type Options struct {
	// Home and Settings are those of owners.Open.
	Home, Settings string
	// Serial is the serial number of the card, and Port the USB port that it is in, as package usbreader names it.
	Serial Serial
	Port   string
	// Part is the part to empty. This version empties [cardview.PartOpenPGP] only.
	Part cardview.Part
	// PINs is what this run remembers of refused PINs, nil when it remembers none.
	PINs *daycard.PINMemory

	doubles Doubles // set by [ForTest] alone
}

const notShown = "(not shown)"

// Format prints a fixed text for every verb.
func (Options) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("cardreset.Options" + notShown)) }

// Question is one card as it was read, with the yes that it needs. Make it with [Look].
type Question struct {
	o       Options
	page    Page
	digest  [sha256.Size]byte
	folders []cardfacts.Place
}

// Format prints a fixed text for every verb.
func (Question) Format(f fmt.State, _ rune) {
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

var (
	// ErrName is the answer of [Question.Name] to a first line that is not the name of the card.
	ErrName = errors.New("cardreset: this is not the name of the card, and nothing was deleted")
	// ErrSecondLine is the answer of [Named.Yes] to a second line that is not the one of the page.
	ErrSecondLine = errors.New("cardreset: the second line is not the one that is asked for, and nothing was deleted")
	// ErrPage is the answer of [Named.Yes] to a page that is not the one of the question: a fault of the caller, who showed
	// another one or none.
	ErrPage = errors.New("cardreset: this is not the page of the question, and nothing was deleted")
)

// Named is a question whose first line the person typed right. Only it takes the second one.
type Named struct{ q *Question }

// Name compares what the person typed first with the name of the card, to the letter. Nothing is sent.
func (q *Question) Name(typed string) (*Named, error) {
	if q.page.Card == "" || typed != q.page.Card {
		return nil, ErrName
	}
	return &Named{q: q}, nil
}

// Yes takes the page back that the person read, which is [Question.Page] as it was, and compares the second line with it, to
// the letter. second is "" when the page asks for none. Nothing is sent.
func (n *Named) Yes(page Page, second string) (*Yes, error) {
	if n == nil || n.q == nil {
		return nil, ErrName
	}
	if page.of != n.q || !reflect.DeepEqual(page, n.q.Page()) {
		return nil, ErrPage
	}
	if second != n.q.page.SecondLine {
		return nil, ErrSecondLine
	}
	return &Yes{q: n.q}, nil
}

// Yes is the yes of a person to one question: one card, one part, one act, and all that was read then. It is used once.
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
	// card is what facts were asked for, and facts is the digest of the answer.
	card  cardview.Card
	facts [sha256.Size]byte
	// raises are the card files to change, and stale those that an act which deletes nothing leaves as they are.
	raises, stale []raise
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
	serial := o.Serial.number()
	if serial == 0 {
		return nil, refused(refuseNotRead)
	}
	piv, err := o.readPIV(ctx)
	switch {
	case err == nil:
	case errors.Is(err, pivread.ErrNoCard):
		return nil, &Error{Refusals: []cardview.Refusal{refuseNotThere}, judged: true}
	case errors.Is(err, pivread.ErrOldCard):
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
	card := cardview.Card{Serial: serial, PIV: piv.Places()}
	// Both readings came to their end without an error, and both are of this card.
	card.Whole = held.facts(&card) && piv.Serial() == serial && piv.Whole()

	facts := o.readFacts(ctx, card)
	view := cardview.Of(facts.Input)
	part := view.Part(o.Part)

	// The mark comes first: it stops the card whatever else is wrong with it.
	var refusals []cardview.Refusal
	if facts.NeverEmpty == cardview.Yes {
		refusals = append(refusals, refuseNeverEmpty)
	}
	refusals = append(refusals, part.Verdict.Refusals...)
	if facts.NeverEmpty != cardview.Yes && facts.NeverEmpty != cardview.No &&
		!slices.ContainsFunc(refusals, func(r cardview.Refusal) bool { return r.Reason == cardview.ReasonRecords }) {
		refusals = append(refusals, refuseMarkUnknown) // the list was not read, and nothing else said so
	}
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
	files, err := cardFilesOf(ctx, facts.Folders, serial)
	if err != nil {
		return nil, refused(refuseRecords)
	}

	r := &reading{held: held, folders: facts.Folders, card: card, raises: files.raises}
	if !held.deletes() {
		r.raises, r.stale = nil, files.raises
	}
	r.page = Page{
		Card: facts.Input.CardName, Lines: part.Lines, Summary: part.Summary, Notes: part.Verdict.Notes,
		Unknown: part.Verdict.Unknown, SecondLine: part.Verdict.SecondLine, CardFiles: cardFiles(r.raises),
	}
	held.show(&r.page, files.ahead)
	r.facts, err = digestOf(facts)
	if err != nil {
		return nil, refused(refuseNotRead)
	}
	r.digest, err = digestOf(
		[]any{serial, o.Port, o.Part, piv.Serial(), piv.Places(), held.read(), facts, view.Digest, part, r.page, files.raises, files.ahead}...)
	if err != nil {
		return nil, refused(refuseNotRead)
	}
	return r, nil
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

// Outcome is what is known of the part after [Yes.Do].
type Outcome int

// The outcomes. The zero value is the careful one.
const (
	// OutcomeNotKnown: a command that changes the card was sent, and what the part holds now could not be read.
	OutcomeNotKnown Outcome = iota
	// OutcomeNothingSent: no command that changes the card was sent.
	OutcomeNothingSent
	// OutcomeUnfinished: the part was read again, and the act did not come to its end.
	OutcomeUnfinished
	// OutcomeEmpty: the part was emptied, and read again: it holds no key.
	OutcomeEmpty
	// OutcomeSwitchedOn: the part was switched on and nothing else, and read again. The words say what it holds.
	OutcomeSwitchedOn
)

// Result is what [Yes.Do] did, whatever its error is.
type Result struct {
	Outcome Outcome
	// Words say it to the person: what the part is now, as it was read, and what the changed card files mean.
	Words string
	// CardFiles are the card files whose admin_pin_generation is higher now than before.
	CardFiles []CardFile
}

// Do does the act of the page, when nothing differs from what the person read: it deletes everything in the part, or, for a
// part whose keys could not be read, it only switches the part on. The steps are in the documentation of the package.
//
// Nil means that the part was read again and the act is done. Any other answer is an [*Error], or the error of ctx when it
// ended before the first command that changes the card. From that command on the end of ctx is not heeded. The result is
// filled in with every error, and is read first.
func (y *Yes) Do(ctx context.Context) (Result, error) {
	out := Result{Outcome: OutcomeNothingSent, Words: wordsNothing}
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

	var files raised
	// stop ends the work before the first command: the card is as it was, so the card files get their old number again.
	stop := func(err error) (Result, error) {
		left := files.takeBack()
		out.CardFiles, out.Words = cardFiles(left), wordsNothing+stillRaised(left)
		return out, err
	}
	for _, r := range now.raises {
		if ctx.Err() != nil {
			break
		}
		if files.write(r, folders.writer(r.Folder)) != nil {
			return stop(refused(refuseCardFile))
		}
	}
	// The lists have no lock, and the steps above took time: a folder or a mark that came in the meantime counts. The numbers
	// that were raised here are not in the facts.
	facts, err := digestOf(q.o.readFacts(ctx, now.card))
	if ctx.Err() != nil {
		return stop(ctx.Err())
	}
	if err != nil || facts != now.facts {
		return stop(refused(refuseChanged))
	}

	// A stop between two tries of a PIN leaves the worst card, so from here on nothing but the card ends the work.
	end := now.held.act(context.WithoutCancel(ctx))
	if end.outcome == OutcomeNothingSent {
		return stop(refused(end.refusal...))
	}
	out.Outcome, out.Words, out.CardFiles = end.outcome, end.words+asks(files.list), cardFiles(files.list)
	if end.noKey {
		if q.o.PINs != nil {
			q.o.PINs.ForgetCard(openpgpapp.Serial(q.o.Serial.number()))
		}
		out.Words += sendsOld(now.stale)
	}
	if len(end.refusal) > 0 {
		return out, refused(end.refusal...)
	}
	return out, nil
}

const wordsNothing = "Nothing was deleted."

// stillRaised names the card files whose old number could not be written back, with that number. The card still has the Admin
// PIN of before, and only the old number finds every locked file of it.
func stillRaised(list []raise) string {
	var b strings.Builder
	for _, r := range list {
		fmt.Fprintf(&b, " ritueel could not write the old number back into %s. It may say admin_pin_generation: %d now. Write %d there again, "+
			"because the card still has the Admin PIN of before.", cardFiles([]raise{r})[0].where(), r.To, r.From)
	}
	return b.String()
}

// asks says what the next ceremony does in the folders whose card file was changed.
func asks(changed []raise) string {
	if len(changed) == 0 {
		return ""
	}
	return " The next ceremony for " + ownersOf(changed) + " asks which Admin PIN this card has, before it uses the card."
}

// sendsOld is for a part that was switched on and holds no key. Somebody emptied it before, and no number went up for it.
func sendsOld(stale []raise) string {
	if len(stale) == 0 {
		return ""
	}
	return " ritueel changed no card file. The next ceremony for " + ownersOf(stale) + " would send the Admin PIN of before. " +
		"Look at this page again and empty the part: then that ceremony asks first."
}

func ownersOf(list []raise) string {
	var out []string
	for _, r := range list {
		if !slices.Contains(out, r.Owner) {
			out = append(out, r.Owner)
		}
	}
	return strings.Join(out, ", ")
}

// sentence makes a sentence of words of a lower layer.
func sentence(s string) string { return string(bytes.ToUpper([]byte(s[:1]))) + s[1:] + "." }
