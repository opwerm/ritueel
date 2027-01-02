package ceremony

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file is what the app and the command line say of the PINs of a card, and what each does with a typed value. Both
// show these rows and these words. No word holds a value.

// The PINs of a card by hand.
const (
	HandPIV      = "piv"
	HandPUK      = "puk"
	HandGPG      = "gpg"
	HandGPGAdmin = "gpg-admin"
)

// HandPINNames are the names that a person reads.
var HandPINNames = map[string]string{HandPIV: "PIV PIN", HandPUK: "PUK", HandGPG: "GPG PIN", HandGPGAdmin: "GPG admin PIN"}

// HandRow is one PIN of a card: what is known of it, and what can be done.
type HandRow struct {
	PIN, Name, Text string
	Test, Change    bool
	// Factory is true when the card says that it is still the factory value.
	Factory bool
	// Left are the tries that the card reports, or a negative number.
	Left int
}

const (
	keptWords    = "ritueel keeps it in a locked file. You never type it."
	unsureWords  = "ritueel cannot tell whether it keeps this one in a locked file, so it does not test or change it here."
	factoryStill = " Still the factory "
)

// handTries says the tries of a PIN, and can reports whether a PIN is sent to the card.
func handTries(left int) (text string, can bool) {
	switch {
	case left < 0:
		return "The card does not say how many tries are left.", false
	case left == 0:
		return "Locked.", false
	case left == 1:
		return "One try left. ritueel does not send a PIN to this card. Look it up first.", false
	}
	return strconv.Itoa(left) + " tries left.", true
}

// HandPIVRows are the rows of the PIV part. kept is true when a folder keeps secrets of the card, and known when every
// folder was read.
func HandPIVRows(ctx context.Context, open HandPINOpen, serial uint32, kept, known bool) []HandRow {
	state, err := LookHandPIN(ctx, open, serial)
	if err != nil {
		return []HandRow{{PIN: HandPIV, Name: HandPINNames[HandPIV], Text: "ritueel could not read the PIV PIN of this card.", Left: -1}}
	}
	secret := func(pin, word string, x rootcard.Secret) HandRow {
		text, can := handTries(x.TriesLeft)
		row := HandRow{PIN: pin, Name: HandPINNames[pin], Text: text, Test: can, Change: can, Left: x.TriesLeft}
		switch x.Factory {
		case rootcard.Yes:
			row.Factory = true
			row.Text += factoryStill + word + "."
			if can {
				row.Text, row.Test = row.Text+" It is not tested. Change it.", false
			}
		case rootcard.No:
			row.Text += " Your own " + word + "."
		default:
			row.Text, row.Test, row.Change = row.Text+" The card does not say whether it is the factory "+word+".", false, false
		}
		return row
	}
	pin := secret(HandPIV, "PIN", state.PIN)
	puk := secret(HandPUK, "PUK", state.PUK)
	text, _ := handTries(state.PUK.TriesLeft)
	switch {
	case kept:
		puk.Text, puk.Test, puk.Change = text+" "+keptWords, false, false
	case !known:
		puk.Text, puk.Test, puk.Change = text+" "+unsureWords, false, false
	}
	key := "Its own. ritueel does not know it."
	switch {
	case state.ManagementKeyFactory == rootcard.Yes:
		key = "Still that of the factory."
	case state.ManagementKeyFactory != rootcard.No:
		key = "The card does not say whether it is that of the factory."
	case kept:
		key = "ritueel keeps it in a locked file."
	}
	return []HandRow{pin, puk, {PIN: "management", Name: "Management key", Text: key, Left: -1}}
}

// HandGPGRows are the rows of the GPG part, from the tries of its two PINs. byHand is false for a program that cannot open a
// card to test or change one.
func HandGPGRows(user, admin int, byHand, kept, known bool) []HandRow {
	const noWord = " The card does not say whether it is the factory PIN."
	text, can := handTries(user)
	can = can && byHand
	out := []HandRow{{PIN: HandGPG, Name: HandPINNames[HandGPG], Text: text + noWord, Test: can, Change: can, Left: user}}
	text, can = handTries(admin)
	can = can && byHand
	row := HandRow{PIN: HandGPGAdmin, Name: HandPINNames[HandGPGAdmin], Text: text + noWord, Test: can, Change: can, Left: admin}
	switch {
	case kept:
		row.Text, row.Test, row.Change = text+" "+keptWords, false, false
	case !known:
		row.Text, row.Test, row.Change = text+" "+unsureWords, false, false
	}
	return append(out, row)
}

// HandLines are the sentences before the typing of a value. owners are the owners whose keys the card holds, and unknown is
// true when it holds keys that ritueel does not know.
func HandLines(row HandRow, change bool, owners []string, unknown bool) []string {
	tries, _, _ := strings.Cut(row.Text, " tries left.")
	if !change {
		return []string{tries + " tries left. A wrong value uses one."}
	}
	lines := []string{tries + " tries left. A wrong old one uses one."}
	if row.Factory {
		lines[0] = tries + " tries left." // no old one is typed
	}
	if row.PIN != HandPIV && row.PIN != HandGPG {
		return lines
	}
	who := "you"
	if len(owners) > 0 {
		who = strings.Join(owners, " and ")
	}
	lines = append(lines, "The PIN is for all keys on this card, for "+who+", and for every other program that uses them. "+
		"A program that knows the old PIN and tries it by itself can lock the card.")
	if unknown {
		lines = append(lines, "The card also holds keys that ritueel does not know.")
	}
	return lines
}

// HandEmptyAnswerWords stand with the question for the old GPG admin PIN.
const HandEmptyAnswerWords = "Leave it empty only for a card that still has the factory Admin PIN. On another card that costs one try."

// HandFewForEmpty is true for an empty old GPG admin PIN on a card with two tries or fewer. An empty answer sends the factory
// PIN, so it is not sent there.
func HandFewForEmpty(row HandRow, change bool, current []byte) bool {
	return change && row.PIN == HandGPGAdmin && len(current) == 0 && row.Left <= daycard.MinTries
}

// HandTypedByAYubiKey reports whether the value is what a touched YubiKey types.
func HandTypedByAYubiKey(value []byte) bool {
	secret := apdu.NewSecret(value)
	defer secret.Wipe()
	return daycard.TypedByAYubiKey(secret)
}

// The words of the ends of an act on a PIN.
const (
	SaidRight     = "Right. The card has all its tries again."
	SaidChanged   = "Changed. The card has the new one."
	SaidNothing   = "Nothing was sent."
	SaidMoved     = "The card is not as it was when ritueel asked, so nothing was sent."
	SaidUnknown   = "The change was sent and the card did not answer, so it may have the old one or the new one. Read the tries of this card before you type anything, and send no value that you are not sure of."
	SaidTyped     = "A YubiKey typed this. Nothing was sent."
	SaidBefore    = "This value was sent before and was not accepted, so it is not sent again. Nothing was sent."
	SaidValue     = "The card takes no value like this: check the length and the signs. Nothing was sent."
	SaidFactory   = "That is the factory value. It is not sent."
	SaidSame      = "The old one and the new one are the same. Nothing was sent."
	SaidNotSame   = "The two new values were not the same. Nothing was sent."
	SaidNoAnswer  = "It was sent and the card did not answer, so a try may be spent. ritueel does not send it again."
	SaidFailed    = "ritueel could not do it."
	SaidTakeOut   = " Take the card out and put it back before you go on."
	SaidNotAlone  = "This card shares its PIN with other parts, or ritueel cannot tell, so nothing was sent."
	SaidUnchecked = "The card took the new one, and the check of it failed. Test it before you rely on it."
	SaidKept      = "A sealed file may keep this one, so ritueel does not send it. " + SaidNothing
	SaidReadTries = " Read the tries of this card before you go on."
	// SaidFewForEmpty is the end of an empty old GPG admin PIN on a card with two tries or fewer.
	SaidFewForEmpty = "The card has two tries or fewer left, so ritueel sends no factory PIN that you did not type. " + SaidNothing
)

// The reason codes of an end of an act on a PIN, as [HandEnd.Code] gives them.
const (
	HandCodeWrong    = "wrong-pin"
	HandCodeTriesLow = "pin-tries-low"
	HandCodeLocked   = "pin-locked"
	HandCodeDefault  = "pin-default"
	CodePINNotSent   = "pin-not-sent"
)

// HandEnd is how an act on a PIN ended, as both engines say it.
type HandEnd struct {
	Err            error
	Change         bool
	Before, After  int
	Unknown        bool
	TakeOut, Wrong bool
}

func (r HandEnd) is(errs ...error) bool {
	return slices.ContainsFunc(errs, func(e error) bool { return errors.Is(r.Err, e) })
}

// Code is "" for a done act and for a fault that has no reason code.
func (r HandEnd) Code() string {
	switch {
	case r.Err == nil, r.Unknown:
		return ""
	case r.Wrong:
		return HandCodeWrong
	case r.is(daycard.ErrTypedByAYubiKey, daycard.ErrSentBefore, rootcard.ErrSentBefore, rootcard.ErrDoubtful,
		daycard.ErrSameUserPIN, daycard.ErrSamePIN, rootcard.ErrSameValue, openpgpapp.ErrPINLength, daycard.ErrUserPINLength,
		daycard.ErrUserPINCharacter, daycard.ErrAdminPINCharacter, rootcard.ErrPINLength, rootcard.ErrPINCharacter,
		rootcard.ErrPUKForm, rootcard.ErrPINRule, rootcard.ErrPUKRule, rootcard.ErrPINNotAlone, rootcard.ErrFIPS,
		rootcard.ErrKept, daycard.ErrAdminPINKept):
		return CodePINNotSent
	case r.is(daycard.ErrFactoryPIN, rootcard.ErrFactoryPIN, rootcard.ErrFactoryPUK):
		return HandCodeDefault
	case r.is(rootcard.ErrPINBlocked, rootcard.ErrPUKBlocked):
		return HandCodeLocked
	case r.is(daycard.ErrTriesLow, rootcard.ErrLastTry):
		return HandCodeTriesLow
	}
	return ""
}

// Words says the end to the person.
func (r HandEnd) Words() string {
	var out string
	switch {
	case r.Err == nil && r.Change:
		out = SaidChanged
	case r.Err == nil:
		out = SaidRight
	case r.is(daycard.ErrTypedByAYubiKey):
		out = SaidTyped
	case r.is(daycard.ErrSentBefore, rootcard.ErrSentBefore, rootcard.ErrDoubtful):
		out = SaidBefore
	case r.is(daycard.ErrUserPINUnchecked, daycard.ErrNewPINUnchecked):
		out = SaidUnchecked
	case r.Unknown:
		out = SaidUnknown
	case r.Wrong:
		out = "Wrong."
		if r.After >= 0 {
			out += " " + strconv.Itoa(r.After) + " tries left."
		}
		if r.After == 1 {
			out = "Wrong. 1 try left."
		}
		if r.Change {
			out += " Nothing was changed."
		}
		out += " ritueel does not try again."
	case r.is(daycard.ErrFactoryPIN, rootcard.ErrFactoryPIN, rootcard.ErrFactoryPUK):
		out = SaidFactory
	case r.is(daycard.ErrSameUserPIN, daycard.ErrSamePIN, rootcard.ErrSameValue):
		out = SaidSame
	case r.is(openpgpapp.ErrPINLength, daycard.ErrUserPINLength, daycard.ErrUserPINCharacter, daycard.ErrAdminPINCharacter,
		rootcard.ErrPINLength, rootcard.ErrPINCharacter, rootcard.ErrPUKForm, rootcard.ErrPINRule, rootcard.ErrPUKRule):
		out = SaidValue
	case r.is(daycard.ErrPINUnanswered, rootcard.ErrUnanswered):
		out = SaidNoAnswer
	case r.is(rootcard.ErrPINNotAlone, rootcard.ErrFIPS):
		out = SaidNotAlone
	case r.is(daycard.ErrTriesLow, rootcard.ErrLastTry, rootcard.ErrPINBlocked, rootcard.ErrPUKBlocked):
		out = "The card has too few tries left. " + SaidNothing
	case r.is(rootcard.ErrKept, daycard.ErrAdminPINKept):
		out = SaidKept
	case r.Before < 0 && !r.TakeOut:
		// both engines read the tries before they send anything
		out = SaidFailed + " " + SaidNothing
	default:
		out = SaidFailed + SaidReadTries
	}
	if r.TakeOut {
		out += SaidTakeOut
	}
	return out
}

// RunHandPIV does one act on the PIV PIN or the PUK of the card that info describes. memory nil remembers nothing from before.
// notKept is true only when every folder was read and none keeps secrets of this card.
func RunHandPIV(ctx context.Context, open HandPINOpen, serial uint32, info mgmtapp.Info, memory *rootcard.PINMemory, puk, change, notKept bool, current, next []byte) HandEnd {
	out := HandEnd{Change: change, Before: -1, After: -1}
	if memory == nil {
		memory = new(rootcard.PINMemory)
	}
	var word rootcard.NotKept
	if notKept {
		word = rootcard.NotKeptByRitueel(serial)
	}
	r, err := HandPIN(ctx, HandPINIn{Serial: serial, PUK: puk, Change: change, NotKept: word,
		Alone:  rootcard.PINAloneOf(serial, info.FormFactor, info.FIPSSeries, info.FIPSCapable),
		Memory: memory, Open: open, Current: current, New: next})
	out.Err, out.Before, out.After, out.TakeOut = err, r.Before, r.After, r.TakeOut
	out.Unknown = err != nil && change && r.Outcome == rootcard.Unknown
	out.Wrong = rootcard.WrongSecret(err)
	return out
}

// RunHandGPG does one act on a PIN of the GPG part. open claims the card. memory nil remembers nothing from before.
// notKept is true only when every folder was read and none keeps secrets of this card. The values are copied into secrets of the engine, which wipes them.
func RunHandGPG(ctx context.Context, open func(context.Context, openpgpapp.Serial) (daycard.PINActSession, error), serial openpgpapp.Serial,
	memory *daycard.PINMemory, admin, change, notKept bool, current, next []byte) HandEnd {
	out := HandEnd{Change: change, Before: -1, After: -1}
	if memory == nil {
		memory = new(daycard.PINMemory)
	}
	session, err := open(ctx, serial)
	if err != nil {
		out.Err = err
		return out
	}
	act := daycard.NewPINAct(session, memory)
	defer func() { _ = act.Done() }()
	if _, err := act.Check(serial); err != nil {
		out.Err = err
		return out
	}
	old := apdu.NewSecret(current)
	var r daycard.PINReport
	switch {
	case !admin && change:
		r, err = act.ChangeUserPIN(old, apdu.NewSecret(next))
	case !admin:
		r, err = act.TestUserPIN(old)
	case change:
		known := daycard.KnownPIN(old)
		if len(current) == 0 {
			known = daycard.EmptyAnswer()
		}
		var word daycard.NotKept
		if notKept {
			word = daycard.NotKeptByRitueel(serial)
		}
		r, err = act.ChangeAdminPIN(known, apdu.NewSecret(next), word)
	default:
		r, err = act.TestAdminPIN(old)
	}
	out.Err, out.Before, out.After, out.TakeOut = err, r.Before, r.After, r.TakeOut
	out.Unknown = err != nil && change && r.Outcome == daycard.PINUnknown
	out.Wrong = errors.Is(err, daycard.ErrPINRefused) || errors.Is(err, daycard.ErrOldUserPINWrong) || errors.Is(err, daycard.ErrOldPINWrong)
	return out
}
