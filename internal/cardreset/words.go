package cardreset

import (
	"regexp"
	"strings"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
)

// The reason codes of this package, beside those of package cardview. Each has a help code of package stophelp.
const (
	// ReasonChanged marks a card, a list or a folder that is not as the person saw it.
	ReasonChanged = "card-changed"
	// ReasonUnfinished marks a reset that began and whose end was not seen.
	ReasonUnfinished = "reset-unfinished"
	// ReasonMakerKey marks a part that was emptied and that shows another certificate of the maker since.
	ReasonMakerKey = "maker-key-changed"
	// ReasonNeverEmpty marks a card that the person marked as one that is never emptied.
	ReasonNeverEmpty = "card-never-empty"
	// ReasonNoName marks a card without a name, for which no yes can be typed.
	ReasonNoName = "card-without-name"
	// ReasonNotBuilt marks a part that this version does not empty.
	ReasonNotBuilt = "part-not-built"
	// ReasonInUse marks a folder that another ritueel works in.
	ReasonInUse = "bundle-in-use"
)

const lookAgain = "Then look at this page again."

// The refusals of this package. Each says what is wrong and the way out.
var (
	refuseNotBuilt = cardview.Refusal{
		Reason: ReasonNotBuilt,
		Words:  "This version of ritueel empties only the GPG part of a card.",
		WayOut: "Wait for a later version, or use the tool of the card maker. It does not know which keys are in use, so check your records first.",
	}
	refuseNeverEmpty = cardview.Refusal{
		Reason: ReasonNeverEmpty,
		Words:  "This card is marked as one that is never emptied.",
		WayOut: "Use another card. If the mark is wrong, take it away on the page of this card: type its name there, or its role when it has no name. " + lookAgain,
	}
	refuseMarkUnknown = cardview.Refusal{
		Reason: cardview.ReasonRecords,
		Words:  "ritueel could not read whether this card is marked as one that is never emptied.",
		WayOut: "Repair or bring back your list. " + lookAgain,
	}
	refuseNoName = cardview.Refusal{
		Reason: ReasonNoName,
		Words:  "This card has no name in your list.",
		WayOut: "Give the card a name first. You type that name to say yes. " + lookAgain,
	}
	refuseNotRead = cardview.Refusal{
		Reason: cardview.ReasonNotReadable,
		Words:  "ritueel could not read the card.",
		WayOut: "Put the card in, and close other programs that use it. " + lookAgain,
	}
	refuseNotSaid = cardview.Refusal{
		Reason: cardview.ReasonNotReadable,
		Words:  "The card does not say all that ritueel must know before it empties the GPG part.",
		WayOut: "ritueel cannot empty this card. The tool of the card maker can, but it does not know which keys are in use, so check your records first.",
	}
	refuseAppOff = cardview.Refusal{
		Reason: cardview.ReasonNotReadable,
		Words:  "The GPG part of this card is not there, or it is switched off for USB.",
		WayOut: "Switch it on with the tool of the card maker. " + lookAgain,
	}
	refuseTooOld = cardview.Refusal{
		Reason: cardview.ReasonTooOld,
		Words:  "This card is too old for ritueel. It needs firmware 5.7.4 or newer.",
		WayOut: "Use the tool of the card maker. It does not know which keys are in use, so check your records first.",
	}
	refuseBlocked = cardview.Refusal{
		Reason: cardview.ReasonResetBlock,
		Words:  "This card does not allow a reset of this part by ritueel.",
		WayOut: "Use the tool of the card maker. It does not know which keys are in use, so check your records first.",
	}
	refuseNotThere = cardview.Refusal{
		Reason: cardview.ReasonNotReadable,
		Words:  "ritueel does not find this card in the computer.",
		WayOut: "Put the card in. " + lookAgain,
	}
	refuseOtherCard = cardview.Refusal{
		Reason: cardview.ReasonNotReadable,
		Words:  "Another card is at this USB port. It was only asked which card it is.",
		WayOut: "Put in the card that you mean, and take the other one out. " + lookAgain,
	}
	refuseChanged = cardview.Refusal{
		Reason: ReasonChanged,
		Words:  "The card, your list or a folder is not as it was when you said yes. Nothing was deleted.",
		WayOut: "Check that this is the card that you mean. Then look at this page again, and decide anew.",
	}
	refuseUsed = cardview.Refusal{
		Reason: ReasonChanged,
		Words:  "This yes was used already, and a yes counts once.",
		WayOut: "Look at this page again, and decide anew.",
	}
	refuseRecords = cardview.Refusal{
		Reason: cardview.ReasonRecords,
		Words:  "ritueel could not read which locked Admin PIN a folder holds for this card.",
		WayOut: "Run ritueel check in that folder and repair what it names. " + lookAgain,
	}
	refuseCardFile = cardview.Refusal{
		Reason: cardview.ReasonRecords,
		Words:  "ritueel could not write a higher admin_pin_generation into a card file. Nothing was deleted.",
		WayOut: "Write the next number as admin_pin_generation into the card file of this card by hand, in each folder that set its Admin PIN. " + lookAgain,
	}
	refuseFolderGone = cardview.Refusal{
		Reason: cardview.ReasonFolder,
		Words:  "A folder on your list is not there any more. Nothing was deleted.",
		WayOut: "Bring the folder back from your backup, or take it off the list on purpose. " + lookAgain,
	}
	refuseFolderInUse = cardview.Refusal{
		Reason: ReasonInUse,
		Words:  "Another ritueel works in a folder on your list. Nothing was deleted.",
		WayOut: "Wait until it has ended, or end it. " + lookAgain,
	}
	refuseNoLock = cardview.Refusal{
		Reason: ReasonInUse,
		Words:  "A folder on your list cannot be locked, so another ritueel could work in it at the same time. Nothing was deleted.",
		WayOut: "Move the folder to a disk of this computer, and give your list the new place. " + lookAgain,
	}
	refuseUnfinished = cardview.Refusal{
		Reason: ReasonUnfinished,
		Words:  "ritueel began to empty the GPG part and did not see the end.",
		WayOut: "Take the card out, put it back in and look at this page again. It says where the card stands. Then finish with a new yes, or leave the card as it is.",
	}
	refuseSwitchOn = cardview.Refusal{
		Reason: cardview.ReasonNotReadable,
		Words:  "ritueel sent the command that switches the GPG part on, and still cannot read the part.",
		WayOut: "Take the card out, put it back in and look at this page again. When it says the same, ritueel cannot read this card. The tool of the card maker may.",
	}
	refuseMakerKey = cardview.Refusal{
		Reason: ReasonMakerKey,
		Words:  "The GPG part is empty, and the card now shows another certificate of its maker than before.",
		WayOut: "Put no key on this card. Keep it, and tell the project which message you got.",
	}
)

// Error is why a card was not emptied, or not to the end. Its text holds the reasons and their ways out. It names no card
// and no cause.
type Error struct {
	// Refusals are the reasons, at least one.
	Refusals []cardview.Refusal
	// NotRead is what could not be read, for the person's own screen: it holds paths and names of owners. A long number in
	// a reason is left out, because it can be a serial number.
	NotRead []cardfacts.NotRead

	// judged is true for an answer that came from a whole reading: after a yes it means that something changed.
	judged bool
}

// Error says the reasons with their ways out.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("cardreset:")
	for _, r := range e.Refusals {
		b.WriteString(" " + r.Words + " " + r.WayOut + " (" + r.Reason + ")")
	}
	return b.String()
}

// Reasons are the reason codes.
func (e *Error) Reasons() []string {
	var out []string
	for _, r := range e.Refusals {
		out = append(out, r.Reason)
	}
	return out
}

func refused(r ...cardview.Refusal) *Error { return &Error{Refusals: r} }

// numbers finds what can be a serial number. The name of the folder of a ceremony begins like one and is no secret.
var numbers = regexp.MustCompile(`\d{8}T\d{6}Z|\d{5,}`)

// withoutNumbers is the list with no long number in a reason.
func withoutNumbers(list []cardfacts.NotRead) []cardfacts.NotRead {
	var out []cardfacts.NotRead
	for _, n := range list {
		n.Why = numbers.ReplaceAllStringFunc(n.Why, func(s string) string {
			if strings.Contains(s, "T") {
				return s
			}
			return "(a number)"
		})
		out = append(out, n)
	}
	return out
}
