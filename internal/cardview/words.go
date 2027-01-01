package cardview

import "slices"

// The reasons of a refusal. Each has a help code of package stophelp.
const (
	ReasonNotReadable = "card-not-readable"
	ReasonTooOld      = "firmware-old"
	ReasonResetBlock  = "reset-blocked"
	ReasonInUse       = "card-holds-key-in-use"
	ReasonKeyGone     = "card-key-gone"
	ReasonInPlan      = "card-in-plan"
	ReasonFolder      = "card-folder-missing"
	ReasonNotReset    = "card-not-reset"
)

// Refusal is one reason why a part is not reset: what is wrong, and the way out. No answer of a person opens it.
type Refusal struct {
	Reason, Words, WayOut string
}

// refusals is the one table of the words of a refusal. Its order is the order in which refusals are given.
var refusals = []Refusal{
	{
		Reason: ReasonNotReadable,
		Words:  "ritueel could not read all that it needs about this card.",
		WayOut: "Close other programs that use the card and try again. If the card never says it, use the tool of the card maker.",
	},
	{
		Reason: ReasonTooOld,
		Words:  "This card is too old for ritueel. It needs firmware 5.7.4 or newer.",
		WayOut: "Use the tool of the card maker.",
	},
	{
		Reason: ReasonResetBlock,
		Words:  "This card does not allow a reset of this part by ritueel.",
		WayOut: "Use the tool of the card maker.",
	},
	{
		Reason: ReasonInUse,
		Words:  "This part holds a key in use.",
		WayOut: "Replace or end the key first. If it is ended on another computer, copy the newer folder here.",
	},
	{
		Reason: ReasonKeyGone,
		Words:  "Your records name this card for a key in use, but ritueel does not see that key on it.",
		WayOut: "Report the card as lost. Then empty it.",
	},
	{
		Reason: ReasonInPlan,
		Words:  "A stopped plan or an open ceremony names this card.",
		WayOut: "Go on with it, or end it. Then try again.",
	},
	{
		Reason: ReasonFolder,
		Words:  "A folder on your list cannot be read, and this card may belong to it.",
		WayOut: "Bring the folder back from your backup, or take it off the list on purpose.",
	},
	{
		Reason: ReasonNotReset,
		Words:  "ritueel does not empty a server card, or an old card that still opens old mail.",
		WayOut: "Take the card file out of the folder when you need it no more.",
	},
}

func refusal(reason string) Refusal {
	if i := slices.IndexFunc(refusals, func(r Refusal) bool { return r.Reason == reason }); i >= 0 {
		return refusals[i]
	}
	// A reason with no words is still a refusal.
	return Refusal{Reason: reason, Words: refusals[0].Words, WayOut: refusals[0].WayOut}
}

// The other fixed sentences.
const (
	wordsNotSeenPart  = "ritueel could not see all places of this part."
	wordsPasskeys     = "ritueel cannot list passkeys."
	wordsOldBackups   = "Old backups may open only with this card."
	wordsNewerCopy    = "Do you have a newer copy of the folder of %s on another computer?"
	wordsNoSecondCard = "There is no second card."
)
