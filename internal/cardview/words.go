package cardview

// The reasons of a refusal. Each has a help code of package stophelp.
const (
	ReasonNotReadable = "card-not-readable"
	ReasonRecords     = "card-records-not-read"
	ReasonTooOld      = "firmware-old"
	ReasonPartOff     = "card-part-off"
	ReasonResetBlock  = "reset-blocked"
	ReasonInUse       = "card-holds-key-in-use"
	ReasonKeyGone     = "card-key-gone"
	ReasonInPlan      = "card-in-plan"
	ReasonFolder      = "card-folder-missing"
	ReasonNotReset    = "card-not-reset"
	ReasonOldMail     = "card-opens-old-mail"
)

// Refusal is one reason why a part is not reset: what is wrong, and the way out. No answer of a person opens it.
type Refusal struct {
	Reason, Words, WayOut string
}

const (
	checkRecordsFirst = "Use the tool of the card maker. It does not know which keys are in use, so check your records first."
	lostIsNoEnd       = "A lost report does not end an encryption key: it stays in use until a new one replaces it."
)

// refusals is the one table of the words of a refusal. Its order is the order in which refusals are given. No way out
// tells a person to empty a card: after it, the person looks at the page again.
var refusals = []Refusal{
	{
		Reason: ReasonNotReadable,
		Words:  "ritueel could not read all that it needs about this card.",
		WayOut: "Close other programs that use the card, then look at this page again. A card that never says it can only " +
			"be handled with the tool of the card maker, and that tool does not know which keys are in use.",
	},
	{
		Reason: ReasonRecords,
		Words: "ritueel could not read your list, a folder or a plan, or a record in it. So it cannot say whether a key on " +
			"this card is in use.",
		WayOut: "Repair or bring back what cannot be read: the list, the folder or the plan. Then look at this page again. " +
			"Do not reset this card in another way before that.",
	},
	{
		Reason: ReasonTooOld,
		Words:  "This card is too old for ritueel. It needs firmware 5.7.4 or newer.",
		WayOut: checkRecordsFirst,
	},
	{
		Reason: ReasonPartOff,
		Words:  "The passkey part of this card is switched off.",
		WayOut: "Switch the passkey part on, then look at this page again.",
	},
	{
		Reason: ReasonResetBlock,
		Words:  "This card does not allow a reset of this part by ritueel.",
		WayOut: checkRecordsFirst,
	},
	{
		Reason: ReasonInUse,
		Words:  "This card holds a key in use, so no part of it is reset.",
		WayOut: "Replace or end the key first. To end a real key today, use ritueel revoke and then ritueel apply. " +
			"If it is ended on another computer, copy the newer folder here. " + lostIsNoEnd + " " +
			"If no root card works any more, publish the stored revocation by hand and take the folder off the list.",
	},
	{
		Reason: ReasonKeyGone,
		Words:  "Your records name this card for a key in use, but ritueel does not see that key on it.",
		WayOut: "Check that this is the card that your records mean. If the key is really gone from it, report the card " +
			"as lost. Then look at this page again. " + lostIsNoEnd,
	},
	{
		Reason: ReasonInPlan,
		Words:  "A stopped plan or an open ceremony names this card, or a card that ritueel cannot tell apart from it.",
		WayOut: "Go on with it, or end it. Then look at this page again.",
	},
	{
		Reason: ReasonFolder,
		Words:  "A folder on your list cannot be read, and this card may belong to it.",
		WayOut: "Bring the folder back from your backup, or take it off the list on purpose. Then look at this page again.",
	},
	{
		Reason: ReasonNotReset,
		Words:  "ritueel does not empty a server card.",
		WayOut: "Take the card file out of the folder when the service is gone. Then look at this page again.",
	},
	{
		Reason: ReasonOldMail,
		Words:  "This card still opens old mail.",
		WayOut: "Keep this card. It opens your old mail.",
	},
}

// The other fixed sentences.
const (
	wordsNotSeenPart    = "ritueel could not see all places of this part."
	wordsPasskeys       = "ritueel cannot list passkeys."
	wordsOldBackups     = "Old backups may open only with this card."
	wordsNewerCopy      = "Do you have a newer copy of the folder of %s on another computer?"
	wordsNoSecondCard   = "There is no second card."
	wordsInUseByRecord  = "A record says that this key is in use."
	wordsOurKey         = "ritueel made a key in this place. Your records here do not show which one."
	wordsAnotherProgram = "Another program may have put it there. It may open a computer, a server or a website."
	wordsMayBeThatKey   = "Place %s holds a key that the card does not show. It may be that key."
	linePasskeys        = "delete all passkeys"
)
