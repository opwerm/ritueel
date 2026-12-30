package guide

import (
	"slices"
	"strings"
)

// ResultKind says what a line of the result is about.
type ResultKind string

// The kinds of a line about one card, or about one place without a card.
const (
	// ResultPublishedCard is the root card with the published main key, and ResultStandbyCard the one with its standby.
	ResultPublishedCard ResultKind = "published-card"
	ResultStandbyCard   ResultKind = "standby-card"
	ResultRootCard      ResultKind = "root-card"
	ResultDailyCard     ResultKind = "daily-card"
	ResultSigningCard   ResultKind = "signing-card"
	ResultCloudKey      ResultKind = "cloud-key"
	ResultKeyFile       ResultKind = "key-file"
	ResultSigningKey    ResultKind = "signing-key"
	ResultIntermediate  ResultKind = "intermediate"
	ResultLostCard      ResultKind = "lost-card"
	// ResultOldCard is a day-to-day card of a main key that is replaced or lost.
	ResultOldCard ResultKind = "old-card"
)

// The kinds of a line about something that the person agrees to.
const (
	ResultStays           ResultKind = "stays"
	ResultOldKey          ResultKind = "old-key"
	ResultMailKey         ResultKind = "mail-key"
	ResultCardSecrets     ResultKind = "card-secrets"
	ResultRevocationFiles ResultKind = "revocation-files"
	ResultLasts           ResultKind = "lasts"
	ResultPublish         ResultKind = "publish"
	ResultTestKeys        ResultKind = "test-keys"
)

// ResultLine is one line of what the person will have, and of what they agree to with it.
type ResultLine struct {
	Kind ResultKind `json:"kind"`
	// Card is the name of the card that the line is about, or "". The words do not repeat it.
	Card string `json:"card,omitempty"`
	// Fresh says that the card is new with this goal.
	Fresh bool `json:"fresh,omitempty"`
	// Title is at most six words, on one line, and Text at most four sentences.
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Result returns what the answers of a person bring. It refuses what [PlanOf] refuses. Like a list of steps it says what the answers ask for, not what
// was done, and a line can be about something that is not built yet.
func Result(a Answers) ([]ResultLine, error) {
	p, err := PlanOf(a)
	return p.Result, err
}

type lines []ResultLine

func (r *lines) add(kind ResultKind, title, text string) {
	*r = append(*r, ResultLine{Kind: kind, Title: title, Text: text})
}

func (r *lines) card(kind ResultKind, name string, fresh bool, what, text string) {
	title := strings.ToUpper(what[:1]) + what[1:]
	if fresh {
		title = "New " + what
	}
	*r = append(*r, ResultLine{Kind: kind, Card: name, Fresh: fresh, Title: title, Text: text})
}

// result makes the lines of answers that are normalised, with the steps of their list.
func result(a Answers, steps []Step) []ResultLine {
	var r lines
	n := a.Names
	root := a.Key == KeyRoot
	makes := a.Goal == GoalMakeGPG || a.Goal == GoalMakeRoot || a.Goal == GoalMakeSoftware || a.Goal == GoalPractise
	lostDaily := a.Lost != "" && slices.Contains(n.Daily, a.Lost)
	lostSigning := a.Lost != "" && slices.Contains(n.Signing, a.Lost)
	lostPublished := !root && len(n.Root) > 0 && a.Lost == n.Root[0]
	has := func(kinds ...Kind) bool {
		return slices.ContainsFunc(steps, func(s Step) bool { return slices.Contains(kinds, s.Kind) })
	}

	// the cards
	lost := func(name string) {
		text := "Its main key is ended, and every day-to-day key under it ends with it."
		switch {
		case lostDaily:
			text = "Its keys to sign and to log in are ended. Nothing that the card signs from now on counts."
		case lostSigning:
			text = "Its signing key is ended as stolen. Others then distrust every release that it signed, also your good ones."
		case root:
			text = "Its root key leaves the root list. Whoever reads the new list no longer trusts it."
		case !lostPublished:
			text = "Its standby key is ended. No other key ends with it."
		}
		r.card(ResultLostCard, name, false, "lost card", text)
	}
	rootCard := func(name string, i int, fresh bool) {
		switch {
		case root:
			r.card(ResultRootCard, name, fresh, "root card", "Holds a root key. The two root cards back each other up.")
		case i == 0:
			r.card(ResultPublishedCard, name, fresh, "root card", "Holds your published main key, the one that others trust. Keep it apart from the other root card.")
		default:
			r.card(ResultStandbyCard, name, fresh, "root card", "Holds a standby main key of its own, for the day when the other root card is lost. Keep it in another place.")
		}
	}
	daily := func(name string, fresh bool) {
		r.card(ResultDailyCard, name, fresh, "day-to-day card", "Signs, logs in and opens encrypted mail for you. It holds no main key. It asks for its GPG PIN.")
	}
	for i, c := range n.Root {
		switch {
		case c == a.Lost:
			lost(c)
		case lostPublished:
			rootCard(c, 0, false)
		default:
			rootCard(c, i, makes)
		}
	}
	if n.NewRoot != "" {
		rootCard(n.NewRoot, 1, true)
	}
	for i, c := range n.NewPair {
		rootCard(c, i, true)
	}
	place := a.Place
	if a.Goal == GoalReplace {
		place = a.NewPlace
	}
	switch {
	case !makes && a.Goal != GoalReplace:
	case place == PlaceCloud:
		r.add(ResultCloudKey, "Key in the cloud", "The key lives in a cloud key service and never leaves it.")
	case place == PlaceFile && root && a.Test:
		r.add(ResultKeyFile, "Test keys in files", "Two root keys for practice, in files. They can never become real ones.")
	case place == PlaceFile:
		r.add(ResultKeyFile, "Key in a locked file", "The key is locked with your passphrase. A file can be copied without a trace.")
	}
	for _, c := range n.Daily {
		switch {
		case c == a.Lost:
			lost(c)
		case lostPublished || a.Goal == GoalReplace:
			r.card(ResultOldCard, c, false, "day-to-day card", "Keep it. It still opens the mail sent so far. Its keys to sign and to log in end with the old main key.")
		default:
			daily(c, makes)
		}
	}
	for _, c := range n.NewDaily {
		daily(c, true)
	}
	for i, c := range n.Signing {
		if c == a.Lost {
			lost(c)
			continue
		}
		r.card(ResultSigningCard, c, makes || i == 1, "signing card", "Holds a signing key. You sign each release by hand with it.")
	}

	// what is new beside the cards
	if a.Key == KeySoftware && has(KindMakeSigningKey) && a.Below != PlaceCards {
		text := "Your release workflow signs with a key in a cloud key service. The key never leaves the service."
		if a.Below == PlaceFile {
			text = "Your release workflow signs with a key in a locked file, which can be copied."
		}
		r.add(ResultSigningKey, "The signing key", text)
	}
	if a.Goal == GoalSignIntermediate {
		text := "The service gets a certificate for its own key, signed by your root. The service makes and keeps that key."
		if a.Request != RequestSluis {
			text += " " + Plain + " You set the names and the use."
		}
		r.add(ResultIntermediate, "Intermediate of your service", text)
	}

	// what stays and what ends
	switch {
	case a.Goal == GoalAddCard:
		r.add(ResultStays, "What stays valid", "No key is ended. Every other key and card works as before.")
	case a.Goal == GoalLostCard && lostPublished:
		r.add(ResultStays, "What stays valid", "The standby key on your other root card takes over as the published key.")
	case a.Goal == GoalLostCard:
		r.add(ResultStays, "What stays valid", "Every other key and every other card works as before.")
	case a.Goal == GoalRenew:
		r.add(ResultStays, "What stays valid", "No key is made and none is ended. The same keys sign what was due again.")
	case a.Goal == GoalReplace:
		r.add(ResultStays, "What stays for now", "The old key stays valid until you end it, on a day that you choose.")
	case a.Goal == GoalSignIntermediate:
		r.add(ResultStays, "What stays valid", "Your root keys and every certificate that they signed stay as they are.")
	}
	switch {
	case a.OldKey && a.Test:
		r.add(ResultOldKey, "Your old key", "A test key plays its part. Your real key is not used and not changed.")
	case a.OldKey:
		r.add(ResultOldKey, "Your old key", "It stays valid and signs for the new main key. Nothing of it is ended.")
	case a.Goal == GoalEnd:
		r.add(ResultOldKey, "The old key", "It ends on the day that you choose. This cannot be taken back.")
	}
	switch {
	case has(KindMakeEncryptionKey):
		r.add(ResultMailKey, "The mail key", "One key for encrypted mail stands on every new day-to-day card. A backup of it is sealed with your passphrase.")
	case has(KindLoadEncryptionKey):
		r.add(ResultMailKey, "The mail key", "The new card gets the same mail key as your other day-to-day cards, from its backup. You need the passphrase of the backup.")
	case lostDaily:
		r.add(ResultMailKey, "The mail key", "It is not ended. Whoever has the lost card and its PIN can read the mail sent so far.")
	}
	if has(KindAdoptRootCard, KindSetUpDailyCard) {
		r.add(ResultCardSecrets, "The secrets of the new cards",
			"ritueel sets a random secret on each new card and seals it in the folder of the key. You will not know it.")
	}
	if has(KindKeepRevocationFiles, KindAdoptOldKey) {
		r.add(ResultRevocationFiles, "The files that end a key",
			"Keep them in two places, apart from the cards. Whoever has one of these files can end the key, but cannot sign with it.")
	}
	switch {
	case makes && !a.Test:
		r.add(ResultLasts, "How long it lasts", "A main key or root key is valid for three years, and the keys below for 13 months. You renew them each year.")
	case a.Goal == GoalRenew:
		r.add(ResultLasts, "How long it lasts", "The next renewal is due in about a year.")
	}
	switch {
	case a.Test:
		r.add(ResultTestKeys, "Only test keys", "Every key here is a test key. Nobody will trust it, and nothing is published.")
	case has(KindPublish, KindSendPublicKey):
		r.add(ResultPublish, "What is published", "The public files that show which keys count now. What is published cannot be taken back.")
	}
	return r
}
