// Package guide holds the one list of goals and steps of ritueel: what a person can want, which steps lead there, in which order, and the words of each
// step. The app, the command line and the guides read their words from here and keep none of their own (record 0010, rule 4).
//
// [Goals] is the catalogue of goals: for each one its name, its command, its guide, the kinds of key and the places where it is possible, whether it
// works today, and the questions that it asks. [Expect] turns the answers into the steps, in the order in which the engine of package ceremony plans
// them, or says that the goal is not built. [PlanOf] gives the whole of what a screen shows, for what is built and for what is not: what to have
// ready, the grouped steps, the touches and the result. [NameCards] gives a card without a name its usual one. [Mark] says which steps are done,
// which one is next and which ones wait. [TextOf] gives the words of a kind of step.
//
// A person or an organisation can have more than one key, and one card can serve several keys. A list of steps is for one key.
//
// The package is pure. It reads no file, opens no card and writes nothing, and it does not know what exists already: a list says what the answers ask
// for, not what was done. It names the cards that wait for a touch and states no number of touches, because only the plan of a ceremony knows it.
package guide

// GoalID is the name of a goal.
type GoalID string

// The goals.
const (
	GoalMakeGPG      GoalID = "make-gpg"
	GoalMakeRoot     GoalID = "make-root"
	GoalMakeSoftware GoalID = "make-software"
	GoalAddCard      GoalID = "add-card"
	// GoalSignIntermediate signs the request of a service. ritueel never makes the key of a service.
	GoalSignIntermediate GoalID = "sign-intermediate"
	GoalRenew            GoalID = "renew"
	GoalReplace          GoalID = "replace"
	GoalEnd              GoalID = "end"
	GoalPublish          GoalID = "publish"
	GoalLostCard         GoalID = "lost-card"
	// GoalPractise is the goal of the first keys with test keys: its answers always count as a test.
	GoalPractise GoalID = "practise"
)

// Goal is something that a person wants to reach.
type Goal struct {
	ID GoalID `json:"id"`
	// Title is the name of the goal, on one line, and Summary one sentence.
	Title   string `json:"title"`
	Summary string `json:"summary"`
	// Command is the command of the goal in its agreed form. It is offered to a person only when CommandBuilt is true.
	Command      string `json:"command"`
	CommandBuilt bool   `json:"command_built"`
	// Guide is the page of the goal, as its path under docs without the ending.
	Guide string `json:"guide"`
	// Keys says for each kind of key that the goal is about where it is possible and whether it works today.
	Keys []Way `json:"keys"`
	// Asks are the questions of the goal, in their order, those of every kind of key together: see [Goal.Questions]. An answer that the goal does not
	// ask for is not read.
	Asks []Question `json:"asks"`
	// Next are the goals to offer as the next step when this one is done.
	Next []GoalID `json:"next,omitempty"`
}

// Way is how a goal stands with one kind of key.
type Way struct {
	Key KeyType `json:"key"`
	// Places are the places where the main key, or the root keys, can live.
	Places []Place `json:"places"`
	// Below are the places where the keys below can live: the day-to-day keys, the signing key, the key of a service. It is empty where the goal makes
	// none and needs to know none.
	Below []Place `json:"below,omitempty"`
	// Built are the places of the main key, or of the root keys, with which the goal works today. It is empty for a goal that is not built.
	Built []Place `json:"built,omitempty"`
	// Limit is one sentence about what does not work today, or what the goal needs.
	Limit string `json:"limit"`
	// Today are the present commands that do the work, where some do.
	Today []string `json:"today,omitempty"`
}

// KeyType is a kind of key. The kind of a step is another thing: see [Kind].
type KeyType string

// The kinds of key.
const (
	// KeyGPG is a person's own GPG key.
	KeyGPG KeyType = "gpg"
	// KeyRoot is a certificate root.
	KeyRoot KeyType = "root"
	// KeySoftware is a GPG key with which releases are signed.
	KeySoftware KeyType = "software"
)

// Place is where a key lives.
type Place string

// The places of a key.
const (
	PlaceCards Place = "cards"
	PlaceCloud Place = "cloud"
	PlaceFile  Place = "file"
)

// QuestionID is the name of a question, and of the answer to it.
type QuestionID string

// The questions. Each one is answered by the field of [Answers] with the same name.
const (
	AskKey        QuestionID = "key"
	AskPlace      QuestionID = "place"
	AskNewPlace   QuestionID = "new_place"
	AskBelow      QuestionID = "below"
	AskOldKey     QuestionID = "old_key"
	AskDailyCards QuestionID = "daily_cards"
	AskTest       QuestionID = "test"
	AskLost       QuestionID = "lost"
	AskNames      QuestionID = "names"
	AskRequest    QuestionID = "request"
)

// QuestionType says what an answer looks like.
type QuestionType string

// The types of a question.
const (
	// TypeChoice is one of the choices of the question.
	TypeChoice QuestionType = "choice"
	// TypeYesNo is yes or no.
	TypeYesNo QuestionType = "yes-no"
	// TypeCount is a whole number from Min to Max.
	TypeCount QuestionType = "count"
	// TypeCard is the name of one card.
	TypeCard QuestionType = "card"
	// TypeNames are the names of the cards. An empty list takes the usual names.
	TypeNames QuestionType = "names"
)

// Question is one thing to ask before the steps are known.
type Question struct {
	ID   QuestionID   `json:"id"`
	Text string       `json:"text"`
	Type QuestionType `json:"type"`
	// For are the kinds of key that the question fits. It is empty for a question that fits every kind.
	For []KeyType `json:"for,omitempty"`
	// Choices are the answers of a question of the type choice.
	Choices []Choice `json:"choices,omitempty"`
	// Min and Max bound a count.
	Min int `json:"min,omitempty"`
	Max int `json:"max,omitempty"`
}

// Choice is one answer to choose.
type Choice struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Summary is one sentence about what the choice means.
	Summary string `json:"summary"`
}

// MaxDailyCards is the largest number of day-to-day cards that a list is made for.
const MaxDailyCards = 9

// Answers are the answers to the questions of a goal.
type Answers struct {
	Goal GoalID `json:"goal"`
	// Key is the kind of key. A goal about one kind only does not ask it.
	Key KeyType `json:"key,omitempty"`
	// Place is where the main key, or the root keys, live, and Below where the keys below live. NewPlace is where a key that replaces one shall live.
	Place    Place `json:"place,omitempty"`
	Below    Place `json:"below,omitempty"`
	NewPlace Place `json:"new_place,omitempty"`
	// OldKey says that a GPG key exists already and is to be taken over. In a practice a test key plays its part.
	OldKey bool `json:"old_key"`
	// DailyCards is the number of day-to-day cards: those to set up for a new key, and those in use, a lost one included, for every other goal.
	DailyCards int `json:"daily_cards"`
	// Test says that the keys are test keys.
	Test bool `json:"test"`
	// Lost is the name of the lost card.
	Lost string `json:"lost,omitempty"`
	// Request is the program that made the request for an intermediate.
	Request RequestID `json:"request,omitempty"`
	// Service is the name of the service whose request the goal signs, once it is taken. No plan is made from it: it says which
	// request a goal that was stopped goes on with.
	Service string `json:"service,omitempty"`
	// Names are the names of the cards.
	Names Names `json:"names"`
}

// Names are the names of the cards, as the card files have them. A list that is empty gets the usual names; one that is not must name every card.
type Names struct {
	// Root are the two root cards. For a GPG key the first holds the published main key, and the second its standby.
	Root []string `json:"root,omitempty"`
	// Daily are the day-to-day cards.
	Daily []string `json:"daily,omitempty"`
	// NewRoot is the root card that replaces a lost one.
	NewRoot string `json:"new_root,omitempty"`
	// NewDaily are the day-to-day cards that this goal adds.
	NewDaily []string `json:"new_daily,omitempty"`
	// NewPair are the two root cards of a new key that replaces one.
	NewPair []string `json:"new_pair,omitempty"`
	// Signing are the cards with a signing key.
	Signing []string `json:"signing,omitempty"`
}

// At is who does a step, and with what.
type At string

// Where a step is done.
const (
	// AtCard is a step of the engine on a card, or with the secrets of a card.
	AtCard At = "card"
	// AtFile is a step of the engine with a file, and no card.
	AtFile At = "file"
	// AtYou is a step that the person does. The engine neither does it nor sees it.
	AtYou At = "you"
	// AtCloud is a step in a cloud key service. The engine has no such step yet.
	AtCloud At = "cloud"
)

// Bundle says in which folder of keys a step runs.
type Bundle string

// BundlePersonal is the folder of the person's own GPG key, for a step of a list that belongs to the folder of a certificate root.
const BundlePersonal Bundle = "personal"

// Presence says how a card takes part in a step.
type Presence string

// The kinds of presence.
const (
	// PresenceIn is a card that the step needs. With one card reader the program says when to change cards.
	PresenceIn Presence = "in"
	// PresenceOneOf is one of the cards with this presence. The plan of the ceremony names which.
	PresenceOneOf Presence = "one-of"
	// PresenceOut is a card that must not be plugged in.
	PresenceOut Presence = "out"
)

// CardNeed is one card of a step.
type CardNeed struct {
	Name     string   `json:"name"`
	Presence Presence `json:"presence"`
}

// State says where a step stands.
type State string

// The states that [Mark] gives.
const (
	StateDone  State = "done"
	StateNext  State = "next"
	StateWaits State = "waits"
)

// Step is one step of a list.
type Step struct {
	// ID names the step in its list. It is the kind, and after a colon the card or a number where the kind stands more than once.
	ID   string `json:"id"`
	Kind Kind   `json:"kind"`
	At   At     `json:"at"`
	// Group is the group of the step in this list. It is that of its kind. A kind without one takes the group of the next step that has one, because it
	// prepares that step, and the publishing takes the group of the step before it.
	Group GroupID `json:"group,omitempty"`
	// Touch are the cards that wait for a touch in the step. Only [PlanOf] sets it. How often they wait, only the plan of a ceremony knows.
	Touch []string `json:"touch,omitempty"`
	// Change is the word of the engine for what the step does, or "" where the engine has none.
	Change string `json:"change,omitempty"`
	// Card is the name of the card that the step is about, or "".
	Card string `json:"card,omitempty"`
	// Bundle is "" for the bundle of the list.
	Bundle Bundle `json:"bundle,omitempty"`
	// After are the IDs of the steps that must be done before this one. They all stand earlier in the list.
	After []string `json:"after,omitempty"`
	// Cards are the cards that must be there and those that must not.
	Cards []CardNeed `json:"cards,omitempty"`
	// NoOthers says that no card may be plugged in but those that Cards asks for, also one that the list does not know.
	NoOthers bool `json:"no_others,omitempty"`
	// Command is the command line of the step, run in the folder of the keys. Words in capitals are for the person to fill in. It is "" where
	// ritueel has no command for the step.
	Command string `json:"command,omitempty"`
	// State is "" until [Mark] sets it.
	State State `json:"state,omitempty"`
}
