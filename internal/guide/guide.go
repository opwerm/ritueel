// Package guide holds the one list of goals and steps of ritueel: what a person can want, which steps lead there, in which order, and the words of each
// step. The guided mode, the local page and the guides read their words from here and keep none of their own (record 0010, rule 4).
//
// [Goals] is the catalogue of goals with the questions that each one asks. [Expect] turns the answers into the steps, in the order in which the engine
// of package ceremony plans them. [Mark] says which steps are done, which one is next and which ones wait. [TextOf] gives the words of a kind of step.
//
// The package is pure. It reads no bundle, opens no card and writes nothing, and it does not know what a bundle holds: a list says what the answers ask
// for, not what was done. It states no number of touches, because only the plan of a ceremony knows it.
package guide

// GoalID is the name of a goal.
type GoalID string

// The goals.
const (
	GoalFirstKeys GoalID = "first-keys"
	GoalRenewal   GoalID = "renewal"
	GoalLostCard  GoalID = "lost-card"
	GoalDailyCard GoalID = "daily-card"
	// GoalRehearsal is the goal of the first keys with test keys: its answers always count as a test.
	GoalRehearsal GoalID = "rehearsal"
)

// Goal is something that a person wants to reach.
type Goal struct {
	ID GoalID `json:"id"`
	// Title is one short line, and Summary one sentence.
	Title   string `json:"title"`
	Summary string `json:"summary"`
	// Learn is the page that holds the reasons, as its path under docs without the ending.
	Learn string `json:"learn"`
	// Asks are the questions of the goal, in their order. An answer that the goal does not ask for is not read.
	Asks []Question `json:"asks"`
}

// QuestionID is the name of a question, and of the answer to it.
type QuestionID string

// The questions. Each one is answered by the field of [Answers] with the same name.
const (
	AskWho        QuestionID = "who"
	AskRoot       QuestionID = "root"
	AskOldKey     QuestionID = "old_key"
	AskDailyCards QuestionID = "daily_cards"
	AskTest       QuestionID = "test"
	AskLost       QuestionID = "lost"
	AskNames      QuestionID = "names"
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
	// TypeCard is the name of one card of the bundle.
	TypeCard QuestionType = "card"
	// TypeNames are the names of the cards. An empty list takes the usual names.
	TypeNames QuestionType = "names"
)

// Question is one thing to ask before the steps are known.
type Question struct {
	ID   QuestionID   `json:"id"`
	Text string       `json:"text"`
	Type QuestionType `json:"type"`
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

// Who is whose keys they are.
type Who string

// The owners of keys.
const (
	WhoPerson  Who = "person"
	WhoCompany Who = "company"
)

// Root is where the main keys of a person, or the root keys of a company, live.
type Root string

// The places of a root.
const (
	RootCards         Root = "cards"
	RootCloud         Root = "cloud"
	RootFile          Root = "file"
	RootCardsAndCloud Root = "cards-and-cloud"
)

// MaxDailyCards is the largest number of daily cards that a list is made for.
const MaxDailyCards = 9

// Answers are the answers to the questions of a goal.
type Answers struct {
	Goal GoalID `json:"goal"`
	Who  Who    `json:"who"`
	Root Root   `json:"root"`
	// OldKey says that an OpenPGP key exists already and is to be taken over. In a rehearsal a test key plays its part.
	OldKey bool `json:"old_key"`
	// DailyCards is the number of daily cards: those to set up for the first keys, and those in use, a lost one included, for every other goal.
	DailyCards int `json:"daily_cards"`
	// Test says that the keys are test keys.
	Test bool `json:"test"`
	// Lost is the name of the lost card.
	Lost string `json:"lost,omitempty"`
	// Names are the names of the cards.
	Names Names `json:"names"`
}

// Names are the names of the cards, as the card files have them. A list that is empty gets the usual names; one that is not must name every card.
type Names struct {
	// Root are the two root cards. For a person the first holds the published key, and the second its standby.
	Root []string `json:"root,omitempty"`
	// Daily are the daily cards.
	Daily []string `json:"daily,omitempty"`
	// NewRoot is the root card that replaces a lost one.
	NewRoot string `json:"new_root,omitempty"`
	// NewDaily are the daily cards that this goal adds.
	NewDaily []string `json:"new_daily,omitempty"`
}

// Place is where a step happens.
type Place string

// The places of a step.
const (
	// PlaceCard is a step of the engine on a card, or with the secrets of a card.
	PlaceCard Place = "card"
	// PlaceCloud is a step of the engine in a cloud key service.
	PlaceCloud Place = "cloud"
	// PlaceFile is a step of the engine with a file, and no card.
	PlaceFile Place = "file"
	// PlaceYou is a step that the person does. The engine neither does it nor sees it.
	PlaceYou Place = "you"
)

// Bundle says in which bundle a step runs.
type Bundle string

// BundlePersonal is the personal bundle of the holder, for a step of a list that belongs to the bundle of a company.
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
	ID    string `json:"id"`
	Kind  Kind   `json:"kind"`
	Place Place  `json:"place"`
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
	// Built says whether this version can do the step on the way that the answers chose. A step of the place you is always built.
	Built bool `json:"built"`
	// Why says in one or two sentences why the step is not built, and is "" for one that is.
	Why string `json:"why,omitempty"`
	// Command is the command line of the step, run in the folder of the bundle. Words in capitals are for the person to fill in. It is "" where
	// ritueel has no command for the step.
	Command string `json:"command,omitempty"`
	// State is "" until [Mark] sets it.
	State State `json:"state,omitempty"`
}
