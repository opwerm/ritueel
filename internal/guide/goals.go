package guide

// The questions of the goals.
var (
	askWho = Question{ID: AskWho, Type: TypeChoice, Text: "Whose keys are they?", Choices: []Choice{
		{string(WhoPerson), "A person", "Your own OpenPGP keys, for signing, logging in and mail."},
		{string(WhoCompany), "A company", "The root that the certificates and the releases of a company go back to."},
	}}
	askRoot = Question{ID: AskRoot, Type: TypeChoice, Text: "Where do the main keys live?", Choices: []Choice{
		{string(RootCards), "On two cards", "Each card has a main key of its own that never leaves it."},
		{string(RootCloud), "In a cloud key service", "The key never leaves the service, and your rules say who may use it."},
		{string(RootFile), "In a file", "The key can be copied; for a company this is for practice only."},
		{string(RootCardsAndCloud), "On cards and in the cloud", "One main key on each of two cards, and one more in a cloud key service."},
	}}
	askOldKey     = Question{ID: AskOldKey, Type: TypeYesNo, Text: "Do you already have a key that others know?"}
	askDailyFirst = Question{ID: AskDailyCards, Type: TypeCount, Max: MaxDailyCards, Text: "How many cards do you want for daily work?"}
	askDailyNow   = Question{ID: AskDailyCards, Type: TypeCount, Max: MaxDailyCards, Text: "How many cards for daily work do you have now, a lost one included?"}
	askTest       = Question{ID: AskTest, Type: TypeYesNo, Text: "Are these test keys?"}
	askLost       = Question{ID: AskLost, Type: TypeCard, Text: "Which card is lost, broken or stolen?"}
	askNames      = Question{ID: AskNames, Type: TypeNames, Text: "What are the names of your cards?"}
)

// Goals returns the goals in the order in which they are shown. The caller may change what it gets.
func Goals() []Goal {
	return []Goal{
		{
			ID: GoalFirstKeys, Title: "Make my first keys",
			Summary: "Make the main keys, and then the keys for daily work.",
			Learn:   "guides/main-keys-on-cards",
			Asks:    []Question{askWho, askRoot, askOldKey, askDailyFirst, askTest, askNames},
		},
		{
			ID: GoalRenewal, Title: "Renew my keys for a year",
			Summary: "Sign again what ends soon, with the same keys.",
			Learn:   "guides/re-sign-yearly",
			Asks:    []Question{askWho, askRoot, askTest, askNames},
		},
		{
			ID: GoalLostCard, Title: "I lost a card",
			Summary: "End the keys of a lost, broken or stolen card, and put a new card in its place.",
			Learn:   "guides/lost-root-card",
			Asks:    []Question{askWho, askRoot, askDailyNow, askLost, askTest, askNames},
		},
		{
			ID: GoalDailyCard, Title: "Add one more daily card",
			Summary: "Give one more card its own keys for daily work.",
			Learn:   "guides/main-keys-on-cards",
			Asks:    []Question{askWho, askRoot, askDailyNow, askTest, askNames},
		},
		{
			ID: GoalRehearsal, Title: "Practice with test cards",
			Summary: "Do every step of the first keys with test keys and spare cards, before a real key is made.",
			Learn:   "guides/run-a-drill",
			Asks:    []Question{askWho, askRoot, askOldKey, askDailyFirst, askNames},
		},
	}
}

// GoalOf returns the goal with the ID, and false when there is none.
func GoalOf(id GoalID) (Goal, bool) {
	for _, g := range Goals() {
		if g.ID == id {
			return g, true
		}
	}
	return Goal{}, false
}

// asks says whether the goal asks the question.
func (g Goal) asks(id QuestionID) bool {
	for _, q := range g.Asks {
		if q.ID == id {
			return true
		}
	}
	return false
}
