package guide

import "slices"

// The names of the kinds of key, as a person reads them.
var keyChoices = map[KeyType]Choice{
	KeyGPG:      {string(KeyGPG), "My GPG key", "The key that you sign, log in and read mail with."},
	KeyRoot:     {string(KeyRoot), "My own certificate root", "The root that your certificates go back to."},
	KeySoftware: {string(KeySoftware), "A GPG key for my software", "The key that others check your releases with."},
}

// askKey asks which key is meant, for a goal that is about more than one kind.
func askKey(keys ...KeyType) Question {
	q := Question{ID: AskKey, Type: TypeChoice, Text: "Which key is it?"}
	for _, k := range keys {
		q.Choices = append(q.Choices, keyChoices[k])
	}
	return q
}

// askPlace asks where the main key, or the root keys, live. Each kind of key has its own question.
func askPlace(key KeyType) Question {
	q := Question{ID: AskPlace, Type: TypeChoice, For: []KeyType{key}}
	cloud := Choice{string(PlaceCloud), "In a cloud key service", "The key never leaves the service, and your rules say who may use it."}
	switch key {
	case KeyRoot:
		q.Text = "Where do the root keys live?"
		q.Choices = []Choice{
			{string(PlaceCards), "On two cards", "Each of two cards holds a root key that never leaves it."},
			cloud,
			{string(PlaceFile), "In a locked file", "The key is locked with a passphrase, and a copy of it leaves no trace."},
		}
	case KeySoftware:
		q.Text = "Where does the main key for your software live?"
		q.Choices = []Choice{
			{string(PlaceCards), "On two cards", "Each card holds a main key that never leaves it."},
			cloud,
			{string(PlaceFile), "In a locked file", "The key is locked with a passphrase, and it can be copied."},
		}
	default:
		q.Text = "Where does your main key live?"
		q.Choices = []Choice{
			{string(PlaceCards), "On two cards", "Each card holds a main key that never leaves it."},
			cloud,
			{string(PlaceFile), "In a locked file", "The key is locked with a passphrase, and it can be copied."},
		}
	}
	return q
}

// askNewPlace asks where the new key shall live, when a key is replaced.
func askNewPlace(key KeyType) Question {
	q := askPlace(key)
	q.ID, q.Text = AskNewPlace, "Where shall the new key live?"
	return q
}

// The questions of the keys below the main key or the root keys. The day-to-day keys of a GPG key are on cards only, so they have none.
func askBelowSoftware() Question {
	return Question{ID: AskBelow, Type: TypeChoice, For: []KeyType{KeySoftware}, Text: "Where does the signing key live?", Choices: []Choice{
		{string(PlaceCards), "On a card", "You sign each release by hand with the card."},
		{string(PlaceCloud), "In a cloud key service", "Your release workflow signs, and the key never leaves the service."},
		{string(PlaceFile), "In a locked file", "Your release workflow signs, and the key can be copied."},
	}}
}

func askBelowService() Question {
	return Question{ID: AskBelow, Type: TypeChoice, For: []KeyType{KeyRoot}, Text: "Where does the key of the service live?", Choices: []Choice{
		{string(PlaceCards), "On a card", "The key never leaves the card, and somebody must be there to sign."},
		{string(PlaceCloud), "In a cloud key service", "The key never leaves the service, and your rules say who may use it."},
		{string(PlaceFile), "In a locked file", "The service keeps the key in a file, which can be copied."},
	}}
}

// The questions that are only of a GPG key.
func askOldKey() Question {
	return Question{ID: AskOldKey, Type: TypeYesNo, For: []KeyType{KeyGPG}, Text: "Do you already have a GPG key that others know?"}
}

func askCardsFirst() Question {
	return Question{ID: AskDailyCards, Type: TypeCount, For: []KeyType{KeyGPG}, Max: MaxDailyCards, Text: "How many day-to-day cards do you want?"}
}

func askCardsNow() Question {
	return Question{ID: AskDailyCards, Type: TypeCount, For: []KeyType{KeyGPG}, Max: MaxDailyCards, Text: "How many day-to-day cards do you have now, a lost one included?"}
}

// The questions that fit every kind of key.
func askTest() Question { return Question{ID: AskTest, Type: TypeYesNo, Text: "Are these test keys?"} }

func askLost() Question {
	return Question{ID: AskLost, Type: TypeCard, Text: "Which card is lost, broken or stolen?"}
}

func askNames() Question {
	return Question{ID: AskNames, Type: TypeNames, Text: "What are the names of your cards?"}
}

// notBuilt is the sentence of a kind of key with which a goal does not work yet.
const notBuilt = "This is not built yet."

// unbuilt is a kind of key with which a goal does not work yet, with the places where it is possible.
func unbuilt(key KeyType, places, below []Place) Way {
	return Way{Key: key, Places: places, Below: below, Limit: notBuilt}
}

// Goals returns the goals in the order in which they are shown. The caller may change what it gets.
func Goals() []Goal {
	all := func() []Place { return []Place{PlaceCards, PlaceCloud, PlaceFile} }
	cards := func() []Place { return []Place{PlaceCards} }
	cardsAndFile := func() []Place { return []Place{PlaceCards, PlaceFile} }
	return []Goal{
		{
			ID: GoalMakeGPG, Title: "Make my GPG key", Command: "ritueel keys make gpg", Guide: guideMakeGPG,
			Summary: "Set up your own GPG key with day-to-day cards, for signing, logging in and mail.",
			Keys: []Way{{
				Key: KeyGPG, Places: all(), Below: cards(), Built: cardsAndFile(), Today: []string{"ritueel new --template personal", "ritueel apply"},
				Limit: "Only with a GPG key that you already have, and not in a cloud key service.",
			}},
			Asks: []Question{askPlace(KeyGPG), askOldKey(), askCardsFirst(), askTest(), askNames()},
		},
		{
			ID: GoalMakeRoot, Title: "Make my own certificate root", Command: "ritueel keys make root", Guide: guideMakeRoot,
			Summary: "Make the root keys that your certificates go back to.",
			Keys: []Way{{
				Key: KeyRoot, Places: all(), Built: cards(), Today: []string{"ritueel new", "ritueel apply"},
				Limit: "Only on two cards that your own GPG key uses already, and proven with test keys only.",
			}},
			Asks: []Question{askPlace(KeyRoot), askTest(), askNames()},
		},
		{
			ID: GoalMakeSoftware, Title: "Make a GPG key for my software", Command: "ritueel keys make software", Guide: guideMakeSoftware,
			Summary: "Make a key that others check your releases with.",
			Keys:    []Way{unbuilt(KeySoftware, all(), all())},
			Asks:    []Question{askPlace(KeySoftware), askBelowSoftware(), askTest(), askNames()},
		},
		{
			ID: GoalAddCard, Title: "Add a day-to-day card", Command: "ritueel keys add", Guide: guideAddCard,
			Summary: "Give one more card its own day-to-day keys.",
			Keys: []Way{{
				Key: KeyGPG, Places: all(), Below: cards(), Built: cardsAndFile(), Today: []string{"ritueel apply"},
				Limit: "Not with the main key in a cloud key service.",
			}},
			Asks: []Question{askPlace(KeyGPG), askCardsNow(), askTest(), askNames()},
		},
		{
			ID: GoalAddService, Title: "Add a service", Command: "ritueel keys add service", Guide: guideAddService,
			Summary: "Let a service of yours make certificates under your root.",
			Keys:    []Way{unbuilt(KeyRoot, all(), all())},
			Asks:    []Question{askPlace(KeyRoot), askBelowService(), askTest()},
		},
		{
			ID: GoalRenew, Title: "Renew for a year", Command: "ritueel keys renew", Guide: guideRenew,
			Summary: "Sign again what ends soon, with the same keys.",
			Keys: []Way{
				{Key: KeyGPG, Places: all(), Built: cards(), Today: []string{"ritueel apply"}, Limit: "Only with the main keys on two cards."},
				{
					Key: KeyRoot, Places: all(), Built: cards(), Today: []string{"ritueel apply"},
					Limit: "Only with the root keys on two cards, and proven with test keys only.",
				},
				unbuilt(KeySoftware, all(), nil),
			},
			Asks: []Question{askKey(KeyGPG, KeyRoot, KeySoftware), askPlace(KeyGPG), askPlace(KeyRoot), askPlace(KeySoftware), askTest(), askNames()},
		},
		{
			ID: GoalReplace, Title: "Replace a key", Command: "ritueel keys replace", Guide: guideReplace,
			Summary: "Make a new key in the place of one that you have, or in another place.",
			Keys:    []Way{unbuilt(KeyGPG, all(), cards()), unbuilt(KeyRoot, all(), nil), unbuilt(KeySoftware, all(), all())},
			Asks: []Question{
				askKey(KeyGPG, KeyRoot, KeySoftware), askPlace(KeyGPG), askPlace(KeyRoot), askPlace(KeySoftware),
				askNewPlace(KeyGPG), askNewPlace(KeyRoot), askNewPlace(KeySoftware), askTest(),
			},
		},
		{
			ID: GoalEnd, Title: "End a key", Command: "ritueel keys end", Guide: guideEnd,
			Summary: "Say for good that a key counts no more.",
			Keys:    []Way{unbuilt(KeyGPG, all(), nil), unbuilt(KeyRoot, all(), nil), unbuilt(KeySoftware, all(), nil)},
			Asks:    []Question{askKey(KeyGPG, KeyRoot, KeySoftware), askPlace(KeyGPG), askPlace(KeyRoot), askPlace(KeySoftware), askTest()},
		},
		{
			ID: GoalPublish, Title: "Publish my public key", Command: "ritueel keys publish", Guide: guidePublish,
			Summary: "Put your public key where others look for it.",
			Keys:    []Way{unbuilt(KeyGPG, all(), nil), unbuilt(KeySoftware, all(), nil)},
			Asks:    []Question{askKey(KeyGPG, KeySoftware)},
		},
		{
			// A card can serve several keys: a list is made for one key, so the caller makes one for each key of the card.
			ID: GoalLostCard, Title: "A card is lost or stolen", Command: "ritueel cards lost", Guide: guideLostCard,
			Summary: "End the keys of a lost, broken or stolen card, and put a new card in its place.",
			Keys: []Way{
				{
					Key: KeyGPG, Places: all(), Below: cards(), Built: cards(), Today: []string{"ritueel revoke", "ritueel apply"},
					Limit: "Only with the main keys on two cards.",
				},
				unbuilt(KeyRoot, all(), nil),
				unbuilt(KeySoftware, all(), all()),
			},
			Asks: []Question{
				askKey(KeyGPG, KeyRoot, KeySoftware), askPlace(KeyGPG), askPlace(KeyRoot), askPlace(KeySoftware), askCardsNow(), askLost(),
				askTest(), askNames(),
			},
		},
		{
			// Its answers always count as a test.
			ID: GoalPractise, Title: "Practise with test cards", Command: "ritueel practise", Guide: guidePractise,
			Summary: "Do every step with test keys and spare cards, before a real key is made.",
			Keys: []Way{
				{
					Key: KeyGPG, Places: all(), Below: cards(), Built: cardsAndFile(),
					Today: []string{"ritueel new --template personal --test-root", "ritueel apply"},
					Limit: "With a test key in place of your old key, and not in a cloud key service.",
				},
				{
					Key: KeyRoot, Places: all(), Built: cardsAndFile(), Today: []string{"ritueel new --test-root", "ritueel apply"},
					Limit: "With test keys only, on cards or in files.",
				},
			},
			Asks: []Question{askKey(KeyGPG, KeyRoot), askPlace(KeyGPG), askPlace(KeyRoot), askOldKey(), askCardsFirst(), askNames()},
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

// Way returns how the goal stands with one kind of key, and false when the goal is not about that kind.
func (g Goal) Way(key KeyType) (Way, bool) {
	for _, w := range g.Keys {
		if w.Key == key {
			return w, true
		}
	}
	return Way{}, false
}

// Works says whether the goal works today with at least one kind of key in at least one place.
func (g Goal) Works() bool {
	return slices.ContainsFunc(g.Keys, func(w Way) bool { return len(w.Built) > 0 })
}

// Questions returns the questions of the goal for one kind of key, in their order. With "" it returns those that fit every kind, which is where a goal
// with several kinds asks which key it is.
func (g Goal) Questions(key KeyType) []Question {
	var out []Question
	for _, q := range g.Asks {
		if len(q.For) == 0 || slices.Contains(q.For, key) {
			out = append(out, q)
		}
	}
	return out
}

// asks says whether the goal asks the question for this kind of key.
func (g Goal) asks(id QuestionID, key KeyType) bool {
	return slices.ContainsFunc(g.Questions(key), func(q Question) bool { return q.ID == id })
}
