package guide

import "slices"

// working is one goal that works today with one kind of key.
type working struct {
	goal GoalID
	key  KeyType
	// built, today and limit are the members Built, Today and Limit of its [Way].
	built []Place
	today []string
	limit string
	// part is true when the list of [Expect] does a part of the goal only. [PlanOf] then shows the whole goal as not
	// built, with limit as the reason.
	part bool
	// whole says for which answers such a list does the whole goal after all. nil: for none.
	whole func(a Answers) bool
	// steps makes the list of [Expect] for this goal and kind of key. The answers are judged already.
	steps func(l *list)
}

// notBuilt is the sentence of a kind of key with which a goal does not work yet.
const notBuilt = "This is not built yet."

// builtToday is the one table of what works today. A goal and a kind of key that have no row are not built, and [Goals]
// says so. The caller may change what it gets.
func builtToday() []working {
	cards := func() []Place { return []Place{PlaceCards} }
	cardsAndFile := func() []Place { return []Place{PlaceCards, PlaceFile} }
	cardsAndCloud := func() []Place { return []Place{PlaceCards, PlaceCloud} }
	return []working{
		{
			goal: GoalMakeGPG, key: KeyGPG, built: cardsAndFile(), today: []string{"ritueel new --template personal", "ritueel apply"},
			limit: "Not in a cloud key service. In a locked file, only with a GPG key that you already have.",
			steps: (*list).firstKeys,
		},
		{
			goal: GoalMakeRoot, key: KeyRoot, built: cardsAndCloud(), today: []string{"ritueel new", "ritueel apply"},
			limit: "On two cards, proven with test keys only. Or in AWS KMS, never run against the real service.",
			steps: (*list).firstRootKeys,
		},
		{
			goal: GoalMakeSoftware, key: KeySoftware, built: cards(), today: []string{"ritueel new --template software", "ritueel apply"},
			limit: "The main keys on two cards, and a signing key on a day-to-day card or in AWS KMS. The one in AWS KMS was never run against the real service. A signing key in a locked file is not built.",
			part:  true,
			// the signing key on a card or in AWS KMS, or none said
			whole: func(a Answers) bool { return a.Below != PlaceFile },
			steps: (*list).softwareKeys,
		},
		{
			goal: GoalAddCard, key: KeyGPG, built: cardsAndFile(), today: []string{"ritueel apply"},
			limit: "Not with the main key in a cloud key service.",
			steps: (*list).dailyCard,
		},
		{
			goal: GoalRenew, key: KeyGPG, built: cardsAndFile(), today: []string{"ritueel apply"},
			limit: "Not with the main key in a cloud key service. In a locked file, only a GPG key that you already had, and only with ritueel apply.",
			steps: (*list).renewal,
		},
		{
			goal: GoalRenew, key: KeySoftware, built: cards(), today: []string{"ritueel apply"},
			limit: "Only with the main keys on two cards. Tested on simulated cards only.",
			steps: (*list).renewal,
		},
		{
			goal: GoalRenew, key: KeyRoot, built: cardsAndCloud(), today: []string{"ritueel apply"},
			limit: "With the root keys on two cards, proven with test keys only. Or in AWS KMS, never run against the real service.",
			steps: (*list).renewal,
		},
		{
			goal: GoalSignIntermediate, key: KeyRoot, built: cardsAndCloud(), today: []string{"ritueel apply"},
			limit: "Once for each key of a service. With the root keys on two cards, proven with test keys only: the window and the goal sign with test cards only. Or in AWS KMS, never run against the real service: there the window and the goal sign with a test root only.",
			steps: (*list).intermediate,
		},
		{
			goal: GoalReplace, key: KeyRoot, built: cards(), today: []string{"ritueel apply"},
			limit: "One root key at a time, on a new card, and proven with test keys only. The old key ends after the day that you name.",
			part:  true,
			steps: (*list).replaceRootKey,
		},
		{
			goal: GoalReplace, key: KeyGPG, built: cards(), today: []string{"ritueel apply"},
			limit: "A new pair on two new root cards for a key on cards, proven with test keys only. The old pair is ended afterwards with ritueel revoke.",
			part:  true,
			// both present keys on two cards, and the new ones too
			whole: func(a Answers) bool { return a.Place == PlaceCards && a.NewPlace == PlaceCards },
			steps: (*list).replaceMainKeys,
		},
		{
			goal: GoalEnd, key: KeyRoot, built: cards(), today: []string{"ritueel apply"},
			limit: "A root key that was replaced, after its overlap, and proven with test keys only. A lost or stolen key is ended from its card.",
			steps: (*list).endRootKey,
		},
		{
			goal: GoalEnd, key: KeyGPG, built: cards(), today: []string{"ritueel revoke"},
			limit: "Only the GPG key that you brought along, with its key directory: in good order after the overlap, or on any day when it was stolen. Proven with test keys only.",
			steps: (*list).endBroughtKey,
		},
		{
			goal: GoalLostCard, key: KeyGPG, built: cards(), today: []string{"ritueel revoke", "ritueel apply"},
			limit: "Only with the main keys on two cards.",
			steps: (*list).lostGPGCard,
		},
		{
			goal: GoalLostCard, key: KeyRoot, built: cards(), today: []string{"ritueel revoke", "ritueel apply"},
			limit: "Only with the root keys on two cards, and proven with test keys only. The new root card is an empty one.",
			steps: (*list).lostCompanyRootCard,
		},
		{
			goal: GoalPractise, key: KeyGPG, built: cardsAndFile(), today: []string{"ritueel new --template personal --test-root", "ritueel apply"},
			limit: "With test keys only, and not in a cloud key service. In a file, only with a test key in place of an old key.",
			steps: (*list).firstKeys,
		},
		{
			goal: GoalPractise, key: KeyRoot, built: cardsAndFile(), today: []string{"ritueel new --test-root", "ritueel apply"},
			limit: "With test keys only, on cards or in files.",
			steps: (*list).firstRootKeys,
		},
	}
}

// workingOf is the row of the goal and the kind of key, and false when they are not built.
func workingOf(goal GoalID, key KeyType) (working, bool) {
	rows := builtToday()
	if i := slices.IndexFunc(rows, func(w working) bool { return w.goal == goal && w.key == key }); i >= 0 {
		return rows[i], true
	}
	return working{}, false
}

// withMarks says of each goal and each of its kinds of key what works today.
func withMarks(goals []Goal) []Goal {
	for _, g := range goals {
		for i := range g.Keys {
			way := &g.Keys[i]
			way.Limit = notBuilt
			if w, ok := workingOf(g.ID, way.Key); ok {
				way.Built, way.Today, way.Limit = w.built, w.today, w.limit
			}
		}
	}
	return goals
}
