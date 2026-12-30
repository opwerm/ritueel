package guide

import "slices"

// The steps of what is not built yet, as the screens show them. They have no word of the engine and no command: nobody can run them. Each step waits
// for the one before it.

// then adds a step after the last one.
func (l *list) then(kind Kind, at At, card string, cards []CardNeed) {
	s := Step{Kind: kind, At: at, Card: card, Cards: cards}
	if n := len(l.steps); n > 0 {
		s.After = []string{l.steps[n-1].ID}
	}
	l.add(s)
}

func (l *list) person(kind Kind) { l.then(kind, AtYou, "", nil) }

// signerAt is where a key in the place signs, and the cards that it needs: one of the two root cards, or none.
func signerAt(place Place, roots []string) (At, []CardNeed) {
	switch place {
	case PlaceCloud:
		return AtCloud, nil
	case PlaceFile:
		return AtFile, nil
	}
	return AtCard, with(PresenceIn, roots[:min(1, len(roots))]...)
}

// topKeys makes the main keys or root keys in their place.
func (l *list) topKeys(place Place, names []string) {
	switch place {
	case PlaceCloud:
		l.person(KindCheckCloud)
		l.then(KindMakeCloudKey, AtCloud, "", nil)
		l.person(KindKeepRevocationFiles)
	case PlaceFile:
		l.then(KindMakeFileKey, AtFile, "", nil)
		l.person(KindSaveKeyFile)
	default:
		for _, c := range names {
			l.then(KindAdoptRootCard, AtCard, c, with(PresenceIn, c))
		}
		kind := KindMakeMainKeys
		if l.a.Key == KeyRoot {
			kind = KindMakeCompanyKeys
		}
		l.then(kind, AtCard, "", with(PresenceIn, names...))
		l.person(KindKeepRevocationFiles)
	}
}

// dailyCards makes the day-to-day keys of the cards, signed by the main key in its place.
func (l *list) dailyCards(cards []string, place Place, roots []string) {
	if len(cards) == 0 {
		return
	}
	at, need := signerAt(place, roots)
	for _, c := range cards {
		l.then(KindSetUpDailyCard, AtCard, c, with(PresenceIn, c))
		l.then(KindMakeDailyKeys, AtCard, c, append(with(PresenceIn, c), need...))
	}
	l.then(KindMakeEncryptionKey, at, "", need)
	for _, c := range cards {
		l.then(KindLoadEncryptionKey, AtCard, c, with(PresenceIn, c))
	}
}

// signingKey makes a signing key and has the main key sign for it.
func (l *list) signingKey(card string) {
	a := l.a
	switch a.Below {
	case PlaceCards:
		l.then(KindMakeSigningKey, AtCard, card, with(PresenceIn, card))
	case PlaceCloud:
		l.person(KindCheckCloud)
		l.then(KindMakeSigningKey, AtCloud, "", nil)
	default:
		l.then(KindMakeSigningKey, AtFile, "", nil)
	}
	at, need := signerAt(a.Place, a.Names.Root)
	l.then(KindBindSigningKey, at, "", need)
}

// ending adds the check of the result and, for real keys, the publishing and the putting away.
func (l *list) ending(publish, store bool) {
	l.person(KindCheckResult)
	if l.a.Test {
		return
	}
	if publish {
		l.person(KindPublish)
	}
	if store {
		l.person(KindStoreCards)
	}
}

// screen makes the list of the answers, which are normalised.
func (l *list) screen() {
	a := l.a
	n := a.Names
	root := a.Key == KeyRoot
	switch a.Goal {
	case GoalMakeGPG, GoalMakeRoot, GoalPractise:
		if a.Place == PlaceCards && !a.Test {
			l.person(KindRehearse)
		}
		switch {
		case a.OldKey:
			if a.Test {
				l.person(KindMakeTestKey)
			} else {
				l.person(KindExportOldKey)
			}
			l.person(KindStartBundle)
			l.then(KindAdoptOldKey, AtFile, "", nil)
			l.person(KindKeepKeyFolder)
		default:
			l.person(KindStartBundle)
		}
		l.topKeys(a.Place, n.Root)
		if root {
			l.person(KindTakeRoot)
		} else {
			l.dailyCards(n.Daily, a.Place, n.Root)
		}
		l.ending(!root, a.Place == PlaceCards)
	case GoalMakeSoftware:
		l.person(KindNameProject)
		l.topKeys(a.Place, n.Root)
		l.signingKey(first(n.Signing))
		l.ending(true, false)
		l.person(KindUseSigningKey)
		if a.Place == PlaceCards && !a.Test {
			l.person(KindStoreCards)
		}
	case GoalAddCard:
		l.dailyCards(n.NewDaily, a.Place, n.Root)
		l.ending(true, false)
	case GoalSignIntermediate:
		l.person(KindGetRequest)
		// a plain request carries no limits, so the person sets them first; then the fingerprint is compared
		if a.Request != RequestSluis {
			l.person(KindSetLimits)
		}
		l.person(KindCompareRequest)
		at, need := signerAt(a.Place, n.Root)
		if at == AtCard {
			need = with(PresenceOneOf, n.Root...)
		}
		l.then(KindSignIntermediate, at, "", need)
		l.person(KindInstallAnswer)
	case GoalRenew:
		if a.Place == PlaceCards {
			l.then(KindRenew, AtCard, "", with(PresenceOneOf, n.Root...))
		} else {
			at, _ := signerAt(a.Place, nil)
			l.then(KindRenewElsewhere, at, "", nil)
		}
		if root {
			l.person(KindTakeRoot)
		}
		l.ending(!root, false)
	case GoalReplace:
		l.topKeys(a.NewPlace, n.NewPair)
		at, need := signerAt(a.Place, n.Root)
		l.then(KindSignWithOld, at, "", need)
		switch a.Key {
		case KeyGPG:
			l.dailyCards(n.NewDaily, a.NewPlace, n.NewPair)
		case KeySoftware:
			newAt, newNeed := signerAt(a.NewPlace, n.NewPair)
			l.then(KindBindSigningKey, newAt, "", newNeed)
		default:
			l.person(KindTakeRoot)
		}
		l.ending(!root, a.NewPlace == PlaceCards)
		l.person(KindEndOldKey)
	case GoalEnd:
		l.person(KindEndOldKey)
		if root {
			l.person(KindTakeRoot)
		}
		l.ending(!root, false)
	case GoalPublish:
		l.person(KindSendPublicKey)
	case GoalLostCard:
		l.lostCard()
	}
}

// lostCard is a lost or stolen card in what is not built yet.
func (l *list) lostCard() {
	a := l.a
	n := a.Names
	switch {
	case slices.Contains(n.Daily, a.Lost):
		at, need := signerAt(a.Place, n.Root)
		l.then(KindRevokeDailyCard, at, a.Lost, need)
		if !a.Test {
			l.person(KindPublish)
		}
		l.dailyCards(n.NewDaily, a.Place, n.Root)
		l.ending(true, false)
	case len(n.Signing) == 2 && a.Lost == n.Signing[0]:
		at, need := signerAt(a.Place, n.Root)
		l.then(KindEndSigningKey, at, a.Lost, need)
		l.signingKey(n.Signing[1])
		l.ending(true, false)
		l.person(KindUseSigningKey)
	default:
		// a lost root card
		left := slices.DeleteFunc(slices.Clone(n.Root), func(c string) bool { return c == a.Lost })
		l.person(KindFetchRevocationFile)
		if a.Key == KeyRoot {
			l.then(KindEndRootKey, AtCard, a.Lost, with(PresenceIn, left...))
		} else {
			l.then(KindRevokeMainKey, AtFile, a.Lost, nil)
		}
		if !a.Test {
			l.person(KindPublish)
		}
		l.dailyCards(n.NewDaily, PlaceCards, left)
		l.then(KindAdoptRootCard, AtCard, n.NewRoot, with(PresenceIn, n.NewRoot))
		kind := KindMakeStandby
		if a.Key == KeyRoot {
			kind = KindMakeRootKey
		}
		l.then(kind, AtCard, n.NewRoot, with(PresenceIn, append([]string{n.NewRoot}, left...)...))
		l.person(KindKeepRevocationFiles)
		if a.Key == KeyRoot {
			l.person(KindTakeRoot)
		}
		l.ending(true, true)
	}
}

// first returns the first name, or "".
func first(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return names[0]
}
