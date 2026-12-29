package guide

import (
	"fmt"
	"slices"
	"strconv"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

// changeCreate is the word of the engine for the first apply of a test root in files. Package ceremony keeps it to itself.
const changeCreate = "create"

// maxCompanyCardName is the longest name of a card of a company, because the name is a part of the name of its request folder.
const maxCompanyCardName = 50

// Refusal is an answer that no list is made for.
type Refusal struct {
	// Question is the question whose answer is refused.
	Question QuestionID
	// Msg is one or two plain sentences. It never repeats what was typed.
	Msg string
}

// Error returns the sentences of the refusal.
func (r *Refusal) Error() string { return r.Msg }

func refuse(q QuestionID, msg string) error { return &Refusal{Question: q, Msg: msg} }

// Why a step is not built.
const (
	whyCloud         = "Keys in a cloud key service are not built yet."
	whyNoOldKey      = "This version starts from an OpenPGP key that you already have. Make one with GnuPG, and answer that you have a key."
	whyFileRenewal   = "This version renews only what a main key on a card has signed."
	whyFileRevoke    = "This version revokes a lost daily card only for a person with main keys on cards."
	whyTestRootLater = "Later ceremonies with a test root in files are not built yet."
	whyCompanyDaily  = "The daily cards of a company are not built yet."
	whyCompanyLost   = "Revoking and replacing a root key of a company are not built yet."
)

// Expect returns the steps that the answers ask for, in the order in which the engine plans them. The steps have no state: see [Mark]. An answer that
// the goal does not ask for is not read. An answer that cannot be, or that the decision records refuse, gives a [*Refusal].
//
// The list for a lost daily card is for a card whose keys the published key signed for. An old card, whose keys the adopted key signed for, is not in it.
func Expect(a Answers) ([]Step, error) {
	goal, ok := GoalOf(a.Goal)
	if !ok {
		return nil, &Refusal{Msg: "There is no such goal."}
	}
	a, err := judge(goal, a)
	if err != nil {
		return nil, err
	}
	l := &list{a: a}
	company := a.Who == WhoCompany
	switch a.Goal {
	case GoalRenewal:
		l.renewal()
	case GoalDailyCard:
		l.dailyCard()
	case GoalLostCard:
		switch {
		case slices.Contains(a.Names.Daily, a.Lost):
			l.lostDailyCard()
		case company:
			l.lostCompanyCard()
		default:
			l.lostRootCard()
		}
	default:
		if company {
			l.firstCompanyKeys()
		} else {
			l.firstKeys()
		}
	}
	return l.steps, nil
}

// judge returns the answers without those that the goal does not ask for and with a name for every card, or a refusal.
func judge(goal Goal, a Answers) (Answers, error) {
	if !goal.asks(AskOldKey) {
		a.OldKey = false
	}
	if !goal.asks(AskDailyCards) {
		a.DailyCards = 0
	}
	if !goal.asks(AskLost) {
		a.Lost = ""
	}
	if !goal.asks(AskTest) {
		a.Test = true
	}
	company := a.Who == WhoCompany
	switch {
	case !company && a.Who != WhoPerson:
		return a, refuse(AskWho, "Say whether the keys are of a person or of a company.")
	case !slices.Contains([]Root{RootCards, RootCloud, RootFile, RootCardsAndCloud}, a.Root):
		return a, refuse(AskRoot, "Say where the main keys live: on two cards, in a cloud key service, in a file, or on cards and in the cloud.")
	case a.DailyCards < 0 || a.DailyCards > MaxDailyCards:
		return a, refuse(AskDailyCards, fmt.Sprintf("The number of daily cards is 0 to %d.", MaxDailyCards))
	case company && a.Root == RootFile && !a.Test:
		return a, refuse(AskRoot, "A company's root in a file is for practice only, because others rely on it and a file can be copied. Choose two cards or a cloud key, or say that these are test keys.")
	case company && a.OldKey && !a.cloud():
		return a, refuse(AskOldKey, "The root keys of a company are made new, on their cards or in the test files. An old key is taken over only in a cloud key service.")
	case a.Goal == GoalDailyCard && a.DailyCards == MaxDailyCards:
		return a, refuse(AskDailyCards, fmt.Sprintf("You have %d daily cards already, and a list is made for no more.", MaxDailyCards))
	}
	if err := a.name(); err != nil {
		return a, err
	}
	return a, nil
}

// cards says whether the root lives on cards, alone or with the cloud, and cloud whether it lives in the cloud, alone or with cards.
func (a *Answers) cards() bool { return a.Root == RootCards || a.Root == RootCardsAndCloud }
func (a *Answers) cloud() bool { return a.Root == RootCloud || a.Root == RootCardsAndCloud }

// name checks the names that were given and gives the other cards their usual names.
func (a *Answers) name() error {
	roots, newRoots, newDaily := 0, 0, 0
	if a.cards() {
		roots = 2
	}
	given := a.Names
	root, daily := slices.Clone(given.Root), slices.Clone(given.Daily)
	var newRoot []string
	if given.NewRoot != "" {
		newRoot = []string{given.NewRoot}
	}
	fresh := slices.Clone(given.NewDaily)

	taken := slices.Concat(root, daily, newRoot, fresh)
	for i, n := range taken {
		switch {
		case wanted.ValidName(n) != nil:
			return refuse(AskNames, "The name of a card has 1 to 63 lower-case letters, digits and hyphens, and starts with a letter or a digit.")
		case a.Who == WhoCompany && len(n) > maxCompanyCardName:
			return refuse(AskNames, fmt.Sprintf("The name of a card of a company has at most %d characters.", maxCompanyCardName))
		case slices.Contains(taken[:i], n):
			return refuse(AskNames, "Two cards have the same name. Give each card a name of its own.")
		}
	}
	fill := func(names []string, need int, prefix, what string) ([]string, error) {
		if len(names) != 0 && len(names) != need {
			return nil, refuse(AskNames, fmt.Sprintf("This list has %d %s, and %d of them have a name. Name them all, or none to take the usual names.", need, what, len(names)))
		}
		for c := 'a'; len(names) < need && c <= 'z'; c++ {
			if n := prefix + string(c); !slices.Contains(taken, n) {
				names, taken = append(names, n), append(taken, n)
			}
		}
		return names, nil
	}
	var err error
	if root, err = fill(root, roots, "root-", "root cards"); err != nil {
		return err
	}
	if daily, err = fill(daily, a.DailyCards, "day-", "daily cards"); err != nil {
		return err
	}
	switch a.Goal {
	case GoalDailyCard:
		newDaily = 1
	case GoalLostCard:
		switch {
		case slices.Contains(daily, a.Lost):
			newDaily = 1
		case slices.Contains(root, a.Lost):
			newRoots = 1
			if a.Who == WhoPerson && a.Lost == root[0] {
				// a daily card with keys of the lost main key is never written again
				newDaily = a.DailyCards
			}
		default:
			return refuse(AskLost, "Name the lost card. It is one of your root cards or one of your daily cards.")
		}
	}
	if newRoot, err = fill(newRoot, newRoots, "root-", "new root cards"); err != nil {
		return err
	}
	if fresh, err = fill(fresh, newDaily, "day-", "new daily cards"); err != nil {
		return err
	}
	a.Names = Names{Root: root, Daily: daily, NewDaily: fresh}
	if len(newRoot) == 1 {
		a.Names.NewRoot = newRoot[0]
	}
	return nil
}

// list is a list in the making.
type list struct {
	a     Answers
	steps []Step
}

// you adds a step of the person, and returns its ID. An empty ID in after is left out.
func (l *list) you(kind Kind, command string, after ...string) string {
	return l.add(Step{Kind: kind, Place: PlaceYou, Command: command, After: after})
}

// add adds the step and returns its ID. A step of the engine with no reason in Why is built.
func (l *list) add(s Step) string {
	s.ID = string(s.Kind)
	if s.Card != "" {
		s.ID += ":" + s.Card
	}
	for n := 2; slices.ContainsFunc(l.steps, func(o Step) bool { return o.ID == s.ID }); n++ {
		s.ID = string(s.Kind) + ":" + strconv.Itoa(n)
	}
	s.After = slices.DeleteFunc(slices.Clone(s.After), func(id string) bool { return id == "" })
	s.Built = s.Why == ""
	if !s.Built {
		s.Command = ""
	}
	l.steps = append(l.steps, s)
	return s.ID
}

// only are the needs of a step that takes these cards and no other: the other cards that the list knows are out.
func (l *list) only(in ...string) []CardNeed {
	out := with(PresenceIn, in...)
	n := l.a.Names
	for _, c := range slices.Concat(n.Root, []string{n.NewRoot}, n.Daily, n.NewDaily) {
		if c != "" && c != l.a.Lost && !slices.Contains(in, c) {
			out = append(out, CardNeed{Name: c, Presence: PresenceOut})
		}
	}
	return out
}

// with are the needs of cards with one presence.
func with(p Presence, names ...string) []CardNeed {
	var out []CardNeed
	for _, n := range names {
		out = append(out, CardNeed{Name: n, Presence: p})
	}
	return out
}

// signer is what signs for the daily keys of a person: the card of the published key, or "" for a key in a file.
type signer struct {
	card string
	why  string
}

// place is where the signer signs.
func (l *list) place(s signer) Place {
	switch {
	case s.card != "":
		return PlaceCard
	case l.a.cloud():
		return PlaceCloud
	}
	return PlaceFile
}

// dailyKeys adds the set-up and the keys of one daily card, and returns the ID of the last step. One run of apply works with one daily card, so a card
// has its keys before the next one is set up.
func (l *list) dailyKeys(card string, s signer, after ...string) string {
	setUp := l.add(Step{
		Kind: KindSetUpDailyCard, Place: PlaceCard, Change: files.ChangeSetCardSecret, Card: card, After: after,
		Cards: l.only(card), NoOthers: true, Command: "ritueel apply", Why: s.why,
	})
	keys := Step{Kind: KindMakeDailyKeys, Place: PlaceCard, Change: files.ChangeBindSubkey, Card: card, After: []string{setUp}, Why: s.why}
	if s.card != "" {
		keys.Cards, keys.Command = with(PresenceIn, card, s.card), "ritueel apply --card-port PORT"
	} else {
		keys.Cards, keys.NoOthers, keys.Command = l.only(card), true, "ritueel apply --key-dir KEYS"
	}
	return l.add(keys)
}

// mailKey adds the make of the encryption key.
func (l *list) mailKey(s signer, after ...string) string {
	st := Step{Kind: KindMakeEncryptionKey, Place: l.place(s), Change: files.ChangeMakeEncryptionKey, After: after, Command: "ritueel apply --key-dir KEYS", Why: s.why}
	if s.card != "" {
		st.Cards, st.Command = with(PresenceIn, s.card), "ritueel apply"
	}
	return l.add(st)
}

// loadMailKey adds the load of the encryption key into one daily card.
func (l *list) loadMailKey(card string, s signer, after ...string) string {
	return l.add(Step{
		Kind: KindLoadEncryptionKey, Place: PlaceCard, Change: files.ChangeLoadEncryptionKey, Card: card, After: after,
		Cards: l.only(card), NoOthers: true, Command: "ritueel apply", Why: s.why,
	})
}

// allDaily adds everything for the daily cards: the keys of each, one encryption key, and its load into each. It returns the IDs that the next step
// waits for, which are those of after when there is no card.
func (l *list) allDaily(cards []string, s signer, after ...string) []string {
	if len(cards) == 0 {
		return after
	}
	made := map[string]string{}
	var all []string
	for _, c := range cards {
		made[c] = l.dailyKeys(c, s, after...)
		all = append(all, made[c])
	}
	mail := l.mailKey(s, all...)
	var loaded []string
	for _, c := range cards {
		loaded = append(loaded, l.loadMailKey(c, s, mail))
	}
	return loaded
}

// finish adds the check, and for real keys the publishing and the storing of the root cards.
func (l *list) finish(store bool, after ...string) {
	check := l.you(KindCheckResult, "ritueel check history", after...)
	if l.a.Test {
		return
	}
	publish := l.you(KindPublish, "", check)
	if store {
		l.you(KindStoreCards, "", publish)
	}
}

// newCommand is the command that starts the bundle.
func (l *list) newCommand() string {
	c := "ritueel new"
	if l.a.Who == WhoPerson {
		c += " --template personal"
	}
	if l.a.Test {
		c += " --test-root"
	}
	return c + " DIR"
}

// firstKeys is the list of the first keys of a person. The adopted key comes first and alone, then the root cards, the main keys, and only after them
// the daily keys (record 0008, rule 19).
func (l *list) firstKeys() {
	a := l.a
	why := ""
	switch {
	case a.cloud():
		why = whyCloud
	case !a.OldKey:
		why = whyNoOldKey
	}
	var rehearsed, cloud, old string
	if a.cards() && !a.Test {
		rehearsed = l.you(KindRehearse, "")
	}
	if a.cloud() {
		cloud = l.you(KindPrepareCloud, "", rehearsed)
	}
	if a.OldKey {
		kind := KindExportOldKey
		if a.Test {
			kind = KindMakeTestKey
		}
		old = l.you(kind, "", rehearsed)
	}
	ready := l.you(KindStartBundle, l.newCommand(), rehearsed, cloud)
	keep := func(id string) string {
		return l.you(KindKeepKeyFolder, "ritueel check restore --key-dir COPY --expect-last DIGEST --accept-not-run 3", id)
	}
	if a.OldKey {
		ready = keep(l.add(Step{
			Kind: KindAdoptOldKey, Place: PlaceFile, Change: files.ChangeAdopt, After: []string{old, ready},
			Command: "ritueel apply --import FILE --key-dir KEYS", Why: why,
		}))
	} else if a.Root == RootFile {
		ready = keep(l.add(Step{Kind: KindMakeFirstKey, Place: PlaceFile, After: []string{ready}, Why: why}))
	}
	if a.cards() || a.DailyCards > 0 {
		ready = l.you(KindPrepareCards, "", ready)
	}
	if a.Root != RootFile || a.DailyCards > 0 {
		ready = l.you(KindWriteWanted, "", ready)
	}
	s := signer{why: why}
	last := []string{ready}
	if a.cards() {
		s.card = a.Names.Root[0]
		var adopted []string
		for _, c := range a.Names.Root {
			adopted = append(adopted, l.adoptRootCard(c, why, ready))
		}
		last = []string{l.add(Step{
			Kind: KindMakeMainKeys, Place: PlaceCard, Change: files.ChangeMakeMainKey, After: adopted,
			Cards: l.only(a.Names.Root...), NoOthers: true, Command: "ritueel apply --key-dir KEYS --revocation-dir REV", Why: why,
		})}
	}
	if a.cloud() {
		last = []string{l.add(Step{Kind: KindMakeCloudKeys, Place: PlaceCloud, After: last, Why: why})}
	}
	if a.Root != RootFile {
		last = []string{l.you(KindKeepRevocationFiles, "", last...)}
	}
	l.finish(a.cards(), l.allDaily(a.Names.Daily, s, last...)...)
}

// adoptRootCard adds the adoption of one root card of a personal bundle.
func (l *list) adoptRootCard(card, why string, after ...string) string {
	return l.add(Step{
		Kind: KindAdoptRootCard, Place: PlaceCard, Change: files.ChangeAdoptCard, Card: card, After: after,
		Cards: l.only(card), NoOthers: true, Command: "ritueel apply", Why: why,
	})
}

// firstCompanyKeys is the list of the first root keys of a company. Its cards are those of the holder's personal bundle, which gives it their secrets.
func (l *list) firstCompanyKeys() {
	a := l.a
	why := ""
	if a.cloud() {
		why = whyCloud
	}
	var own, cloud string
	if a.cards() {
		rehearsed := ""
		if !a.Test {
			rehearsed = l.you(KindRehearse, "")
		}
		own = l.you(KindFinishOwnKeys, "", rehearsed)
	}
	if a.cloud() {
		cloud = l.you(KindPrepareCloud, "", own)
	}
	ready := l.you(KindStartBundle, l.newCommand(), own, cloud)
	var made string
	if a.Root == RootFile {
		made = l.add(Step{Kind: KindMakeTestRoot, Place: PlaceFile, Change: changeCreate, After: []string{ready}, Command: "ritueel apply --key-dir KEYS", Why: why})
	} else {
		ready = l.you(KindWriteWanted, "", ready)
	}
	var answers []string
	if a.cards() {
		answers = l.cardSecrets(a.Names.Root, why, ready)
		made = l.add(Step{
			Kind: KindMakeCompanyKeys, Place: PlaceCard, Change: files.ChangeMakeCompanyKey, After: answers,
			Cards: l.only(a.Names.Root...), NoOthers: true, Command: "ritueel apply --revocation-dir REV", Why: why,
		})
	}
	if a.cloud() {
		after := made
		if after == "" {
			after = ready
		}
		made = l.add(Step{Kind: KindMakeCloudKeys, Place: PlaceCloud, After: []string{after}, Why: why})
	}
	if a.Root != RootFile {
		made = l.you(KindKeepRevocationFiles, "", made)
	}
	if a.cards() {
		made = l.you(KindDeleteAnswers, "", made)
	}
	l.finish(a.cards(), l.companyDaily(a.Names.Daily, made)...)
}

// cardSecrets adds the requests of a company for the secrets of the cards, and the answers of the holder's personal bundle.
func (l *list) cardSecrets(cards []string, why string, after ...string) []string {
	ask := l.add(Step{Kind: KindAskCardSecrets, Place: PlaceFile, After: after, Command: "ritueel apply", Why: why})
	var answers []string
	for _, c := range cards {
		answers = append(answers, l.add(Step{
			Kind: KindAnswerCardSecrets, Place: PlaceCard, Change: files.ChangeAnswerCardSecrets, Card: c, Bundle: BundlePersonal,
			After: []string{ask}, Command: "ritueel --dir PERSON apply", Why: why,
		}))
	}
	return answers
}

// companyDaily adds the daily cards of a company, which no version does yet, and returns the IDs that the next step waits for.
func (l *list) companyDaily(cards []string, after ...string) []string {
	if len(cards) == 0 {
		return after
	}
	why := whyCompanyDaily
	if l.a.cloud() {
		why = whyCloud
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", after...))
	var all []string
	for _, c := range cards {
		all = append(all, l.dailyKeys(c, l.companySigner(why), ready))
	}
	return all
}

// companySigner is what signs for the daily keys of a company. Which card it is, only a plan could say, so the list names the first that is there.
func (l *list) companySigner(why string) signer {
	s := signer{why: why}
	for _, c := range l.a.Names.Root {
		if c != l.a.Lost {
			s.card = c
			break
		}
	}
	return s
}

// renewal is the yearly renewal. The keys stay, so no daily card is needed.
func (l *list) renewal() {
	a := l.a
	st := Step{Kind: KindRenew, Place: PlaceFile, Change: files.ChangeRenew, Command: "ritueel apply"}
	switch {
	case a.cloud():
		st.Place, st.Why = PlaceCloud, whyCloud
	case a.Root == RootFile && a.Who == WhoCompany:
		st.Why = whyTestRootLater
	case a.Root == RootFile:
		st.Why = whyFileRenewal
	case a.Who == WhoCompany:
		// the two cards take turns, and the plan says which one signs
		st.Place, st.Cards = PlaceCard, with(PresenceOneOf, a.Names.Root...)
	default:
		st.Place, st.Cards = PlaceCard, with(PresenceIn, a.Names.Root[0])
	}
	l.finish(false, l.add(st))
}

// personSigner is what signs for the daily keys of a person who has main keys already.
func (l *list) personSigner() signer {
	s := signer{}
	if l.a.cards() {
		s.card = l.a.Names.Root[0]
	}
	if l.a.cloud() {
		s.why = whyCloud
	}
	return s
}

// dailyCard is one more daily card.
func (l *list) dailyCard() {
	a := l.a
	card := a.Names.NewDaily[0]
	if a.Who == WhoCompany {
		l.finish(false, l.companyDaily(a.Names.NewDaily)...)
		return
	}
	s := l.personSigner()
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, ""))
	keys := l.dailyKeys(card, s, ready)
	if a.DailyCards == 0 {
		// the first daily card: there is no encryption key to load yet
		keys = l.mailKey(s, keys)
	}
	l.finish(false, l.loadMailKey(card, s, keys))
}

// lostDailyCard is a lost daily card: its keys are ended and published first, then a new card takes its place.
func (l *list) lostDailyCard() {
	a := l.a
	company := a.Who == WhoCompany
	s := l.personSigner()
	revoke := Step{
		Kind: KindRevokeDailyCard, Change: files.ChangeRevokeSubkey, Card: a.Lost, Command: "ritueel revoke --card " + a.Lost + " --reason compromised", Why: s.why,
	}
	switch {
	case company && !a.cloud():
		s = l.companySigner(whyCompanyDaily)
		revoke.Why = whyCompanyDaily
	case a.Root == RootFile:
		revoke.Why = whyFileRevoke
	}
	revoke.Place = l.place(s)
	if s.card != "" {
		revoke.Cards = with(PresenceIn, s.card)
	}
	last := l.add(revoke)
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	if company {
		l.finish(false, l.companyDaily(a.Names.NewDaily, last)...)
		return
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", last))
	card := a.Names.NewDaily[0]
	l.finish(false, l.loadMailKey(card, s, l.dailyKeys(card, s, ready)))
}

// lostRootCard is a lost root card of a person. The lost key is ended first. When it was the published one, its standby takes over, and new daily cards
// get keys of the new published key. The new standby comes last: the engine brings in a new root card only when no daily key is waiting.
func (l *list) lostRootCard() {
	a := l.a
	left, daily := a.Names.Root[0], []string(nil)
	if a.Lost == left {
		left, daily = a.Names.Root[1], a.Names.NewDaily
	}
	s := signer{card: left}
	if a.cloud() {
		s.why = whyCloud
	}
	last := l.add(Step{
		Kind: KindRevokeMainKey, Place: PlaceFile, Change: files.ChangeRevokeMainKey, Card: a.Lost, After: []string{l.you(KindFetchRevocationFile, "")},
		Command: "ritueel revoke KEY --reason compromised --material FILE", Why: s.why,
	})
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", last))
	adopted := l.adoptRootCard(a.Names.NewRoot, s.why, l.allDaily(daily, s, ready)...)
	standby := l.add(Step{
		Kind: KindMakeStandby, Place: PlaceCard, Change: files.ChangeMakeMainKey, Card: a.Names.NewRoot, After: []string{adopted},
		Cards: l.only(a.Names.NewRoot, left), NoOthers: true, Command: "ritueel apply --key-dir KEYS --revocation-dir REV", Why: s.why,
	})
	l.finish(true, l.you(KindKeepRevocationFiles, "", standby))
}

// lostCompanyCard is a lost root card of a company. No version does it yet: the steps are those of the guide of a lost root card.
func (l *list) lostCompanyCard() {
	a := l.a
	why := whyCompanyLost
	if a.cloud() {
		why = whyCloud
	}
	left := l.companySigner(why).card
	last := l.add(Step{
		Kind: KindRevokeCompanyKey, Place: PlaceCard, Card: a.Lost, After: []string{l.you(KindFetchRevocationFile, "")}, Cards: with(PresenceIn, left), Why: why,
	})
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	ready := l.you(KindWriteWanted, "", l.you(KindFinishOwnKeys, "", last))
	replaced := l.add(Step{
		Kind: KindReplaceCompanyKey, Place: PlaceCard, Card: a.Names.NewRoot, After: l.cardSecrets([]string{a.Names.NewRoot}, why, ready),
		Cards: l.only(a.Names.NewRoot, left), NoOthers: true, Why: why,
	})
	l.finish(true, l.you(KindDeleteAnswers, "", l.you(KindKeepRevocationFiles, "", replaced)))
}
