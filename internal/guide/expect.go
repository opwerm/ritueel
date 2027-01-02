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

// maxRootCardName is the longest name of a card of a certificate root, because the name is a part of the name of its request folder.
const maxRootCardName = 50

// Refusal is an answer that no list is made for.
type Refusal struct {
	// Question is the question whose answer is refused.
	Question QuestionID
	// Card is the card whose name is refused, or whose name is missing. It is the zero value when the refusal is not about the name of one card.
	Card CardPlace
	// Msg is one or two plain sentences. It never repeats what was typed.
	Msg string
}

// Error returns the sentences of the refusal.
func (r *Refusal) Error() string { return r.Msg }

func refuse(q QuestionID, msg string) error { return &Refusal{Question: q, Msg: msg} }

func refuseName(card CardPlace, msg string) error {
	return &Refusal{Question: AskNames, Card: card, Msg: msg}
}

// NameList is one of the lists of [Names].
type NameList string

// The lists of names.
const (
	ListRoot     NameList = "root"
	ListDaily    NameList = "daily"
	ListNewRoot  NameList = "new_root"
	ListNewDaily NameList = "new_daily"
	ListNewPair  NameList = "new_pair"
	ListSigning  NameList = "signing"
)

// CardPlace is the place of one card in [Names]: the list, and the place in it, counted from 0. The zero value is no card.
type CardPlace struct {
	List NameList `json:"list,omitempty"`
	At   int      `json:"at,omitempty"`
}

// NameCards returns the names of all cards that the answers bring: each as it was given, or the usual one. The names are there also for what is not
// built. A name that cannot be gives a [*Refusal] with the place of the card. When the lost card is missing or unknown, the refusal comes with the
// names of the cards that are there already.
func NameCards(a Answers) (Names, error) {
	goal, ok := GoalOf(a.Goal)
	if !ok {
		return Names{}, &Refusal{Msg: "There is no such goal."}
	}
	a, _, err := read(goal, a)
	if err != nil {
		return Names{}, err
	}
	err = a.name()
	return a.Names, err
}

// NotBuilt says that this version cannot do what the answers ask for. No list of steps is made then, because nobody could follow it. The answers are
// not wrong: the goal and its questions stand in [Goals].
type NotBuilt struct {
	Goal GoalID
	Key  KeyType
	// Msg is one or two plain sentences that say what is not built.
	Msg string
}

// Error returns the sentences.
func (n *NotBuilt) Error() string { return n.Msg }

// Expect returns the steps that the answers ask for, in the order in which the engine plans them. The steps have no state: see [Mark]. An answer that
// the goal does not ask for is not read. An answer that cannot be gives a [*Refusal], and answers for something that is not built give a [*NotBuilt].
//
// The list for a lost day-to-day card is for a card whose keys the published key signed for. An old card, whose keys the adopted key signed for, is
// not in it.
func Expect(a Answers) ([]Step, error) {
	goal, ok := GoalOf(a.Goal)
	if !ok {
		return nil, &Refusal{Msg: "There is no such goal."}
	}
	a, err := judge(goal, a)
	if err != nil {
		return nil, err
	}
	w, ok := workingOf(a.Goal, a.Key)
	if !ok {
		return nil, &NotBuilt{Goal: a.Goal, Key: a.Key, Msg: notBuilt}
	}
	l := &list{a: a}
	w.steps(l)
	setGroups(l.steps)
	return l.steps, nil
}

// judge returns the answers without those that the goal does not ask for and with a name for every card, or a refusal, or what is not built.
func judge(goal Goal, a Answers) (Answers, error) {
	not := func(msg string) (Answers, error) { return a, &NotBuilt{Goal: a.Goal, Key: a.Key, Msg: msg} }
	if len(goal.Keys) == 1 {
		a.Key = goal.Keys[0].Key
	}
	if way, ok := goal.Way(a.Key); ok && len(way.Built) == 0 {
		return not(notBuilt)
	}
	a, way, err := read(goal, a)
	if err != nil {
		return a, err
	}

	// test keys of a certificate root can be made in files, which is how one practises without cards
	testFiles := a.Goal == GoalMakeRoot && a.Test && a.Place == PlaceFile
	switch {
	case a.Place == PlaceCloud && !slices.Contains(way.Built, a.Place):
		return not("Keys in a cloud key service are not built yet.")
	case !slices.Contains(way.Built, a.Place) && !testFiles && a.Goal == GoalMakeRoot:
		return not("A certificate root in a locked file is not built yet. Only test keys can be made in files.")
	case !slices.Contains(way.Built, a.Place) && !testFiles:
		return not("This is not built yet with the key in a locked file. It works with the keys on two cards.")
	case a.NewPlace != "" && !slices.Contains(way.Built, a.NewPlace):
		return not("A new key in another place than the old one is not built yet. The new key is made on a card.")
	case goal.asks(AskOldKey, a.Key) && !a.OldKey && !a.cards():
		return not("Making a first GPG key in a locked file is not built yet. It works on two cards, or with a GPG key that you already have.")
	}
	if err := a.name(); err != nil {
		return a, err
	}
	return a, nil
}

// read returns the answers without those that the goal does not ask for, and how the goal stands with the kind of key. It refuses what cannot be.
func read(goal Goal, a Answers) (Answers, Way, error) {
	if len(goal.Keys) == 1 {
		a.Key = goal.Keys[0].Key
	}
	way, ok := goal.Way(a.Key)
	if !ok {
		return a, way, refuse(AskKey, "Say which key it is.")
	}

	if !goal.asks(AskBelow, a.Key) {
		a.Below = ""
	}
	if !goal.asks(AskNewPlace, a.Key) {
		a.NewPlace = ""
	}
	if !goal.asks(AskRequest, a.Key) {
		a.Request = ""
	}
	if !goal.asks(AskOldKey, a.Key) {
		a.OldKey = false
	}
	if !goal.asks(AskDailyCards, a.Key) {
		a.DailyCards = 0
	}
	if !goal.asks(AskLost, a.Key) {
		a.Lost = ""
	}
	if !goal.asks(AskTest, a.Key) {
		a.Test = true
	}
	switch {
	case goal.asks(AskPlace, a.Key) && !slices.Contains(way.Places, a.Place):
		return a, way, refuse(AskPlace, "Say where the key lives: on two cards, in a cloud key service or in a locked file.")
	case goal.asks(AskNewPlace, a.Key) && !slices.Contains(way.Places, a.NewPlace):
		return a, way, refuse(AskNewPlace, "Say where the new key shall live.")
	// no list reads where the signing key lives, because no list has its steps yet, so it need not be said
	case goal.asks(AskBelow, a.Key) && a.Below != "" && !slices.Contains(way.Below, a.Below):
		return a, way, refuse(AskBelow, "Say where the signing key lives.")
	case goal.asks(AskRequest, a.Key) && !slices.ContainsFunc(Requests(), func(r Request) bool { return r.ID == a.Request }):
		return a, way, refuse(AskRequest, "Say which program made the request.")
	case a.DailyCards < 0 || a.DailyCards > MaxDailyCards:
		return a, way, refuse(AskDailyCards, fmt.Sprintf("The number of day-to-day cards is 0 to %d.", MaxDailyCards))
	case a.Goal == GoalAddCard && a.DailyCards == MaxDailyCards:
		return a, way, refuse(AskDailyCards, fmt.Sprintf("You have %d day-to-day cards already, and a list is made for no more.", MaxDailyCards))
	}
	return a, way, nil
}

// cards says whether the main key, or the root keys, live on cards.
func (a *Answers) cards() bool { return a.Place == PlaceCards }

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

	pair, signing := slices.Clone(given.NewPair), slices.Clone(given.Signing)

	var taken []string
	for _, l := range []struct {
		list  NameList
		names []string
	}{{ListRoot, root}, {ListDaily, daily}, {ListNewRoot, newRoot}, {ListNewDaily, fresh}, {ListNewPair, pair}, {ListSigning, signing}} {
		for i, n := range l.names {
			card := CardPlace{l.list, i}
			switch {
			case wanted.ValidName(n) != nil:
				return refuseName(card, "The name of a card has 1 to 63 lower-case letters, digits and hyphens, and starts with a letter or a digit.")
			case a.Key == KeyRoot && len(n) > maxRootCardName:
				return refuseName(card, fmt.Sprintf("The name of a card of a certificate root has at most %d characters.", maxRootCardName))
			case slices.Contains(taken, n):
				return refuseName(card, "Two cards have the same name. Give each card a name of its own.")
			}
			taken = append(taken, n)
		}
	}
	fill := func(list NameList, names []string, need int, prefix, what string) ([]string, error) {
		if len(names) != 0 && len(names) != need {
			// the first card without a name, or the first name without a card
			return nil, refuseName(CardPlace{list, min(len(names), need)}, fmt.Sprintf("This list has %d %s, and %d of them have a name. Name them all, or none to take the usual names.", need, what, len(names)))
		}
		for c := 'a'; len(names) < need && c <= 'z'; c++ {
			if n := prefix + string(c); !slices.Contains(taken, n) {
				names, taken = append(names, n), append(taken, n)
			}
		}
		return names, nil
	}
	var err error
	if root, err = fill(ListRoot, root, roots, "root-", "root cards"); err != nil {
		return err
	}
	if daily, err = fill(ListDaily, daily, a.DailyCards, "day-", "day-to-day cards"); err != nil {
		return err
	}
	signers, pairs := 0, 0
	if a.Key == KeySoftware && a.Below == PlaceCards {
		signers = 1
		// the signing card that is lost gets a new one beside it
		if a.Goal == GoalLostCard && a.Lost != "" && !slices.Contains(root, a.Lost) {
			signers = 2
		}
	}
	if signing, err = fill(ListSigning, signing, signers, "sign-", "signing cards"); err != nil {
		return err
	}
	switch a.Goal {
	case GoalAddCard:
		newDaily = 1
	case GoalReplace:
		if a.Key == KeyGPG {
			newDaily = 1
		}
		if a.NewPlace == PlaceCards {
			pairs = 2
		}
	case GoalLostCard:
		switch {
		case slices.Contains(daily, a.Lost):
			newDaily = 1
		case slices.Contains(root, a.Lost):
			newRoots = 1
			if a.Lost == root[0] {
				// a day-to-day card with keys of the lost main key is never written again
				newDaily = a.DailyCards
			}
		case len(signing) == 2 && a.Lost == signing[0]:
		default:
			a.Names = Names{Root: root, Daily: daily}
			return refuse(AskLost, "Name the lost card. It is one of your root cards or one of your day-to-day cards.")
		}
	}
	if newRoot, err = fill(ListNewRoot, newRoot, newRoots, "root-", "new root cards"); err != nil {
		return err
	}
	if fresh, err = fill(ListNewDaily, fresh, newDaily, "day-", "new day-to-day cards"); err != nil {
		return err
	}
	if pair, err = fill(ListNewPair, pair, pairs, "root-", "new root cards"); err != nil {
		return err
	}
	a.Names = Names{Root: root, Daily: daily, NewDaily: fresh, NewPair: pair, Signing: signing}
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
	return l.add(Step{Kind: kind, At: AtYou, Command: command, After: after})
}

// add adds the step and returns its ID.
func (l *list) add(s Step) string {
	s.ID = string(s.Kind)
	if s.Card != "" {
		s.ID += ":" + s.Card
	}
	for n := 2; slices.ContainsFunc(l.steps, func(o Step) bool { return o.ID == s.ID }); n++ {
		s.ID = string(s.Kind) + ":" + strconv.Itoa(n)
	}
	s.After = slices.DeleteFunc(slices.Clone(s.After), func(id string) bool { return id == "" })
	l.steps = append(l.steps, s)
	return s.ID
}

// only are the needs of a step that takes these cards and no other: the other cards that the list knows are out.
func (l *list) only(in ...string) []CardNeed {
	out := with(PresenceIn, in...)
	n := l.a.Names
	for _, c := range slices.Concat(n.Root, []string{n.NewRoot}, n.Daily, n.NewDaily, n.NewPair, n.Signing) {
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

// signer is what signs for the day-to-day keys: the card of the published key, or "" for a key in a file.
type signer struct {
	card string
}

// at is where the signer signs.
func (s signer) at() At {
	if s.card != "" {
		return AtCard
	}
	return AtFile
}

// dailyKeys adds the set-up and the keys of one day-to-day card, and returns the ID of the last step. One run of apply works with one such card, so a
// card has its keys before the next one is set up.
func (l *list) dailyKeys(card string, s signer, after ...string) string {
	setUp := l.add(Step{
		Kind: KindSetUpDailyCard, At: AtCard, Change: files.ChangeSetCardSecret, Card: card, After: after,
		Cards: l.only(card), NoOthers: true, Command: "ritueel apply",
	})
	keys := Step{Kind: KindMakeDailyKeys, At: AtCard, Change: files.ChangeBindSubkey, Card: card, After: []string{setUp}}
	if s.card != "" {
		keys.Cards, keys.Command = with(PresenceIn, card, s.card), "ritueel apply --card-port PORT"
	} else {
		keys.Cards, keys.NoOthers, keys.Command = l.only(card), true, "ritueel apply --key-dir KEYS"
	}
	return l.add(keys)
}

// mailKey adds the make of the encryption key.
func (l *list) mailKey(s signer, after ...string) string {
	st := Step{Kind: KindMakeEncryptionKey, At: s.at(), Change: files.ChangeMakeEncryptionKey, After: after, Command: "ritueel apply --key-dir KEYS"}
	if s.card != "" {
		st.Cards, st.Command = with(PresenceIn, s.card), "ritueel apply"
	}
	return l.add(st)
}

// loadMailKey adds the load of the encryption key into one day-to-day card.
func (l *list) loadMailKey(card string, after ...string) string {
	return l.add(Step{
		Kind: KindLoadEncryptionKey, At: AtCard, Change: files.ChangeLoadEncryptionKey, Card: card, After: after,
		Cards: l.only(card), NoOthers: true, Command: "ritueel apply",
	})
}

// allDaily adds everything for the day-to-day cards: the keys of each, one encryption key, and its load into each. It returns the IDs that the next
// step waits for, which are those of after when there is no card.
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
		loaded = append(loaded, l.loadMailKey(c, mail))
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

// newCommand is the command that starts the folder of the keys.
func (l *list) newCommand() string {
	c := "ritueel new"
	if l.a.Key == KeyGPG {
		c += " --template personal"
		if !l.a.OldKey {
			c += " --no-earlier-key"
		}
	}
	// a certificate root has no GPG release key; test keys in files are made by the starter of both roots
	if l.a.Key == KeyRoot && l.a.cards() {
		c += " --certificate-only"
	}
	if l.a.Key == KeySoftware {
		c += " --template software"
	}
	if l.a.Test {
		c += " --test-root"
	}
	return c + " DIR"
}

// firstKeys is the list of a person's own GPG key. The adopted key, if there is one, comes first and alone, then the root cards, the main keys, and
// only after them the day-to-day keys (record 0008, rule 19). With no key before it starts at the root cards (record 0027).
func (l *list) firstKeys() {
	a := l.a
	var rehearsed string
	if a.cards() && !a.Test {
		rehearsed = l.you(KindRehearse, "")
	}
	var ready string
	mainKeys := "ritueel apply --revocation-dir REV"
	if a.OldKey {
		ready = l.adoptOldKey(rehearsed)
		mainKeys = "ritueel apply --key-dir KEYS --revocation-dir REV"
	} else {
		ready = l.you(KindStartBundle, l.newCommand(), rehearsed)
	}
	if a.cards() || a.DailyCards > 0 {
		ready = l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", ready))
	}
	var s signer
	last := []string{ready}
	if a.cards() {
		s.card = a.Names.Root[0]
		var cards []string
		for _, c := range a.Names.Root {
			cards = append(cards, l.adoptRootCard(c, ready))
		}
		made := l.add(Step{
			Kind: KindMakeMainKeys, At: AtCard, Change: files.ChangeMakeMainKey, After: cards,
			Cards: l.only(a.Names.Root...), NoOthers: true, Command: mainKeys,
		})
		last = []string{l.you(KindKeepRevocationFiles, "", made)}
	}
	l.finish(a.cards(), l.allDaily(a.Names.Daily, s, last...)...)
}

// softwareKeys is the list of a key for software: the folder, the two root cards, the two main keys, and the signing key on a
// day-to-day card or in AWS KMS. The list has no step for a signing key in a locked file, and publishing the keyring file is
// not built.
func (l *list) softwareKeys() {
	a := l.a
	var rehearsed string
	if !a.Test {
		rehearsed = l.you(KindRehearse, "")
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", l.you(KindStartBundle, l.newCommand(), rehearsed)))
	var cards []string
	for _, c := range a.Names.Root {
		cards = append(cards, l.adoptRootCard(c, ready))
	}
	made := l.add(Step{
		Kind: KindMakeMainKeys, At: AtCard, Change: files.ChangeMakeMainKey, After: cards,
		Cards: l.only(a.Names.Root...), NoOthers: true, Command: "ritueel apply --revocation-dir REV",
	})
	done := l.you(KindKeepRevocationFiles, "", made)
	signing := a.Names.Signing
	if a.Below == PlaceCloud {
		// One ceremony: AWS KMS makes the key, and the published root card signs for it.
		signing = nil
		done = l.add(Step{
			Kind: KindMakeSigningKey, At: AtCloud, Change: files.ChangeBindSubkey, After: []string{l.you(KindCheckCloud, "", done)},
			Cards: with(PresenceIn, a.Names.Root[0]), Command: "ritueel apply --admin-profile ADMIN",
		})
	}
	for _, c := range signing {
		setUp := l.add(Step{
			Kind: KindSetUpDailyCard, At: AtCard, Change: files.ChangeSetCardSecret, Card: c, After: []string{done},
			Cards: l.only(c), NoOthers: true, Command: "ritueel apply",
		})
		done = l.add(Step{
			Kind: KindMakeSigningKey, At: AtCard, Change: files.ChangeBindSubkey, Card: c, After: []string{setUp},
			Cards: with(PresenceIn, c, a.Names.Root[0]), Command: "ritueel apply --card-port PORT",
		})
	}
	check := l.you(KindCheckResult, "ritueel check history", done)
	if !a.Test {
		l.you(KindStoreCards, "", check)
	}
}

// adoptOldKey adds the steps that bring the key that exists into a new folder, and returns the ID of the last one.
func (l *list) adoptOldKey(rehearsed string) string {
	kind := KindExportOldKey
	if l.a.Test {
		kind = KindMakeTestKey
	}
	old := l.you(kind, "", rehearsed)
	ready := l.you(KindStartBundle, l.newCommand(), rehearsed)
	adopted := l.add(Step{
		Kind: KindAdoptOldKey, At: AtFile, Change: files.ChangeAdopt, After: []string{old, ready},
		Command: "ritueel apply --import FILE --key-dir KEYS",
	})
	return l.you(KindKeepKeyFolder, "ritueel check restore --key-dir COPY --expect-last DIGEST --accept-not-run 3", adopted)
}

// adoptRootCard adds the adoption of one root card into the folder of a GPG key.
func (l *list) adoptRootCard(card string, after ...string) string {
	return l.add(Step{
		Kind: KindAdoptRootCard, At: AtCard, Change: files.ChangeAdoptCard, Card: card, After: after,
		Cards: l.only(card), NoOthers: true, Command: "ritueel apply",
	})
}

// firstRootKeys is the list of a new certificate root, on two cards or as test keys in files. Its cards are those of the person's own GPG key, whose
// folder gives the folder of the root their secrets. In a cloud key service there is one root key, and no card.
func (l *list) firstRootKeys() {
	a := l.a
	if a.Place == PlaceCloud {
		ready := l.you(KindWriteWanted, "", l.you(KindStartBundle, l.newCommand(), l.you(KindCheckCloud, "")))
		made := l.add(Step{
			Kind: KindMakeCloudKey, At: AtCloud, Change: files.ChangeMakeCloudKey, After: []string{ready},
			Command: "ritueel apply --revocation-dir REV --admin-profile ADMIN --ceremony-profile CEREMONY",
		})
		l.finish(false, l.you(KindKeepRevocationFiles, "", made))
		return
	}
	if !a.cards() {
		ready := l.you(KindStartBundle, l.newCommand())
		made := l.add(Step{Kind: KindMakeTestRoot, At: AtFile, Change: changeCreate, After: []string{ready}, Command: "ritueel apply --key-dir KEYS"})
		l.finish(false, made)
		return
	}
	rehearsed := ""
	if !a.Test {
		rehearsed = l.you(KindRehearse, "")
	}
	own := l.you(KindFinishOwnKeys, "", rehearsed)
	ready := l.you(KindWriteWanted, "", l.you(KindStartBundle, l.newCommand(), own))
	made := l.add(Step{
		Kind: KindMakeCompanyKeys, At: AtCard, Change: files.ChangeMakeCompanyKey, After: l.cardSecrets(a.Names.Root, ready),
		Cards: l.only(a.Names.Root...), NoOthers: true, Command: "ritueel apply --revocation-dir REV",
	})
	l.finish(true, l.you(KindDeleteAnswers, "", l.you(KindKeepRevocationFiles, "", made)))
}

// cardSecrets adds the requests of a certificate root for the secrets of the cards, and the answers of the folder of the GPG key.
func (l *list) cardSecrets(cards []string, after ...string) []string {
	ask := l.add(Step{Kind: KindAskCardSecrets, At: AtFile, After: after, Command: "ritueel apply"})
	var answers []string
	for _, c := range cards {
		answers = append(answers, l.add(Step{
			Kind: KindAnswerCardSecrets, At: AtCard, Change: files.ChangeAnswerCardSecrets, Card: c, Bundle: BundlePersonal,
			After: []string{ask}, Command: "ritueel --dir PERSON apply",
		}))
	}
	return answers
}

// renewal is the yearly renewal, with the keys on cards, in a cloud key service or in a locked file. The keys stay, so no day-to-day card is needed.
func (l *list) renewal() {
	a := l.a
	if a.Place == PlaceCloud {
		l.finish(false, l.add(Step{
			Kind: KindRenewElsewhere, At: AtCloud, Change: files.ChangeRenew, After: []string{l.you(KindCheckCloud, "")},
			Command: "ritueel apply --ceremony-profile CEREMONY",
		}))
		return
	}
	if a.Place == PlaceFile {
		l.finish(false, l.add(Step{Kind: KindRenewElsewhere, At: AtFile, Change: files.ChangeRenew, Command: "ritueel apply --key-dir KEYS"}))
		return
	}
	st := Step{Kind: KindRenew, At: AtCard, Change: files.ChangeRenew, Command: "ritueel apply"}
	if a.Key == KeyRoot {
		// the two cards take turns, and the plan says which one signs
		st.Cards = with(PresenceOneOf, a.Names.Root...)
	} else {
		st.Cards = with(PresenceIn, a.Names.Root[0])
	}
	l.finish(false, l.add(st))
}

// intermediate is the signature of an intermediate from the request of a service. The key that signs renews itself in the same ceremony.
func (l *list) intermediate() {
	// a plain request carries no limits, so what the person writes for it is its limits
	want := KindWriteWanted
	if l.a.Request != RequestSluis {
		want = KindSetLimits
	}
	compared := l.you(KindCompareRequest, "", l.you(want, "", l.you(KindGetRequest, "")))
	st := Step{Kind: KindSignIntermediate, At: AtCard, Change: files.ChangeSignIntermediate, Command: "ritueel apply"}
	if l.a.Place == PlaceCloud {
		st.At, st.Command, st.After = AtCloud, "ritueel apply --ceremony-profile CEREMONY", []string{l.you(KindCheckCloud, "", compared)}
	} else {
		st.Cards, st.After = with(PresenceOneOf, l.a.Names.Root...), []string{compared}
	}
	l.finish(false, l.add(st))
	l.you(KindInstallAnswer, "", l.steps[len(l.steps)-1].ID)
}

// personSigner is what signs for the day-to-day keys of a GPG key that has main keys already.
func (l *list) personSigner() signer {
	var s signer
	if l.a.cards() {
		s.card = l.a.Names.Root[0]
	}
	return s
}

// dailyCard is one more day-to-day card.
func (l *list) dailyCard() {
	a := l.a
	card := a.Names.NewDaily[0]
	s := l.personSigner()
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, ""))
	keys := l.dailyKeys(card, s, ready)
	if a.DailyCards == 0 {
		// the first day-to-day card: there is no encryption key to load yet
		keys = l.mailKey(s, keys)
	}
	l.finish(false, l.loadMailKey(card, keys))
}

// lostGPGCard is a lost card of a GPG key, a day-to-day card or a root card.
func (l *list) lostGPGCard() {
	if slices.Contains(l.a.Names.Daily, l.a.Lost) {
		l.lostDailyCard()
	} else {
		l.lostRootCard()
	}
}

// lostCompanyRootCard is a lost root card of a certificate root: its key is taken off the root list with the stored removal
// authorisation and the other root card, and that is published first. Then a new root key is made on an empty card, which the
// folder of the root adopts itself, also when its first cards came from the folder of a GPG key (record 0019, rule 3).
func (l *list) lostCompanyRootCard() {
	a := l.a
	left := a.Names.Root[0]
	if a.Lost == left {
		left = a.Names.Root[1]
	}
	last := l.add(Step{
		Kind: KindEndRootKey, At: AtCard, Change: files.ChangeRevokeCompanyKey, Card: a.Lost, Cards: with(PresenceIn, left),
		After:   []string{l.you(KindFetchRevocationFile, "")},
		Command: "ritueel revoke KEY --reason compromised --removal FILE",
	})
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", last))
	made := l.add(Step{
		Kind: KindMakeRootKey, At: AtCard, Change: files.ChangeAddCompanyKey, Card: a.Names.NewRoot,
		After: []string{l.adoptRootCard(a.Names.NewRoot, ready)},
		Cards: l.only(a.Names.NewRoot, left), NoOthers: true, Command: "ritueel apply --revocation-dir REV",
	})
	l.finish(true, l.you(KindKeepRevocationFiles, "", made))
}

// replaceRootKey is one root key of a certificate root that a new one on an empty card replaces: the new key is made beside the
// two that stand, all three sign until the day that the person wrote, and then every root card signs the list without the old
// key. For the second card the person does the same again.
func (l *list) replaceRootKey() {
	l.a.Names.NewPair = l.a.Names.NewPair[:1]
	a := l.a
	fresh, all := a.Names.NewPair[0], slices.Concat(a.Names.NewPair, a.Names.Root)
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, ""))
	made := l.add(Step{
		Kind: KindMakeRootKey, At: AtCard, Change: files.ChangeAddCompanyKey, Card: fresh, After: []string{l.adoptRootCard(fresh, ready)},
		Cards: l.only(all...), NoOthers: true, Command: "ritueel apply --revocation-dir REV",
	})
	last := l.you(KindKeepRevocationFiles, "", made)
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	l.finish(true, l.add(Step{
		Kind: KindEndOldKey, At: AtCard, Change: files.ChangeRetireCompanyKey, Card: a.Names.Root[0], After: []string{last},
		Cards: with(PresenceIn, all...), Command: "ritueel apply",
	}))
}

// replaceMainKeys is a new pair of main keys of a GPG key on cards: the new keys are born on two new root cards while the present
// published key signs for them on its own card, a new day-to-day card gets its keys under the new published key, and after the
// day of the overlap the old pair is ended with the revocation files that were saved when it was made.
func (l *list) replaceMainKeys() {
	a := l.a
	pub, standby, old := a.Names.NewPair[0], a.Names.NewPair[1], a.Names.Root[0]
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, ""))
	adopted := []string{l.adoptRootCard(pub, ready), l.adoptRootCard(standby, ready)}
	made := l.add(Step{
		Kind: KindMakeMainKeys, At: AtCard, Change: files.ChangeMakeMainKey, Card: pub, After: adopted,
		Cards: l.only(old, pub, standby), NoOthers: true, Command: "ritueel apply --revocation-dir REV",
	})
	day, s := a.Names.NewDaily[0], signer{card: pub}
	keys := l.dailyKeys(day, s, l.you(KindKeepRevocationFiles, "", made))
	loaded := l.loadMailKey(day, l.mailKey(s, keys))
	l.finish(false, l.add(Step{Kind: KindEndOldKey, At: AtFile, Change: files.ChangeRevokeMainKey, After: []string{loaded}, Command: "ritueel revoke"}))
}

// endRootKey is the end of a root key that was replaced, after its overlap: every root card signs the list without it.
func (l *list) endRootKey() {
	l.finish(false, l.add(Step{
		Kind: KindEndOldKey, At: AtCard, Change: files.ChangeRetireCompanyKey, Card: l.a.Names.Root[0],
		Cards: with(PresenceIn, l.a.Names.Root...), Command: "ritueel apply",
	}))
}

// endBroughtKey is the end of the main key that the person brought along: its revocation was made at the adoption.
func (l *list) endBroughtKey() {
	l.finish(false, l.add(Step{Kind: KindEndOldKey, At: AtFile, Change: files.ChangeRevokeMainKey, Command: "ritueel revoke"}))
}

// lostDailyCard is a lost day-to-day card: its keys are ended and published first, then a new card takes its place.
func (l *list) lostDailyCard() {
	a := l.a
	s := l.personSigner()
	last := l.add(Step{
		Kind: KindRevokeDailyCard, At: s.at(), Change: files.ChangeRevokeSubkey, Card: a.Lost, Cards: with(PresenceIn, s.card),
		Command: "ritueel revoke --card " + a.Lost + " --reason compromised",
	})
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", last))
	card := a.Names.NewDaily[0]
	l.finish(false, l.loadMailKey(card, l.dailyKeys(card, s, ready)))
}

// lostRootCard is a lost root card of a GPG key. The lost key is ended first. When it was the published one, its standby takes over, and new day-to-day
// cards get keys of the new published key. The new standby comes last: the engine brings in a new root card only when no day-to-day key is waiting.
func (l *list) lostRootCard() {
	a := l.a
	left, daily := a.Names.Root[0], []string(nil)
	if a.Lost == left {
		left, daily = a.Names.Root[1], a.Names.NewDaily
	}
	s := signer{card: left}
	last := l.add(Step{
		Kind: KindRevokeMainKey, At: AtFile, Change: files.ChangeRevokeMainKey, Card: a.Lost, After: []string{l.you(KindFetchRevocationFile, "")},
		Command: "ritueel revoke KEY --reason compromised --material FILE",
	})
	if !a.Test {
		last = l.you(KindPublish, "", last)
	}
	ready := l.you(KindWriteWanted, "", l.you(KindPrepareCards, "", last))
	adopted := l.adoptRootCard(a.Names.NewRoot, l.allDaily(daily, s, ready)...)
	standby := l.add(Step{
		Kind: KindMakeStandby, At: AtCard, Change: files.ChangeMakeMainKey, Card: a.Names.NewRoot, After: []string{adopted},
		Cards: l.only(a.Names.NewRoot, left), NoOthers: true, Command: "ritueel apply --key-dir KEYS --revocation-dir REV",
	})
	l.finish(true, l.you(KindKeepRevocationFiles, "", standby))
}
