package guide

import (
	"errors"
	"slices"
	"strings"
)

// Plan is what a screen shows for the answers of a goal: what to have ready, the grouped steps with their touches, and the result.
type Plan struct {
	// Names are the names of all cards of the answers.
	Names Names `json:"names"`
	// Ready are the things to have at hand before the first step.
	Ready []string `json:"ready"`
	Steps []Step   `json:"steps"`
	// Result is what the person will have, and agrees to.
	Result []ResultLine `json:"result"`
	// Who says who must act outside ritueel.
	Who string `json:"who"`
	// Built says whether this version can do the whole list, and Why in one or two sentences why not.
	Built bool   `json:"built"`
	Why   string `json:"why,omitempty"`
}

// PlanOf returns the plan of the answers, for what is built and for what is not. An answer that cannot be gives a [*Refusal]. Where the engine can
// do the work, the steps are those of [Expect].
func PlanOf(a Answers) (Plan, error) {
	goal, ok := GoalOf(a.Goal)
	if !ok {
		return Plan{}, &Refusal{Msg: "There is no such goal."}
	}
	steps, err := Expect(a)
	var notYet *NotBuilt
	if err != nil && !errors.As(err, &notYet) {
		return Plan{}, err
	}
	a, _, err = read(goal, a)
	if err != nil {
		return Plan{}, err
	}
	if err := a.name(); err != nil {
		return Plan{}, err
	}
	// a list that does a part of the goal only is not the plan of the goal
	if w, ok := workingOf(a.Goal, a.Key); ok && w.part && notYet == nil && (w.whole == nil || !w.whole(a)) {
		notYet = &NotBuilt{Goal: a.Goal, Key: a.Key, Msg: w.limit}
	}
	p := Plan{Names: a.Names, Built: notYet == nil}
	if notYet != nil {
		p.Why = notYet.Msg
		l := &list{a: a}
		l.screen()
		setGroups(l.steps)
		steps = l.steps
	}
	for i := range steps {
		steps[i].Touch = touches(a, steps[i])
	}
	p.Steps, p.Ready, p.Result, p.Who = steps, ready(a, steps), result(a, steps), who(a)
	return p, nil
}

// touches are the cards that wait for a touch in the step.
func touches(a Answers, s Step) []string {
	if s.At != AtCard {
		return nil
	}
	var in, oneOf []string
	for _, c := range s.Cards {
		switch c.Presence {
		case PresenceIn:
			in = append(in, c.Name)
		case PresenceOneOf:
			oneOf = append(oneOf, c.Name)
		}
	}
	switch s.Kind {
	case KindMakeMainKeys, KindMakeStandby, KindMakeCompanyKeys, KindMakeDailyKeys, KindMakeEncryptionKey, KindSignWithOld,
		KindBindSigningKey, KindEndRootKey, KindMakeRootKey, KindEndSigningKey, KindEndOldKey:
		return in
	case KindRevokeDailyCard:
		return in
	case KindMakeSigningKey:
		return in
	case KindRenew, KindSignIntermediate:
		// one card of the two signs, and the plan of the run names it
		return append(in, oneOf...)
	}
	return nil
}

// The PINs. A screen names the PIN and the card, because a YubiKey has a PIN of its own for websites too. A root card has one PIN to type, also
// when it holds a main GPG key beside a certificate root.
const (
	rootPIN  = "the PIN of %, 6 to 8 characters"
	gpgPIN   = "the GPG PIN of %, 6 to 127 characters, letters allowed"
	notWeb   = "Do not type the PIN that you use for websites."
	newCard  = "an empty card for %"
	cardName = "%"
)

// ready lists what a person needs, read from the steps.
func ready(a Answers, steps []Step) []string {
	n := a.Names
	isNew := func(c string) bool {
		if c == n.NewRoot || slices.Contains(n.NewDaily, c) || slices.Contains(n.NewPair, c) {
			return true
		}
		if len(n.Signing) == 2 && c == n.Signing[1] {
			return true
		}
		// the cards of a first key or of a first root are new
		makes := a.Goal == GoalMakeGPG || a.Goal == GoalMakeRoot || a.Goal == GoalMakeSoftware || a.Goal == GoalPractise
		return makes && (slices.Contains(n.Root, c) && a.Key != KeyRoot || slices.Contains(n.Daily, c) || slices.Contains(n.Signing, c))
	}
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	var used []string
	has := func(kinds ...Kind) bool {
		return slices.ContainsFunc(steps, func(s Step) bool { return slices.Contains(kinds, s.Kind) })
	}
	for _, s := range steps {
		if s.Kind == KindAdoptRootCard || s.Kind == KindSetUpDailyCard || s.At == AtCard {
			for _, c := range s.Cards {
				if c.Presence != PresenceOut && !slices.Contains(used, c.Name) {
					used = append(used, c.Name)
				}
			}
		}
	}
	asksPIN := false
	for _, c := range used {
		if isNew(c) {
			add(strings.ReplaceAll(newCard, cardName, c))
			continue
		}
		pin := rootPIN
		if slices.Contains(n.Daily, c) {
			pin = gpgPIN
		}
		add(c + " and " + strings.ReplaceAll(pin, cardName, c))
		asksPIN = true
	}
	if asksPIN {
		add(notWeb)
	}
	if has(KindExportOldKey, KindAdoptOldKey) {
		add("your old key and its passphrase")
	}
	if has(KindStartBundle, KindNameProject, KindAdoptRootCard, KindSetUpDailyCard, KindMakeFileKey, KindSignIntermediate, KindRenew) {
		add("your passphrase, and paper and a pen")
	}
	if has(KindCheckCloud) || a.Place == PlaceCloud {
		add("the sign-in to your cloud account")
	}
	if has(KindKeepRevocationFiles, KindSaveKeyFile, KindFetchRevocationFile) {
		add("two places for files, for example two USB sticks")
	}
	if has(KindGetRequest) {
		add("the service, and the files of its request")
	}
	if a.Goal == GoalRenew && a.Key == KeyGPG && a.Place == PlaceFile {
		add("the folder with your key file, and its passphrase")
	}
	if len(out) == 0 {
		add("nothing but this computer")
	}
	return out
}

// who says who must act outside ritueel.
func who(a Answers) string {
	if a.Test || a.Goal == GoalPractise {
		return "Nobody."
	}
	root := a.Key == KeyRoot
	switch a.Goal {
	case GoalMakeGPG:
		return "Others get and trust your public key. Your login key goes onto each server."
	case GoalMakeSoftware:
		return "Whoever checks your releases gets and trusts your public key. Your release workflow gets the signing key."
	case GoalMakeRoot:
		return "Every machine that must trust your root needs the root certificate."
	case GoalAddCard:
		return "Others fetch your public key again. The new login key goes onto each server."
	case GoalSignIntermediate:
		return "Nobody else, when the service sends its certificate along with each connection."
	case GoalRenew:
		if root {
			return "Every machine needs the new root certificate file before the old file ends, not at once."
		}
		return "Others fetch your public key again."
	case GoalReplace:
		if root {
			return "Every machine needs your new root certificate before the old root ends."
		}
		return "Everybody who trusts your old main key gets your new public key and trusts it."
	case GoalEnd:
		return "Nobody, when everybody has your new key."
	case GoalPublish:
		return "Others fetch your public key."
	}
	if a.Key == KeySoftware {
		return "Whoever checks your releases fetches your public key again. Tell them which releases you signed again."
	}
	if root {
		return "Every machine needs the new root certificate file."
	}
	return "Others fetch your public key again."
}
