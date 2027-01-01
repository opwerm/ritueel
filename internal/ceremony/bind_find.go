package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find for a personal bundle that holds its completed adoption: what the wanted files ask for that no ceremony did yet. One
// operation is built, the addition of subkeys that were made elsewhere (record 0008, rules 7 and 9). A new primary that the old one vouches for is
// the next one: it gets a change word, a member of the plan and a [changeOp] of its own, and this file says which of the two a bundle asks for.

// changeBind is the change of a ceremony that binds a subkey under the adopted key. Its object is delegations/<name>, the wanted delegation file that
// asks for the subkey.
const changeBind = files.ChangeBindSubkey

// ReasonRequestRefused is a request that the checks of the hand-off contract refuse, or that is not whole. The code of the contract follows it in the
// reasons when a check gave one.
const ReasonRequestRefused = "request-refused"

// ReasonTestMarkChanged is a root file of a personal bundle whose test mark is not the one of the adopted key (record 0005, rule 26).
const ReasonTestMarkChanged = "test-mark-changed"

// testMarkPhrase says whether something is a test key.
func testMarkPhrase(test bool) string {
	if test {
		return "is a test key (test: true)"
	}
	return "is not a test key"
}

// bindLeftBoundOld is the reason of version 0.1.0 for [bindLeftBound]: a plan that it wrote is still read.
const bindLeftBoundOld = "an earlier ceremony bound the subkey of this delegation; its renewal and its replacement are built by a later version of ritueel"

// leftBound reports whether a plan leaves a delegation out because an earlier ceremony bound its subkey.
func leftBound(reason string) bool { return reason == bindLeftBound || reason == bindLeftBoundOld }

// The reasons that a plan that binds subkeys gives in leaves_out. A delegation has the first four, the key bindLeftKey or bindLeftEnd, and a request the
// last two. A delegation and the encryption key that wait for a main key that is not born have the reason of [comingKey].
const (
	bindLeftNoRequest    = "no request with the name of this delegation stands in requests/, so there is no subkey to bind"
	bindLeftBound        = "an earlier ceremony bound the subkey of this delegation; under a published key, ritueel apply renews it when that is due; its replacement is built by a later version of ritueel"
	bindLeftLost         = "the subkey of this delegation was revoked with its card, and nothing more is made for it: take this delegation out, and write one with a new name for the new card"
	bindLeftCard         = "one ceremony makes the keys of one card: run apply again after it"
	bindLeftEncryption   = "an encryption subkey is built by a later version of ritueel"
	bindLeftKey          = "a change of the user IDs, of the end or of the revocation reasons of the key is built by a later version of ritueel"
	bindLeftEnd          = "the key ends after valid_until of the root file, and an earlier end is built by a later version of ritueel; write the day that the key ends into the root file"
	bindLeftNoDelegation = "no wanted delegation has the name of this request"
	bindLeftAnswered     = "an earlier ceremony bound the subkey of the delegation of this name"
)

// leftOutKeyWord is the object, after the name of the root and a slash, of a change of the key itself that is left out.
const leftOutKeyWord = "key"

// findChange is Find for a personal bundle that holds its adoption and whose files of the key agree with its records (key is that state). A delegation
// is applied when no completed ceremony bound its subkey and a folder of its own name stands under requests/: the name of the request is the name of the
// delegation, and nothing else joins the two. Its files are read here, once, and judged when the plan is made. A delegation with the member touch and no
// such folder is applied too: a card makes its key in the ceremony ([findBirth]), and all such keys are on one card, the first by name. What is for a published main
// key that is wanted and not born waits for it ([comingKeyOf]). Everything else that is wanted is left out
// with a reason, in this order: delegations, the encryption of the root, the key itself, requests. When nothing can be bound and the wanted files ask for
// something that is not built, that is [ErrNotBuilt] and not an empty result.
func findChange(fsys fsx.FS, settings *wanted.Settings, rf rootFiles, pf personalFiles, facts *personalstate.Facts, chain []history.CeremonyInfo, key *personalstate.State, requests []string, now func() time.Time) (*Found, error) {
	// a key for software has no person: it has the one user ID of a release key, which [checkSoftwareKey] held to the wanted files before
	software := SoftwareKey(key)
	if len(rf.roots) != 1 || !rf.roots[0].Valid() || rf.roots[0].Kind != wanted.RootOpenPGP || (settings.Person == nil) != software {
		return nil, errors.New("a personal bundle has one OpenPGP root file, and the wanted files do not hold it, so no plan is made")
	}
	// With a published key on a card that key is the active one (record 0008, rule 21), and nothing is bound under the adopted key in its place.
	published := key.Published()
	// A published key that is revoked has no standby to take over: nothing is planned, so that nothing is asked of the person in vain.
	if published != nil && published.Revoked {
		return nil, refused(ReasonKeyRevoked, "the published key %s is revoked, and no standby can take over: no subkey is bound, no encryption key is made and no card is written, and no new standby is made, since only a live published key can certify one", published.Label)
	}
	root := rf.roots[0]
	keys := adoptedKeys(root)
	publishedCard := ""
	if published != nil {
		var err error
		if publishedCard, err = checkPublishedRoot(root, pf.cards, key); err != nil {
			return nil, err
		}
	} else if len(keys) != 1 || keys[0].Label != key.Label || keys[0].Fingerprint != key.Fingerprint {
		return nil, fmt.Errorf("%w: the root file %s must list the key that the bundle adopted, with its label and its fingerprint, and no other key; nothing was written", ErrNotBuilt, jsonset.EscapeExact(root.File.Path))
	}
	if root.Test != key.Test {
		whose := "adopted"
		if key.NoEarlierKey {
			whose = "published"
		}
		return nil, refused(ReasonTestMarkChanged, "the root file %s %s, and the %s key %s: the test mark is set when a key is made and never changes; write the root file as it was", jsonset.EscapeExact(root.File.Path), testMarkPhrase(root.Test), whose, testMarkPhrase(key.Test))
	}
	// The user IDs that the wanted files give the key carry the same mark as the key.
	var userIDs []string
	if !software {
		userIDs = append(userIDs, personText(*settings.Person))
	}
	if pf.userIDs != nil {
		for _, u := range pf.userIDs.Entries() {
			if !u.Retire {
				userIDs = append(userIDs, openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text())
			}
		}
	}
	for _, id := range userIDs {
		if err := refuseTestMarkUserID(key.Test, id); err != nil {
			return nil, err
		}
	}
	found := &Found{Settings: settings, Root: root, Facts: facts, Key: key, publishedCard: publishedCard, now: now}
	// dayCard refuses, under the published key, a card that it must not write as a day-to-day card
	dayCard := func(what string, card *wanted.Card) error {
		if key.LostCard(card.SerialKey()) {
			return refused(ReasonLostCard, "%s names the card %s, whose subkeys were revoked, and ritueel writes nothing more to it: make a new card file for a new card, and name new delegations for it; or take %s out", what, jsonset.EscapeExact(card.Name), what)
		}
		if published == nil {
			return nil
		}
		return refuseDayCard(what, card, root, pf.cards, facts, key)
	}
	names := make(map[string]bool, len(pf.delegations))
	delegations := slices.Clone(pf.delegations)
	slices.SortFunc(delegations, func(a, b *wanted.Delegation) int { return strings.Compare(a.Name, b.Name) })
	leave := func(object, reason string) {
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: object, Reason: reason})
	}
	isBound := func(name string) bool { return slices.Contains(facts.Bound, leftOutDelegationPrefix+name) }
	// bound are the public keys of the certificate and of the closed trust sets, read when the first birth asks for them.
	var bound map[string]bool
	coming, err := comingKeyOf(fsys, root, pf, facts, key, requests)
	if err != nil {
		return nil, err
	}
	// birthCard is the first card by name on which a key is to be made now: one ceremony makes the keys of one card
	birthCard := ""
	for _, d := range delegations {
		if d.Touch == "" || isBound(d.Name) || slices.Contains(requests, d.Name) {
			continue
		}
		card, err := cardOf(pf.cards, d)
		if err != nil {
			return nil, err
		}
		if !coming.waits(card) && (birthCard == "" || card.Name < birthCard) {
			birthCard = card.Name
		}
	}
	var cloud []*wanted.Delegation // the signing keys in the cloud key service, by name
	for _, d := range delegations {
		names[d.Name] = true
		object := leftOutDelegationPrefix + d.Name
		switch {
		case d.Cloud != nil:
			cloud = append(cloud, d)
		case isBound(d.Name):
			if published != nil {
				card, err := cardOf(pf.cards, d)
				if err != nil {
					return nil, err
				}
				if err := refuseBoundName(object, card, key); err != nil {
					return nil, err
				}
				if key.LostCard(card.SerialKey()) {
					leave(object, bindLeftLost)
					continue
				}
			}
			leave(object, bindLeftBound)
		case !slices.Contains(requests, d.Name) && d.Touch == "":
			leave(object, bindLeftNoRequest)
			if d.Card != "" && birthSlots[d.Capability] != "" {
				found.NoKey = append(found.NoKey, noKeyWords(settings, d))
			}
		case !slices.Contains(requests, d.Name):
			card, err := cardOf(pf.cards, d)
			if err != nil {
				return nil, err
			}
			if coming.waits(card) {
				leave(object, coming.reason())
				continue
			}
			if err := dayCard("the delegation "+jsonset.EscapeExact(d.Name), card); err != nil {
				return nil, err
			}
			if card.Name != birthCard {
				leave(object, bindLeftCard)
				continue
			}
			if bound == nil {
				if bound, err = boundOf(fsys, key); err != nil {
					return nil, err
				}
			}
			birth, err := findBirth(fsys, card, facts, chain, bound, d)
			if err != nil {
				return nil, err
			}
			if err := refuseKeyOfRequest(fsys, requests, d, birth); err != nil {
				return nil, err
			}
			found.Applies = append(found.Applies, Change{Change: changeBind, Object: object})
			found.binds = append(found.binds, bindWanted{delegation: d, card: card, birth: birth})
		default:
			card, err := cardOf(pf.cards, d)
			if err != nil {
				return nil, err
			}
			if err := dayCard("the delegation "+jsonset.EscapeExact(d.Name), card); err != nil {
				return nil, err
			}
			req, err := loadBindRequest(fsys, d.Name)
			if err != nil {
				return nil, err
			}
			found.Applies = append(found.Applies, Change{Change: changeBind, Object: object})
			found.binds = append(found.binds, bindWanted{delegation: d, card: card, request: req})
		}
	}
	if err := findCloudKeys(fsys, found, cloud, isBound, requests); err != nil {
		return nil, err
	}
	// encryption is the encryption key that is to be made; it stays left out unless nothing else is due
	var encryption *dueEncryption
	// loads are the cards that wait for the encryption key, asked only when none is to be made
	var loads []dueLoad
	switch on, _ := root.Encryption(); {
	case !on:
	case !planEncryptionKeys:
		leave(root.Name+"/"+leftOutEncryptionWord, bindLeftEncryption)
	default:
		current := facts.Encryption.Current
		var err error
		if published == nil {
			encryption, err = encryptionDue(root, facts.Encryption)
			// the backup of a stopped make is of the adopted key, and no other key finishes it (record 0008, rule 28)
			if encryption != nil && encryption.finishes == nil && coming != nil {
				encryption = nil
				leave(root.Name+"/"+leftOutEncryptionWord, coming.reason())
			}
			if err == nil && encryption == nil {
				coming.noteGeneration(found, root, current)
			}
		} else {
			mine := key.EncryptionOf(published)
			current = mine.Current
			var live bool
			if live, err = encryptionLive(key, now); err == nil {
				encryption, err = encryptionDueUnder(root, facts.Encryption, mine, live)
			}
			// a new encryption key is for the coming pair too, but a stopped make is finished under the key that it was made for
			if err == nil && encryption != nil && encryption.finishes == nil && coming != nil {
				encryption = nil
				leave(root.Name+"/"+leftOutEncryptionWord, coming.reason())
			}
			if err == nil && encryption == nil && live {
				coming.noteGeneration(found, root, current)
			}
		}
		ended := false
		if err != nil {
			// an encryption key that has ended is renewed, not replaced
			if published == nil || !encryptionEnded(key, now) {
				return nil, err
			}
			ended, encryption = true, nil
		}
		if ended {
			// no card is loaded with a key that has ended
		} else if encryption != nil {
			leave(root.Name+"/"+leftOutEncryptionWord, encryptionLater)
		} else if loads, err = dueLoads(usableCards(pf.cards, key), facts, key.Test, current); err != nil {
			return nil, err
		}
		loads = coming.loadNow(found, loads)
	}
	var keyLeft string
	if published == nil {
		found.keyDiffers, found.wantedEnd = wantedKeyDiffers(settings, root, pf.userIDs, key), keys[0].ValidUntil.Time()
		keyLeft = keyLeftReason(found.keyDiffers, found.wantedEnd, key.End)
	} else {
		// the adopted key is compared with its own certificate, and the published key with its entry of the root file. Once a new pair is wanted or born,
		// the root file lists no adopted key
		if a := key.AdoptedState(); !key.NoEarlierKey && len(keys) > 0 {
			keyLeft = keyLeftReason(wantedKeyDiffers(settings, root, pf.userIDs, a), keys[0].ValidUntil.Time(), a.End)
		}
		var differs bool
		if !software {
			var err error
			if differs, err = bornKeysDiffer(settings, root, pf.userIDs, key.MainKeys); err != nil {
				return nil, err
			}
		}
		if differs {
			keyLeft = bindLeftKey
		}
	}
	if keyLeft != "" {
		leave(root.Name+"/"+leftOutKeyWord, keyLeft)
	}
	for _, name := range requests {
		switch {
		case !names[name]:
			leave("requests/"+name, bindLeftNoDelegation)
		case isBound(name):
			leave("requests/"+name, bindLeftAnswered)
		}
	}
	if len(found.Applies) == 0 && keyLeft == bindLeftKey && encryption == nil && len(loads) == 0 {
		whose := "the adopted key has"
		if published != nil {
			whose = "a main key of the bundle has"
		}
		err := fmt.Errorf("%w: the wanted files ask for other user IDs, a later end or other revocation reasons than %s; a change of the key itself is not built yet; nothing was written", ErrNotBuilt, whose)
		if published != nil {
			return nil, err
		}
		found.notBuilt = err // a due renewal goes first, and gives the adopted key the later end when it needs one
		return found, nil
	}
	found.Wanted = personalWanted(settings, root, pf)
	for _, b := range found.binds {
		wants := []wanted.File{b.delegation.File}
		if b.card != nil {
			wants = append(wants, b.card.File)
		}
		for _, w := range wants {
			// two delegations may name one card, one for each capability, and a signing key in the cloud key service stands in ritueel.yaml
			if !slices.ContainsFunc(found.Wanted, func(f wanted.File) bool { return f.Path == w.Path }) {
				found.Wanted = append(found.Wanted, w)
			}
		}
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	if planCardSetups {
		usable, err := coming.setUpNow(found, usableCards(pf.cards, key), facts, key.Test)
		if err != nil {
			return nil, err
		}
		if err := planSetup(found, usable, facts, key.Test); err != nil {
			return nil, err
		}
	}
	if published != nil && found.setup != nil {
		if err := dayCardOfPlan(found.setup.Card, pf.cards, dayCard); err != nil {
			return nil, err
		}
		found.setup.Published, found.setup.PublishedCard = published.Label, publishedCard
	}
	if encryption != nil && !found.SetsUp() && len(found.Applies) == 0 {
		if err := planMakeEncryption(found, encryption); err != nil {
			return nil, err
		}
	}
	if len(loads) > 0 && !found.SetsUp() && len(found.Applies) == 0 {
		if err := planLoad(found, loads); err != nil {
			return nil, err
		}
		if err := dayCard("the load of the encryption key", found.load.card); err != nil {
			return nil, err
		}
	}
	return found, nil
}

// usableCards are the card files that a set-up or a load may be planned on: without the old cards (record 0008, rule 26)
// and without the cards whose subkeys were revoked.
func usableCards(cards []*wanted.Card, key *personalstate.State) []*wanted.Card {
	if key.Published() == nil {
		return cards
	}
	return slices.DeleteFunc(slices.Clone(cards), func(c *wanted.Card) bool { return key.OldCard(c.Serial) || key.LostCard(c.Serial) })
}

// dayCardOfPlan judges the card with the name, which a plan writes, with dayCard.
func dayCardOfPlan(name string, cards []*wanted.Card, dayCard func(string, *wanted.Card) error) error {
	i := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.Name == name })
	if i < 0 {
		return fmt.Errorf("the card file of %s was not read, so no plan is made; nothing was written", jsonset.EscapeExact(name))
	}
	return dayCard("the set-up of a card", cards[i])
}

// bindWanted is one subkey that is to be bound: the wanted delegation, the wanted file of the card that it names, and either the files of its request, as
// they were read, or the birth of its key. A signing key in the cloud key service has no card, and with no request it is made in the ceremony.
type bindWanted struct {
	delegation *wanted.Delegation
	card       *wanted.Card
	request    *handoff.Request
	birth      *cardBirth
	// notOurs is the refusal of a finished request for a key in the cloud key service that no closed ceremony of this history made for this entry as it is
	// now ([judgeOrigin]). The plan is refused with it. A command that only looks at the bundle goes on.
	notOurs error
	// madeBy is the name of that ceremony, "" when there is none.
	madeBy string
}

// makesKey reports whether the key is made in the ceremony: by the card, or in the cloud key service.
func (b bindWanted) makesKey() bool { return b.birth != nil || b.makesCloudKey() }

// noKeyWords says why no key is made for a delegation that names a card and has neither a request nor the member touch, and what to do: a card makes
// the key only for a delegation with touch ([findBirth]), and a key made elsewhere comes as a request.
func noKeyWords(settings *wanted.Settings, d *wanted.Delegation) string {
	name, card := jsonset.EscapeExact(d.Name), jsonset.EscapeExact(d.Card)
	path := jsonset.EscapeExact(d.File.Path)
	words := "no key will be made on the card " + card + " for " + path + ": this file has no touch line. For the card to make the key, add the line \"touch: on\" (or off, or cached) to this file"
	if !slices.Contains(settings.Policy.Stores, "openpgp-card") {
		words += ", add openpgp-card to policy.stores in " + wanted.SettingsPath
	}
	return words + ", and run apply again. For a key that is made elsewhere, put its request in requests/" + name + "/ instead"
}

// cardOf is the card that a delegation of a personal bundle names. [wanted.CheckPersonal] refused a delegation whose card has no file, so a card that is
// not found here is a fault of the program, and nothing is bound without it: the evidence of a request is held to its serial number, and a key is made on
// no other card.
func cardOf(cards []*wanted.Card, d *wanted.Delegation) (*wanted.Card, error) {
	for _, c := range cards {
		if c.Valid() && c.Name == d.Card && c.SerialKey() != "" {
			return c, nil
		}
	}
	return nil, fmt.Errorf("the card of the delegation %s was not read, so its subkey is not bound; nothing was written", jsonset.EscapeExact(d.Name))
}

// Adopted reports whether the bundle is a personal one that holds its key: its completed adoption, or the birth of the first main keys of a person
// who had none before. What Find found is then a change of that key, or nothing.
func (f *Found) Adopted() bool { return f != nil && f.Key != nil }

// NoEarlierKey reports whether the bundle is of a person who had no key before (record 0027). The history says it once the bundle holds a key, and
// until then the root file does.
func (f *Found) NoEarlierKey() bool {
	switch {
	case f == nil:
		return false
	case f.Key != nil:
		return f.Key.NoEarlierKey
	}
	return f.Root != nil && noEarlierKey(f.Root)
}

// Binds reports whether the plan that this Found makes binds subkeys under the adopted key.
func (f *Found) Binds() bool {
	return f != nil && len(f.Applies) > 0 && f.Applies[0].Change == changeBind
}

// loadBindRequest reads the files of the request with the name of a delegation. A folder that holds no proof file is a request that is not whole; a
// file that cannot be read is a failure of the run.
func loadBindRequest(fsys fsx.FS, name string) (*handoff.Request, error) {
	req, err := handoff.LoadRequest(fsys, "requests/"+name, name)
	if err != nil {
		return nil, bindRequestError(name, err)
	}
	return req, nil
}

// bindRequestError is the refusal, or the failure, for a request of the name that did not load.
func bindRequestError(name string, err error) error {
	if errors.Is(err, handoff.ErrNoProof) {
		return refused(ReasonRequestRefused, "the request requests/%s is not whole: it holds no file %s.%s", jsonset.EscapeExact(name), jsonset.EscapeExact(name), handoff.FileProof)
	}
	return fmt.Errorf("the request requests/%s could not be read, and nothing was written: %w", jsonset.EscapeExact(name), err)
}

// keyLeftReason is the reason with which a change of the key itself is left out: differs is what [wantedKeyDiffers] says, wantedEnd the valid_until of the
// root file and end the end of the key. It is "" when the key is as it is wanted. A key that ends later than wanted is a case of its own, since a ceremony
// that extends the key leaves it so: nothing is asked for that a later version must do first.
func keyLeftReason(differs bool, wantedEnd, end time.Time) string {
	switch {
	case differs || wantedEnd.After(end):
		return bindLeftKey
	case wantedEnd.Before(end):
		return bindLeftEnd
	}
	return ""
}

// wantedKeyDiffers says whether the wanted files ask for another state of the key itself than its certificate shows, its end apart: the primary user ID, a
// user ID to have or to retire, an end for a key that has none, or a reason for which a revocation is kept. A user ID of the key that no wanted file names
// is no difference, as for an adoption.
func wantedKeyDiffers(s *wanted.Settings, root *wanted.Root, users *wanted.UserIDs, key *personalstate.State) bool {
	if personText(*s.Person) != key.PrimaryUserID || !key.HasEnd {
		return true
	}
	if users != nil {
		for _, u := range users.Entries() {
			live := slices.Contains(key.UserIDs, openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text())
			if live == u.Retire {
				return true
			}
		}
	}
	for _, r := range reasonWords(root.RevocationReasons()) {
		if _, have := key.Revocations[r]; !have {
			return true
		}
	}
	return false
}
