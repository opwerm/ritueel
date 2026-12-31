package ceremony

import (
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find for a person who had no key before (record 0027), up to the birth of the first two main keys: the root cards are
// adopted, the published key and its standby are born, and everything else waits for them. After the birth the bundle holds its key, and [findChange]
// is asked.

// findFirstBirth is Find for a personal bundle that holds no key and whose root file says replaces: none. facts are those of its history.
func findFirstBirth(in FindInput, settings *wanted.Settings, rf rootFiles, pf personalFiles, st *history.State, facts *personalstate.Facts) (*Found, error) {
	if len(rf.roots) != 1 || !rf.roots[0].Valid() || rf.roots[0].Kind != wanted.RootOpenPGP || settings.Person == nil {
		return nil, errors.New("a personal bundle has one OpenPGP root file, and the wanted files do not hold it, so no plan is made")
	}
	root := rf.roots[0]
	// a card is written only for a key of the bundle, so such a history had one
	if facts.Setups > 0 || facts.LoadCount > 0 || facts.Encryption.Held > 0 {
		return nil, refused(ReasonCeremonyKind, "the root file %s says replaces: %s, and the history holds a ceremony of a key, which this bundle does not hold any more: "+
			"restore the bundle from a copy that holds it", jsonset.EscapeExact(root.File.Path), wanted.ReplacesNone)
	}
	userIDs := []string{personText(*settings.Person)}
	if pf.userIDs != nil {
		for _, u := range pf.userIDs.Entries() {
			if !u.Retire {
				userIDs = append(userIDs, openpgp.NewIdentity{Name: u.Name, Address: u.Address}.Text())
			}
		}
	}
	for _, id := range userIDs {
		if err := refuseTestMarkUserID(root.Test, id); err != nil {
			return nil, err
		}
	}
	requests, err := requestNames(in.FS)
	if err != nil {
		return nil, err
	}
	found := &Found{Settings: settings, State: st, Root: root, Facts: facts, now: in.Now, Wanted: personalWanted(settings, root, pf)}
	if err := leaveForFirstBirth(found, pf, requests); err != nil {
		return nil, err
	}
	if err := planRootCard(found, pf.cards, facts.RootCards); err != nil {
		return nil, err
	}
	if err := planMainKeys(found, in.FS, pf.cards, pf.userIDs, facts.RootCards); err != nil {
		return nil, err
	}
	if err := planAskedRootCard(found, in.FS, pf.cards, facts.RootCards); err != nil {
		return nil, err
	}
	return found, planCardAnswer(found, in.FS, pf.cards, facts)
}

// leaveForFirstBirth leaves out everything that is wanted beside the root cards and the main keys: it is for the published key, which is not born yet.
// The order is that of [findChange].
func leaveForFirstBirth(found *Found, pf personalFiles, requests []string) error {
	root := found.Root
	keys := root.Keys()
	coming := &comingKey{label: keys[slices.IndexFunc(keys, func(k wanted.Key) bool { return k.First })].Label}
	leave := func(object, reason string) {
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: object, Reason: reason})
	}
	delegations := slices.Clone(pf.delegations)
	slices.SortFunc(delegations, func(a, b *wanted.Delegation) int { return strings.Compare(a.Name, b.Name) })
	for _, d := range delegations {
		if slices.Contains(requests, d.Name) || d.Touch != "" {
			leave(leftOutDelegationPrefix+d.Name, coming.reason())
			continue
		}
		leave(leftOutDelegationPrefix+d.Name, bindLeftNoRequest)
		if d.Card != "" && birthSlots[d.Capability] != "" {
			found.NoKey = append(found.NoKey, noKeyWords(found.Settings, d))
		}
	}
	if on, _ := root.Encryption(); on {
		leave(root.Name+"/"+leftOutEncryptionWord, coming.reason())
	}
	for _, name := range requests {
		if !slices.ContainsFunc(delegations, func(d *wanted.Delegation) bool { return d.Name == name }) {
			leave("requests/"+name, bindLeftNoDelegation)
		}
	}
	if !planCardSetups {
		return nil
	}
	_, err := coming.setUpNow(found, pf.cards, found.Facts, root.Test)
	return err
}
