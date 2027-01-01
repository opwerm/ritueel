package ceremony

import (
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/wanted"
)

// changeAdopt is the change of the first apply of a personal bundle: the OpenPGP key that the person already
// has is taken into the bundle as it is (record 0008, rule 5). Its object is the name of the wanted root file,
// a slash and the label of the key.
const changeAdopt = "adopt"

// The reasons that an adoption gives in leaves_out for what it does not build. An adoption is planned and
// applied alone (record 0007, rule 9), and what a personal bundle wants beyond the adopted key is made by a
// later run of apply in the bundle.
const (
	leftOutDelegation = "the subkeys of a card are made by a later run of apply in this bundle; an adoption runs alone (record 0007, rule 9)"
	leftOutEncryption = "an encryption subkey is made by a later run of apply in this bundle; an adoption runs alone (record 0007, rule 9)"
)

// personalFiles are the files of a personal bundle that Find keeps beyond the settings and the root files: the
// delegations, whose names the plan leaves out, the cards, which the delegations name, and the further user IDs when
// the file exists.
type personalFiles struct {
	delegations []*wanted.Delegation
	cards       []*wanted.Card
	userIDs     *wanted.UserIDs
	// dayErr is the fault of the day on which the key expires, when the files hold no other. Find refuses it unless the bundle holds its adoption.
	dayErr error
}

// findAdoption is the whole of Find for a personal bundle whose wanted files passed their checks and that is in
// the first state (the caller judged both): one change, adopt, of the one key of the root file, and a plan that
// applies nothing else. The delegations, the encryption subkey and the requests go to leaves_out, each with its
// reason, in this order: the delegations by their names, the encryption of the root, the requests by their names.
// The wanted files that the plan uses are ritueel.yaml, the root file and, when it exists, want/openpgp.yaml;
// the delegation files and the card files are not used by an adoption, and are left out by name only.
func findAdoption(settings *wanted.Settings, rf rootFiles, pf personalFiles, st *history.State, requests []string) (*Found, error) {
	if len(rf.roots) != 1 || !rf.roots[0].Valid() || rf.roots[0].Kind != wanted.RootOpenPGP {
		return nil, errors.New("a personal bundle has one OpenPGP root file, and the wanted files do not hold it, so no plan is made")
	}
	root := rf.roots[0]
	keys := root.Keys()
	if i := slices.IndexFunc(keys, func(k wanted.Key) bool { return k.Role == wanted.RolePublished }); i >= 0 && len(adoptedKeys(root)) == 0 {
		return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(
			"key %s is to replace the key %s, and this bundle holds no main key: list your own key %s with role: adopted and its fingerprint, alone, or, if you have no key yet, write replaces: %s at the key %s",
			keys[i].Label, keys[i].Replaces, keys[i].Replaces, wanted.ReplacesNone, keys[i].Label)})
	}
	if len(keys) != 1 || keys[0].Role != wanted.RoleAdopted || keys[0].Fingerprint == "" {
		return nil, fmt.Errorf("%w: the root file %s must list one adopted key with its fingerprint, and nothing else is built", ErrNotBuilt, root.File.Path)
	}
	found := &Found{
		Settings: settings,
		State:    st,
		Root:     root,
		Applies:  []Change{{Change: changeAdopt, Object: root.Name + "/" + keys[0].Label}},
		Wanted:   personalWanted(settings, root, pf),
	}
	found.LeavesOut = personalLeavesOut(pf, root, requests, leftOutDelegation, leftOutEncryption, leftOutReason)
	return found, nil
}

// personalWanted are the wanted files that the plan of a personal bundle uses, in path order: ritueel.yaml, the root file and, when it exists,
// want/openpgp.yaml. The delegation files and the card files are not used, and are left out by name only.
func personalWanted(settings *wanted.Settings, root *wanted.Root, pf personalFiles) []wanted.File {
	out := []wanted.File{settings.File, root.File}
	if pf.userIDs != nil {
		out = append(out, pf.userIDs.File)
	}
	slices.SortFunc(out, func(a, b wanted.File) int {
		switch {
		case a.Path < b.Path:
			return -1
		case a.Path > b.Path:
			return 1
		}
		return 0
	})
	return out
}

// personalLeavesOut are the things that a plan of a personal bundle leaves out, each with the reason of its kind, in this order: the delegations by their
// names, the encryption of the root, the requests by their names. The reasons are those of the plan: an adoption and a change of user IDs run alone.
func personalLeavesOut(pf personalFiles, root *wanted.Root, requests []string, delegation, encryption, request string) []LeftOut {
	names := make([]string, 0, len(pf.delegations))
	for _, d := range pf.delegations {
		names = append(names, d.Name)
	}
	slices.Sort(names)
	var out []LeftOut
	for _, n := range names {
		out = append(out, LeftOut{Object: leftOutDelegationPrefix + n, Reason: delegation})
	}
	if on, _ := root.Encryption(); on {
		out = append(out, LeftOut{Object: root.Name + "/" + leftOutEncryptionWord, Reason: encryption})
	}
	for _, name := range requests {
		out = append(out, LeftOut{Object: "requests/" + name, Reason: request})
	}
	return out
}

// The shapes of the objects that an adoption leaves out.
const (
	leftOutDelegationPrefix = "delegations/"
	leftOutEncryptionWord   = "encryption"
)

// Adopts reports whether the plan that this Found makes is the adoption of a key: its one change is adopt.
// The command reads it to ask for the exported key file, and to refuse to run what is not built.
func (f *Found) Adopts() bool {
	return f != nil && len(f.Applies) == 1 && f.Applies[0].Change == changeAdopt
}
