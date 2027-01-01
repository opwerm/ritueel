package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is what a closed birth of main keys means for the next plan of one: the keys to delete first and the
// folders that must be free.

// planHalfBorn adds to each key of the plan the delete of the key that a closed birth may have left in its slot. A
// key on a card that the plan does not use is listed as left behind, so that a lost card does not stop every birth.
// Another slot of a card that the plan uses is a refusal: no step of the plan could empty it.
func planHalfBorn(facts *personalstate.Facts, b *files.MainKeyBirthPlan) error {
	for _, h := range facts.HalfBorn {
		if c := b.Certifier; c != nil && c.Serial == h.Serial {
			// the card of the certifier signs and changes nothing, so no step of the plan could delete the key
			return refused(ReasonBirthStopped, "the closed birth history/%s may have left a key on the card %s of the published key, serial %s, slot %s, and no step of this birth changes that card: %s planned",
				jsonset.EscapeExact(h.Ceremony), jsonset.EscapeExact(c.Card), jsonset.EscapeExact(h.Serial), jsonset.EscapeExact(h.Slot), noNewKeys(b))
		}
		i := slices.IndexFunc(b.Keys, func(k files.MainKeyPlan) bool { return k.Serial == h.Serial && k.Slot == h.Slot })
		if i < 0 {
			if slices.ContainsFunc(b.Keys, func(k files.MainKeyPlan) bool { return k.Serial == h.Serial }) {
				return refused(ReasonBirthStopped, "the closed birth history/%s may have left a key on the card %s, serial %s, slot %s, and the root file asks for no new key there: "+
					"name the same root cards in the root file, so that the next birth deletes that key first",
					jsonset.EscapeExact(h.Ceremony), jsonset.EscapeExact(h.Card), jsonset.EscapeExact(h.Serial), jsonset.EscapeExact(h.Slot))
			}
			b.LeftBehind = append(b.LeftBehind, files.LeftBehindKey{Ceremony: h.Ceremony, Label: h.Label, Card: h.Card,
				Serial: h.Serial, Slot: h.Slot, PublicKeySHA256: h.PublicKeySHA256})
			continue
		}
		b.Keys[i].HalfBorn = &files.HalfBornKey{Ceremony: h.Ceremony, Label: h.Label, PublicKeySHA256: h.PublicKeySHA256}
		b.Keys[i].CardSteps = files.StepsOfMainKey(true)
	}
	return nil
}

// noNewKeys says which birth a refusal stops.
func noNewKeys(b *files.MainKeyBirthPlan) string {
	if b.NewPair() {
		return "no new pair of main keys is"
	}
	return "no new standby is"
}

// checkBirthFolders is [checkLabelFolders] for the labels of a birth of main keys.
func checkBirthFolders(fsys fsx.FS, facts *personalstate.Facts, b *files.MainKeyBirthPlan) error {
	return checkLabelFolders(fsys, facts, keyLabels(b))
}

// keyLabels are the labels of the new keys of a birth of main keys.
func keyLabels(b *files.MainKeyBirthPlan) []string {
	labels := make([]string, len(b.Keys))
	for i, k := range b.Keys {
		labels[i] = k.Label
	}
	return labels
}

// checkLabelFolders refuses a plan of a birth whose folders hold a file: roots/<label>/ of each new key, and a folder
// of the number of the new trust set. A birth replaces nothing.
func checkLabelFolders(fsys fsx.FS, facts *personalstate.Facts, labels []string) error {
	var taken []string
	for _, l := range labels {
		held, err := holdsFile("roots/"+l, fsys)
		if err != nil {
			return err
		}
		if held {
			taken = append(taken, l)
		}
	}
	if len(taken) > 0 {
		list := strings.Join(taken, " and ")
		if slices.ContainsFunc(taken, func(l string) bool { return slices.Contains(facts.ClosedLabels, l) }) {
			return refused(ReasonBirthStopped, "roots/ holds files of a stopped birth under the label %s, and nothing there is ever replaced: "+
				"give %s in the root file, then run apply again", list, newKeys(len(labels)))
		}
		return refused(ReasonSetStands, "roots/ holds files under the label %s, and a birth replaces nothing: look at them with ritueel check history", list)
	}
	ents, err := fsx.ReadDir(fsys, trustDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", trustDir, err)
	}
	prefix := fmt.Sprintf("%d-", facts.NextSequence())
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		dir := trustDir + "/" + e.Name()
		held, err := holdsFile(dir, fsys)
		if err != nil {
			return err
		}
		if held {
			return refused(ReasonSetStands, "%s/ holds files already, and the birth writes the trust set of that number: look at it with ritueel check history",
				jsonset.EscapeExact(dir))
		}
	}
	return nil
}

// holdsFile reports whether a folder of a birth holds a finished file, or something that no run writes.
func holdsFile(dir string, fsys fsx.FS) (bool, error) {
	found, err := filesBelow(fsys, dir, 1)
	if errors.Is(err, errBirthFolder) {
		return true, nil
	}
	return len(found) > 0, err
}
