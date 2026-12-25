package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether a root card of a personal bundle is to be adopted: a new random PUK and management key of its PIV
// application, sealed in the bundle and then set on the card. ("Adoption" alone is the adoption of a key.) All of it is behind the switch
// [wanted.CardBornKeys].

// changeAdoptCard is the change of the adoption of a root card. Its object is cards/<name>.
const changeAdoptCard = files.ChangeAdoptCard

// rootCardLeft is the reason with which the plan of an adoption leaves out another root card that is to be adopted.
const rootCardLeft = "one ceremony adopts one root card: run apply again after it"

// AdoptsCard reports whether the plan that this Found makes adopts a root card.
func (f *Found) AdoptsCard() bool { return f != nil && f.rootCard != nil }

// adoptedKeys are the keys of the root file that are not born on root cards: the born ones stand beside the adopted key. With the switch off the
// reader of wanted files refused a born key, so these are all the keys.
func adoptedKeys(root *wanted.Root) []wanted.Key {
	return slices.DeleteFunc(root.Keys(), func(k wanted.Key) bool { return k.Role == wanted.RolePublished || k.Role == wanted.RoleStandby })
}

// rootSealed is a sealed file of a root card, and the generation of the plan that sealed it.
type rootSealed struct {
	generation int64
	file       files.FileRef
}

// rootCardFiles are the sealed files that the adoptions of one root card left: that of the newest completed one, nil when none was completed, and
// those of the adoptions that stopped after it, oldest first, each once.
type rootCardFiles struct {
	current    *rootSealed
	candidates []*rootSealed
}

// rootCardID names one card: the name of its card file and its serial, as [wanted.SerialKey] writes it.
type rootCardID struct{ name, serial string }

// rootCardHistory reads what the chain of records says of the adoptions of root cards. view is the state of the history without the records of those
// adoptions and the closing records of stopped ones: the reader of the facts of a personal key does not know them, and they change nothing of a key.
// With the switch off it is st itself.
func rootCardHistory(fsys fsx.FS, st *history.State) (view *history.State, cardsSealed map[rootCardID]rootCardFiles, err error) {
	if !wanted.CardBornKeys() {
		return st, nil, nil
	}
	cardsSealed = map[rootCardID]rootCardFiles{}
	out := *st
	out.Chain = make([]history.CeremonyInfo, 0, len(st.Chain))
	read := func(path, digest string) ([]byte, error) {
		b, err := fsx.ReadFile(fsys, path)
		if err == nil && files.Digest(b) != digest {
			err = fmt.Errorf("the file %s changed while it was read", path)
		}
		if err != nil {
			return nil, fmt.Errorf("the adoptions of root cards could not be read, and nothing was written: %w", err)
		}
		return b, nil
	}
	for _, c := range st.Chain {
		b, err := read("history/"+c.Folder+"/"+files.RecordFile, c.SHA256)
		if err != nil {
			return nil, nil, err
		}
		rec, err := files.ReadRecord(b)
		if err != nil {
			return nil, nil, fmt.Errorf("a record of the chain cannot be read, and nothing was written: %w", err)
		}
		if a := rec.CardAdoption; a != nil {
			// the history check held the record to one sealed file of its card
			id := rootCardID{a.Card, wanted.SerialKey(a.Serial)}
			cardsSealed[id] = rootCardFiles{current: &rootSealed{generation: a.Generation, file: rec.Artifacts[0]}}
			continue
		}
		if rec.Closes != nil {
			plan := closedCardAdoption(fsys, rec.Closes)
			if plan != nil {
				id := rootCardID{plan.Card, wanted.SerialKey(plan.Serial)}
				s := cardsSealed[id]
				for _, f := range rec.Artifacts {
					known := s.current != nil && s.current.file == f || slices.ContainsFunc(s.candidates, func(c *rootSealed) bool { return c.file == f })
					if files.SealedCardFits(f, plan.Card) && !known {
						s.candidates = append(s.candidates, &rootSealed{generation: plan.Generation, file: f})
					}
				}
				cardsSealed[id] = s
				continue
			}
		}
		out.Chain = append(out.Chain, c)
	}
	return &out, cardsSealed, nil
}

// closedCardAdoption is the member card_adoption of the plan of the closed ceremony, and nil when the closed ceremony is no adoption of a root card or
// its plan cannot be read: the reader of the facts then judges the record.
func closedCardAdoption(fsys fsx.FS, closes *files.Closes) *files.CardAdoptionPlan {
	dir := "history/" + closes.Ceremony + "/"
	b, err := fsx.ReadFile(fsys, dir+files.AttemptFile)
	if err != nil || files.Digest(b) != closes.AttemptSHA256 {
		return nil
	}
	attempt, err := files.ReadAttempt(b)
	if err != nil {
		return nil
	}
	if b, err = fsx.ReadFile(fsys, dir+files.PlanFile); err != nil || files.Digest(b) != attempt.PlanSHA256 {
		return nil
	}
	plan, err := files.ReadPlan(b)
	if err != nil {
		return nil
	}
	return plan.CardAdoption
}

// dueRootCard is a root card that is to be adopted.
type dueRootCard struct {
	card            *wanted.Card
	generation, row int64
	finishes        *files.FileRef
}

// dueRootCards are the cards that the root file names for a key, published or standby, and that no completed adoption of the wanted
// admin_pin_generation names a sealed file for, in the order of their names. A stopped adoption of that generation is finished. A generation below a
// recorded one is refused, and so are two stopped adoptions of the wanted generation.
func dueRootCards(root *wanted.Root, cardFiles []*wanted.Card, sealed map[rootCardID]rootCardFiles) ([]dueRootCard, error) {
	var named []string
	for _, k := range root.Keys() {
		if k.Role == wanted.RolePublished || k.Role == wanted.RoleStandby {
			named = append(named, k.Card)
		}
	}
	var due []dueRootCard
	for _, c := range cardsByName(cardFiles) {
		if !slices.Contains(named, c.Name) {
			continue
		}
		fault := func(format string, args ...any) error {
			return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: c.File.Path, Msg: fmt.Sprintf(format, args...)})
		}
		s := sealed[rootCardID{c.Name, c.SerialKey()}]
		want := int64(c.AdminPINGeneration)
		var highest int64
		var stopped []*rootSealed // those of the wanted generation
		if s.current != nil {
			highest = s.current.generation
		}
		for _, x := range s.candidates {
			highest = max(highest, x.generation)
			if x.generation == want {
				stopped = append(stopped, x)
			}
		}
		// wanted.CheckPersonal refused a card of a born key whose other_rows leave no row
		row := int64(wanted.FirstBundleRow)
		for slices.Contains(c.OtherRows, int(row)) {
			row++
		}
		d := dueRootCard{card: c, generation: want, row: row}
		switch {
		case want < highest:
			return nil, fault("admin_pin_generation is %d, and the bundle holds an adoption of generation %d of this card: write that number or a higher one", want, highest)
		case len(stopped) > 1:
			return nil, fault("%d stopped adoptions of generation %d left a sealed file each, and the card may hold either PUK: raise admin_pin_generation to adopt the card again", len(stopped), want)
		case len(stopped) == 1:
			d.finishes = &stopped[0].file
		case s.current != nil && s.current.generation >= want:
			continue
		}
		due = append(due, d)
	}
	return due, nil
}

// planRootCard turns found into the adoption of the first root card by name that is due, when there is nothing else to apply: a person's work under the
// adopted key does not wait for the root cards. The adoption is the one change of its plan.
func planRootCard(found *Found, cardFiles []*wanted.Card, sealed map[rootCardID]rootCardFiles) error {
	if !wanted.CardBornKeys() || len(found.Applies) > 0 {
		return nil
	}
	due, err := dueRootCards(found.Root, cardFiles, sealed)
	if err != nil || len(due) == 0 {
		return err
	}
	chosen := due[0]
	name := chosen.card.Name
	var left []LeftOut
	for _, d := range due[1:] {
		left = append(left, LeftOut{Object: files.CardObjectPrefix + d.card.Name, Reason: rootCardLeft})
	}
	found.LeavesOut = append(left, found.LeavesOut...)
	found.Applies = []Change{{Change: changeAdoptCard, Object: files.CardObjectPrefix + name}}
	found.rootCard = &files.CardAdoptionPlan{Card: name, Serial: chosen.card.SerialKey(), Generation: chosen.generation, Row: chosen.row,
		Finishes: chosen.finishes, Needs: files.NeedsOfRootCard(chosen.row)}
	if chosen.finishes == nil {
		found.rootCard.Writes = files.NewSealedCardPaths(name)
	}
	found.Wanted = []wanted.File{found.Settings.File, chosen.card.File, found.Root.File}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	return nil
}
