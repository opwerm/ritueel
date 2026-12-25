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

// rootSealed is a sealed file of a root card, with the name of the card file, the generation and the row of the plan that sealed it.
type rootSealed struct {
	card            string
	generation, row int64
	file            files.FileRef
}

// rootCardFiles are the sealed files that the adoptions of one serial left: that of the newest completed one, nil when none was completed, and
// those of the adoptions that stopped after it, oldest first, each once. generation is the highest one of them.
type rootCardFiles struct {
	current    *rootSealed
	stopped    []*rootSealed
	generation int64
}

// rootCardHistory reads what the chain of records says of the adoptions of root cards, by the serial of the card. view is the state of the history
// without the records of those adoptions and the closing records of stopped ones: the reader of the facts of a personal key does not know them, and
// they change nothing of a key. With the switch off it is st itself. A chain whose adoptions do not agree with each other is refused: the generation
// of a card never goes down, a new adoption seals a file that no earlier record listed, and an adoption finishes only a file that a closing record of
// that card, generation and row listed and that no completed record listed since.
func rootCardHistory(fsys fsx.FS, st *history.State) (view *history.State, cardsSealed map[string]rootCardFiles, err error) {
	if !wanted.CardBornKeys() {
		return st, nil, nil
	}
	cardsSealed = map[string]rootCardFiles{}
	listed := map[files.FileRef]bool{}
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
		disagree := func(why string) error {
			return fmt.Errorf("the adoptions of root cards in the history do not agree, and nothing was written: the record of history/%s %s", c.Folder, why)
		}
		if a := rec.CardAdoption; a != nil {
			// the history check held the record to one sealed file of its card
			if b, err = read("history/"+c.Folder+"/"+files.PlanFile, rec.PlanSHA256); err != nil {
				return nil, nil, err
			}
			plan, err := files.ReadPlan(b)
			if err != nil || plan.CardAdoption == nil {
				return nil, nil, disagree("has a plan that cannot be read")
			}
			file := rec.Artifacts[0]
			s := cardsSealed[a.Serial]
			done := rootSealed{card: a.Card, generation: a.Generation, row: a.Row, file: file}
			finishes := plan.CardAdoption.Finishes != nil
			switch {
			case a.Generation < s.generation:
				return nil, nil, disagree("lowers the generation of its card")
			case !finishes && listed[file]:
				return nil, nil, disagree("seals a new file, and an earlier record listed it")
			case finishes && !slices.ContainsFunc(s.stopped, func(x *rootSealed) bool { return *x == done }):
				return nil, nil, disagree("finishes a file that no stopped adoption of that card, generation and row left")
			}
			cardsSealed[a.Serial] = rootCardFiles{current: &done, generation: a.Generation}
			listed[file] = true
			continue
		}
		var plan *files.CardAdoptionPlan
		if rec.Closes != nil {
			plan = closedCardAdoption(fsys, rec.Closes)
		}
		if plan != nil {
			s := cardsSealed[plan.Serial]
			for _, f := range rec.Artifacts {
				if !files.SealedCardFits(f, plan.Card) {
					continue
				}
				left := rootSealed{card: plan.Card, generation: plan.Generation, row: plan.Row, file: f}
				known := slices.ContainsFunc(s.stopped, func(x *rootSealed) bool { return *x == left })
				switch {
				case plan.Generation < s.generation:
					return nil, nil, disagree("lowers the generation of its card")
				case plan.Finishes == nil && listed[f]:
					return nil, nil, disagree("seals a new file, and an earlier record listed it")
				case plan.Finishes != nil && !known:
					return nil, nil, disagree("finishes a file that no stopped adoption of that card, generation and row left")
				case !known:
					s.stopped = append(s.stopped, &left)
					s.generation = plan.Generation
				}
			}
			cardsSealed[plan.Serial] = s
		}
		for _, f := range rec.Artifacts {
			listed[f] = true
		}
		if plan == nil {
			out.Chain = append(out.Chain, c)
		}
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

// dueRootCards are the cards that the root file names for a key, published or standby, and that are not adopted yet, in the order of their names. A
// stopped adoption is finished, with its generation and its row. What this version does not build is refused with [ErrNotBuilt]: new secrets for an
// adopted card, and the adoption of a card that another bundle adopted.
func dueRootCards(root *wanted.Root, cardFiles []*wanted.Card, sealed map[string]rootCardFiles) ([]dueRootCard, error) {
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
		s := sealed[c.SerialKey()]
		for _, x := range append([]*rootSealed{s.current}, s.stopped...) {
			if x != nil && x.card != c.Name {
				return nil, fault("the serial %s has a sealed file under the card name %s, and this file names it %s: a card keeps its name", c.SerialKey(), x.card, c.Name)
			}
		}
		want := int64(c.AdminPINGeneration)
		d := dueRootCard{card: c, generation: want, row: wanted.FirstBundleRow}
		switch {
		case s.current != nil && want < s.current.generation:
			return nil, fault("admin_pin_generation is %d, and the bundle holds an adoption of generation %d of this card: write that number", want, s.current.generation)
		case s.current != nil && want > s.current.generation:
			return nil, fmt.Errorf("%w: setting new secrets on a root card that is adopted already (cards/%s); nothing was written", ErrNotBuilt, c.Name)
		case s.current != nil:
			continue
		case len(s.stopped) > 1:
			return nil, fault("%d stopped adoptions of this card left a sealed file each, and ritueel cannot settle that yet", len(s.stopped))
		case len(s.stopped) == 1:
			x := s.stopped[0]
			if want != x.generation {
				return nil, fault("admin_pin_generation is %d, and a stopped adoption of generation %d left a sealed file: write %d to finish it", want, x.generation, x.generation)
			}
			if slices.Contains(c.OtherRows, int(x.row)) {
				return nil, fault("other_rows holds row %d, and the stopped adoption sealed the secrets of this bundle for row %d", x.row, x.row)
			}
			d.row, d.finishes = x.row, &x.file
		case len(c.OtherRows) > 0:
			return nil, fmt.Errorf("%w: a second bundle does not adopt the root card cards/%s again, as its other_rows say another did; "+
				"it gets a copy of the secrets by request; nothing was written", ErrNotBuilt, c.Name)
		}
		due = append(due, d)
	}
	return due, nil
}

// planRootCard turns found into the adoption of the first root card by name that is due, when there is nothing else to apply: a person's work under the
// adopted key does not wait for the root cards. The adoption is the one change of its plan.
func planRootCard(found *Found, cardFiles []*wanted.Card, sealed map[string]rootCardFiles) error {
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
