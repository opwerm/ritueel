package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether a root card of a personal bundle is to be adopted: a new random PUK and management key of its PIV
// application, sealed in the bundle and then set on the card. ("Adoption" alone is the adoption of a key.)

// changeAdoptCard is the change of the adoption of a root card. Its object is cards/<name>.
const changeAdoptCard = files.ChangeAdoptCard

// rootCardLeft is the reason with which the plan of an adoption leaves out another root card that is to be adopted.
const rootCardLeft = "one ceremony adopts one root card: run apply again after it"

// rootCardRefused starts the reason with which the plan of an adoption leaves out a root card that cannot be adopted.
const rootCardRefused = "not adopted: "

// maxReasonBytes is the longest reason of a root card that a plan is read with.
const maxReasonBytes = 1024

// AdoptsCard reports whether the plan that this Found makes adopts a root card.
func (f *Found) AdoptsCard() bool { return f != nil && f.rootCard != nil }

// adoptedKeys are the keys of the root file that are not born on root cards: the born ones stand beside the adopted key.
func adoptedKeys(root *wanted.Root) []wanted.Key {
	return slices.DeleteFunc(root.Keys(), func(k wanted.Key) bool { return k.Role == wanted.RolePublished || k.Role == wanted.RoleStandby })
}

// dueRootCard is a root card that is to be adopted.
type dueRootCard struct {
	card            *wanted.Card
	generation, row int64
	finishes        *files.FileRef
	givesUp         []files.FileRef
}

// refusedRootCard is a root card that cannot be adopted: why, in the words of a reason, and the error that refuses it alone.
type refusedRootCard struct {
	name, why string
	err       error
}

// dueRootCards are the cards that the root file names for a key, published or standby, and that are not adopted yet, in the order of their names,
// and those of them that cannot be adopted. A stopped adoption is finished with its generation and its row when admin_pin_generation is the one of
// its file, and given up, with every other stopped file of the card, when it is higher. Not built are new secrets for an adopted card and the
// adoption of a card that another bundle adopted: they are refused with [ErrNotBuilt].
func dueRootCards(named []string, cardFiles []*wanted.Card, sealed map[string]personalstate.RootCardSealed) (due []dueRootCard, refused []refusedRootCard) {
	for _, c := range cardsByName(cardFiles) {
		if !slices.Contains(named, c.Name) {
			continue
		}
		d, why, err := dueRootCardOf(c, sealed[c.SerialKey()])
		switch {
		case err != nil:
			refused = append(refused, refusedRootCard{name: c.Name, why: why, err: err})
		case d != nil:
			due = append(due, *d)
		}
	}
	return due, refused
}

// dueRootCardOf is what is to be done with one root card: nil and no error for an adopted card with nothing new, else the adoption, or the error
// that refuses the card and why in short.
func dueRootCardOf(c *wanted.Card, s personalstate.RootCardSealed) (*dueRootCard, string, error) {
	fault := func(format string, args ...any) (*dueRootCard, string, error) {
		why := fmt.Sprintf(format, args...)
		return nil, why, fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: c.File.Path, Msg: why})
	}
	for _, x := range append([]*personalstate.SealedRootCard{s.Current}, s.Stopped...) {
		if x != nil && x.Card != c.Name {
			return fault("the serial %s has a sealed file under the card name %s, and this file names it %s: a card keeps its name", c.SerialKey(), x.Card, c.Name)
		}
	}
	want := int64(c.AdminPINGeneration)
	d := &dueRootCard{card: c, generation: want, row: wanted.FirstBundleRow}
	switch {
	case s.Current != nil && want < s.Current.Generation:
		return fault("admin_pin_generation is %d, and the bundle holds an adoption of generation %d of this card: write that number", want, s.Current.Generation)
	case s.Current != nil && want > s.Current.Generation:
		const why = "setting new secrets on a root card that is adopted already"
		return nil, why, fmt.Errorf("%w: %s (cards/%s); nothing was written", ErrNotBuilt, why, c.Name)
	case s.Current != nil:
		return nil, "", nil
	case len(s.Stopped) == 0:
		if len(c.OtherRows) > 0 {
			const why = "a second bundle does not adopt it again, as its other_rows say another did; it gets a copy of the secrets by request"
			return nil, why, fmt.Errorf("%w: a second bundle does not adopt the root card cards/%s again, as its other_rows say another did; "+
				"it gets a copy of the secrets by request; nothing was written", ErrNotBuilt, c.Name)
		}
		return d, "", nil
	}
	var top []*personalstate.SealedRootCard // the files of the highest generation
	for _, x := range s.Stopped {
		if x.Generation == s.Generation {
			top = append(top, x)
		}
	}
	// several is what is said of two or more files of the highest generation: none of them is finished.
	several := func() (*dueRootCard, string, error) {
		way := fmt.Sprintf("write %d in admin_pin_generation to give them up and seal new secrets", s.Generation+1)
		if s.Generation >= files.MaxGeneration {
			way = "no higher admin_pin_generation exists, so ritueel cannot give them up"
		}
		return fault("admin_pin_generation is %d, and %d stopped adoptions of this card left a sealed file of generation %d each: %s",
			want, len(top), s.Generation, way)
	}
	switch {
	case want < s.Generation && len(top) > 1:
		return several()
	case want < s.Generation:
		return fault("admin_pin_generation is %d, and a stopped adoption of generation %d left a sealed file: write %d to finish it", want, s.Generation, s.Generation)
	}
	d.row = s.Stopped[len(s.Stopped)-1].Row
	switch {
	case want > s.Generation:
		for _, x := range s.Stopped {
			d.givesUp = append(d.givesUp, x.File)
		}
		slices.SortFunc(d.givesUp, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	case len(top) != 1:
		return several()
	default:
		d.row, d.finishes = top[0].Row, &top[0].File
	}
	if slices.Contains(c.OtherRows, int(d.row)) {
		return fault("other_rows holds row %d, and the stopped adoption sealed the secrets of this bundle for row %d", d.row, d.row)
	}
	return d, "", nil
}

// planRootCard turns found into the adoption of the first root card by name that is due, when there is nothing else to apply: a person's work under the
// adopted key does not wait for the root cards. The adoption is the one change of its plan. A card that cannot be adopted is left out with its reason,
// and refuses the whole apply only when no card can be planned. While other work is due, a note names the root cards that wait.
func planRootCard(found *Found, cardFiles []*wanted.Card, sealed map[string]personalstate.RootCardSealed) error {
	var named []string
	for _, k := range found.Root.Keys() {
		if k.Role == wanted.RolePublished || k.Role == wanted.RoleStandby {
			named = append(named, k.Card)
		}
	}
	return planRootCardOf(found, cardFiles, named, sealed)
}

// planAskedRootCard is [planRootCard] for a card that no key of the root file names, and that a second bundle asks the secrets
// of: a company that lost a root card needs a third one, and the person who prepares it has no new key of their own for it.
// The request only says which card. What makes this bundle adopt it is the card file that the person wrote here, without
// other_rows ([askedCardProblem]).
func planAskedRootCard(found *Found, fsys fsx.FS, cardFiles []*wanted.Card, sealed map[string]personalstate.RootCardSealed) error {
	folders, err := listRequests(fsys)
	if err != nil {
		return err
	}
	var named []string
	for _, name := range folders.cardSecrets {
		request, _, err := files.CardSecretsRequestPaths(name)
		if err != nil {
			return err
		}
		data, err := fsx.ReadFileMax(fsys, request, files.MaxCardSecretsRequestSize)
		if err != nil {
			continue // [dueCardAnswerOf] says what is wrong with a request
		}
		r, err := files.ReadCardSecretsRequest(name, data)
		if err != nil {
			continue
		}
		i := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.SerialKey() == r.Serial })
		if i >= 0 && namedByKey(found.Root, cardFiles[i].Name) == "" && askedCardProblem(found.Root, cardFiles[i], sealed[r.Serial]) == "" {
			named = append(named, cardFiles[i].Name)
		}
	}
	return planRootCardOf(found, cardFiles, named, sealed)
}

// namedByKey is the label of the main key on a root card that the root file puts on the card, or "".
func namedByKey(root *wanted.Root, card string) string {
	for _, k := range root.Keys() {
		if k.Card == card && (k.Role == wanted.RolePublished || k.Role == wanted.RoleStandby) {
			return k.Label
		}
	}
	return ""
}

// askedCardProblem says why this bundle does not adopt a card that a second bundle asks the secrets of, or "".
func askedCardProblem(root *wanted.Root, c *wanted.Card, s personalstate.RootCardSealed) string {
	kind := wanted.CardRoot
	if root.Test {
		kind = wanted.CardRehearsal
	}
	switch {
	case len(c.OtherRows) > 0:
		return "its other_rows say that another bundle adopted it: ask that bundle, or remove other_rows when no bundle did"
	case c.Kind != kind:
		return fmt.Sprintf("it is of the kind %s, and this bundle adopts cards of the kind %s for another bundle", c.Kind, kind)
	case !slices.Contains(c.Applications, wanted.AppPIV):
		return "it does not list the application piv: add piv to applications"
	}
	if _, why, err := dueRootCardOf(c, s); err != nil {
		return why
	}
	return ""
}

// planRootCardOf is [planRootCard] for the cards of the names.
func planRootCardOf(found *Found, cardFiles []*wanted.Card, named []string, sealed map[string]personalstate.RootCardSealed) error {
	due, refused := dueRootCards(named, cardFiles, sealed)
	if len(found.Applies) > 0 {
		for _, d := range due {
			found.Notes = append(found.Notes, "the root card "+jsonset.EscapeExact(d.card.Name)+" waits for its adoption: run apply again after this ceremony")
		}
		for _, r := range refused {
			found.Notes = append(found.Notes, "the root card "+jsonset.EscapeExact(r.name)+" is "+rootCardRefused+jsonset.Escape(r.why))
		}
		return nil
	}
	if len(due) == 0 {
		if len(refused) > 0 {
			return refused[0].err
		}
		return nil
	}
	chosen := due[0]
	name := chosen.card.Name
	var left []LeftOut
	for _, d := range due[1:] {
		left = append(left, LeftOut{Object: files.CardObjectPrefix + d.card.Name, Reason: rootCardLeft})
	}
	for _, r := range refused {
		left = append(left, LeftOut{Object: files.CardObjectPrefix + r.name, Reason: rootCardRefused + r.why})
	}
	// every object starts with the same prefix, so this is the order of the names
	slices.SortFunc(left, func(a, b LeftOut) int { return strings.Compare(a.Object, b.Object) })
	found.LeavesOut = append(left, found.LeavesOut...)
	found.Applies = []Change{{Change: changeAdoptCard, Object: files.CardObjectPrefix + name}}
	found.rootCard = &files.CardAdoptionPlan{Card: name, Serial: chosen.card.SerialKey(), Generation: chosen.generation, Row: chosen.row,
		Finishes: chosen.finishes, GivesUp: chosen.givesUp, Needs: files.NeedsOfRootCard(chosen.row)}
	if chosen.finishes == nil {
		found.rootCard.Writes = files.NewSealedCardPaths(name)
	}
	found.Wanted = []wanted.File{found.Settings.File, chosen.card.File, found.Root.File}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	return nil
}
