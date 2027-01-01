package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the goals about the root keys of a certificate root share: what root_keys of ritueel.yaml asks for, and
// the steps that make one more root key on a new card. The ceremonies are those of the engine: the new card is adopted, and
// the key is added beside the others (record 0007, rules 5 to 9).

// errHandEditedKeys says that root_keys of ritueel.yaml is not as ritueel wrote it.
var errHandEditedKeys = errors.New("app: ritueel.yaml was changed by hand, so ritueel does not change root_keys")

const handEditedKeys = "ritueel.yaml was changed by hand, so ritueel does not change the root keys in it. ritueel apply does this step."

// rootEntry is the start of one entry of root_keys, as ritueel writes it.
const rootEntry = "  - {label: "

// rootKeysBlock splits the text of ritueel.yaml into what stands before the entries of root_keys, the entries, and the rest.
func rootKeysBlock(text string) (head string, entries []string, tail string, err error) {
	const key = "\nroot_keys:\n"
	at := strings.Index(text, key)
	if at < 0 {
		return "", nil, "", errHandEditedKeys
	}
	head, rest := text[:at+len(key)], text[at+len(key):]
	for strings.HasPrefix(rest, rootEntry) {
		line, after, ok := strings.Cut(rest, "\n")
		if !ok {
			return "", nil, "", errHandEditedKeys
		}
		entries, rest = append(entries, line), after
	}
	if len(entries) == 0 || strings.HasPrefix(rest, "  ") || strings.HasPrefix(rest, "- ") {
		return "", nil, "", errHandEditedKeys
	}
	return head, entries, rest, nil
}

// rootSettings reads ritueel.yaml of the bundle of dir.
func rootSettings(dir string) (*wanted.Settings, error) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }()
	return wanted.LoadSettings(fsys)
}

// hasMade reports whether a record holds a root key with the label, whether the key still signs or not.
func hasMade(c *ceremony.CompanyState, label string) bool {
	return slices.ContainsFunc(c.Keys, func(k ceremony.CompanyStateKey) bool { return k.Label == label }) ||
		slices.ContainsFunc(c.Revoked, func(k ceremony.CompanyRevokedKey) bool { return k.Label == label }) ||
		slices.ContainsFunc(c.Retired, func(k ceremony.CompanyRetiredKey) bool { return k.Label == label })
}

// active reports whether the root key with the label signs.
func isActiveLabel(c *ceremony.CompanyState, label string) bool {
	return slices.ContainsFunc(c.Keys, func(k ceremony.CompanyStateKey) bool { return k.Label == label })
}

// pendingRootKey is the entry of root_keys whose key is not made yet, and nil when there is none.
func pendingRootKey(f *Facts) *wanted.CompanyKey {
	if f.Company == nil {
		return nil
	}
	s, err := rootSettings(f.Dir)
	if err != nil {
		return nil
	}
	for _, k := range s.RootKeys() {
		if !hasMade(f.Company, k.Label) {
			return &k
		}
	}
	return nil
}

// freeLabel is the first label that no root key had or asks for, and under which the bundle holds no file.
func freeLabel(f *Facts, entries []string) (string, error) {
	text := strings.Join(entries, "\n")
	for l := 'A'; l <= 'Z'; l++ {
		label := string(l)
		if !hasMade(f.Company, label) && !strings.Contains(text, rootEntry+label+",") && !holdsAFile(f.Dir, label) {
			return label, nil
		}
	}
	return "", errNoLabelStandby
}

// freeRootName is a name for a new root card that no card of the list and of the bundle has.
func freeRootName(f *Facts, taken ...string) string {
	for _, name := range f.Book.free("root", 26) {
		if _, here := f.Cards[name]; !here && !slices.Contains(taken, name) {
			return name
		}
	}
	return ""
}

// addRootKey writes the entry of a new root key. drop is the label of a key that signs no more, whose entry goes; a list of
// three entries loses the entry of a key that signs no more, since it takes three at most.
func addRootKey(f *Facts, card, replaces, day, drop string) error {
	return change(f.Dir, func(w *fsx.Writer) error {
		old, err := fsx.ReadFile(w.FS, wanted.SettingsPath)
		if err != nil {
			return err
		}
		head, entries, tail, err := rootKeysBlock(string(old))
		if err != nil {
			return err
		}
		if slices.ContainsFunc(entries, func(e string) bool {
			return strings.Contains(e, "card: "+card+",") || strings.Contains(e, "card: "+card+"}")
		}) {
			return nil
		}
		label, err := freeLabel(f, entries)
		if err != nil {
			return err
		}
		gone := func(e string, label string) bool { return strings.HasPrefix(e, rootEntry+label+",") }
		if drop != "" {
			entries = slices.DeleteFunc(entries, func(e string) bool { return gone(e, drop) })
		}
		for len(entries) >= 3 {
			i := slices.IndexFunc(entries, func(e string) bool {
				label, _, _ := strings.Cut(strings.TrimPrefix(e, rootEntry), ",")
				return !isActiveLabel(f.Company, label)
			})
			if i < 0 {
				return errHandEditedKeys
			}
			entries = slices.Delete(entries, i, i+1)
		}
		entry := rootEntry + label + ", card: " + card
		if replaces != "" {
			entry += ", replaces: " + replaces + ", overlap_until: " + quoted(day)
		}
		entries = append(entries, entry+"}")
		return put(w, f.Dir, wanted.SettingsPath, head+strings.Join(entries, "\n")+"\n"+tail)
	})
}

// dropRootKey takes the entry of a key that is not made yet out of root_keys.
func dropRootKey(f *Facts, label string) error {
	return change(f.Dir, func(w *fsx.Writer) error {
		old, err := fsx.ReadFile(w.FS, wanted.SettingsPath)
		if err != nil {
			return err
		}
		head, entries, tail, err := rootKeysBlock(string(old))
		if err != nil {
			return err
		}
		entries = slices.DeleteFunc(entries, func(e string) bool { return strings.HasPrefix(e, rootEntry+label+",") })
		return put(w, f.Dir, wanted.SettingsPath, head+strings.Join(entries, "\n")+"\n"+tail)
	})
}

// canWriteRootKeys reports whether root_keys of the bundle of dir is as ritueel writes it.
func canWriteRootKeys(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, wanted.SettingsPath))
	if err != nil {
		return false
	}
	_, _, _, err = rootKeysBlock(string(data))
	return err == nil
}

// addTouches are the touches of each card in the ceremony that adds a root key on the card name, by the plan of the engine: the
// new card first. The card of the year vouches for the new key.
func addTouches(f *Facts, without, name string) (cards []string, touches []int) {
	var old, crls []string
	by := ""
	for _, k := range f.Company.Keys {
		if k.Card == without {
			continue
		}
		old = append(old, k.Label)
		if k.SignsCRL {
			crls = append(crls, k.Label)
		}
		if k.Label == f.Company.Year {
			by = k.Label
		}
	}
	if len(old) == 0 {
		return nil, nil
	}
	if by == "" {
		by = old[0]
	}
	const fresh = "new" // no label of a key
	count := map[string]int{}
	for _, s := range ceremony.PlanCompanyAddSignatures(true, old, fresh, by, 0, crls...) {
		count[s.Label]++
	}
	cards, touches = []string{name}, []int{count[fresh]}
	for _, k := range f.Company.Keys {
		if k.Card != without {
			cards, touches = append(cards, k.Card), append(touches, count[k.Label])
		}
	}
	return cards, touches
}

// touchesOfEach says the touches of each card, in one sentence.
func touchesOfEach(cards []string, touches []int) string {
	var parts []string
	for i, card := range cards {
		parts = append(parts, fmt.Sprintf("%s %d", card, touches[i]))
	}
	return "Touches: " + strings.Join(parts, ", ") + "."
}

// rootAdd is the adding of one root key on a new card, as the steps of a goal.
type rootAdd struct {
	// name is the name of the new card, and dir the bundle of the root, "" for that of the goal.
	name, dir string
	// about is true when the touches that the plan says can differ from those of the ceremony.
	about bool
	// without is a card whose key is ended and which signs nothing, replaces the label of the key that the new one replaces,
	// day the last day of the overlap, and drop the label of the entry that the new one takes the place of.
	without, replaces, drop string
	day                     func() string
	// keep writes the plan of the goal.
	keep func(l *Leader) error
}

// asked reports whether the new key is asked for in ritueel.yaml, or made already.
func (a rootAdd) asked(f *Facts) bool {
	if f.rootKey(a.name) != nil {
		return true
	}
	k := pendingRootKey(f)
	return k != nil && k.Card == a.name
}

// otherWork is the sentence for a folder in which another step comes before the adding of a root key, "" when none does.
func (a rootAdd) otherWork(f *Facts) string {
	kind, err := dueNow(f)
	switch {
	case err != nil:
		return sentence(err)
	case kind == next.Nothing || kind == next.CompanyAdd || kind == next.RootCardAdoption:
		return ""
	}
	return otherStepFirst
}

const otherStepFirst = "Another step of this folder comes first, for example a renewal or a waiting request. Do that one, then start this again."

// check holds the job to what the plan of the goal refused, also when it goes on from a saved plan.
func (a rootAdd) check(ctx context.Context, l *Leader) error {
	if a.dir != "" {
		if err := l.into(ctx, a.dir); err != nil {
			return err
		}
	}
	f := l.Facts()
	why := ""
	switch {
	case f.Company == nil || f.Root == nil || f.Root.Cloud:
		why = "This folder holds no certificate root on two cards."
	case !canWriteRootKeys(f.Dir):
		why = handEditedKeys
	case f.rootKey(a.name) == nil:
		if k := pendingRootKey(f); k != nil && k.Card != a.name {
			why = "ritueel.yaml asks for another new root key, on " + k.Card + ". One new root key is made at a time."
		} else if f.Open == "" {
			why = a.otherWork(f)
		}
	}
	if why == "" {
		return nil
	}
	if err := l.Say(ctx, haltTitle, why); err != nil {
		return err
	}
	return errHalt
}

// steps are the new card, its two places for files, the new key and the second copy of the files. cards are the root cards
// that sign beside the new one.
func (a rootAdd) steps(out *Outline, part int, f *Facts, cards []string) {
	name := a.name
	colour := colourOf(RoleRoot, 0)
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	add(Work{View: newCardStep(part, 1, name, RoleRoot, colour, "a new card"),
		Done: func(f *Facts) bool {
			c, ok := f.Cards[name]
			if !ok || !a.asked(f) {
				return false
			}
			k, known := f.Book.card(c.Serial)
			return known && k.Name == name
		},
		Do: func(ctx context.Context, l *Leader) error {
			if err := a.check(ctx, l); err != nil {
				return err
			}
			if err := a.keep(l); err != nil {
				return err
			}
			day := ""
			if a.day != nil {
				day = a.day()
			}
			if err := l.NewCard(ctx, NewCard{Name: name, Role: RoleRoot, Colour: colour, Later: true, Want: func(serial openpgpapp.Serial) error {
				if err := wantOwnRootCard(l.s.dir, name, serial, !l.s.cfg.RealRootCards); err != nil {
					return err
				}
				return addRootKey(l.Facts(), name, a.replaces, day, a.drop)
			}}); err != nil {
				return err
			}
			// a card that has its PIN already, from a plan before this one, gets its entry here
			return addRootKey(l.Facts(), name, a.replaces, day, a.drop)
		}})
	adopt := &NewCardStep{Base: Base{Kind: "new-card", Part: part, Title: "Set up " + name, Needs: name + ", 1 touch"}, Card: name, Role: RoleRoot, Colour: colour, Nth: 1}
	add(Work{View: adopt, Done: func(f *Facts) bool { return f.Cards[name].Ready }, Do: func(ctx context.Context, l *Leader) error {
		if err := a.check(ctx, l); err != nil {
			return err
		}
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		if err := l.back(ctx, name); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.RootCardAdoption, Card: name, Phase: PhaseTouch, Now: true})
	}})
	add(Work{View: plain(StepEndPlaces, part, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }})
	with := slices.Concat([]string{name}, cards)
	about := touchesOfEach(addTouches(f, a.without, name))
	if a.about {
		about = "About these. " + about
	}
	keys := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the new root key", Needs: strings.Join(with, " and ")},
		Run: RunAddRootKey, Card: name, Cards: with, Only: true,
		Sure: []string{"One new root key is made on " + name + ".", "Your root keys that are there sign for it.", about}}
	add(Work{View: keys, Done: func(f *Facts) bool { return f.rootKey(name) != nil }, Do: func(ctx context.Context, l *Leader) error {
		if err := a.check(ctx, l); err != nil {
			return err
		}
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.CompanyAdd, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: keys, EndNotices: l.noticeFolder})
	}})
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: part, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		Do: func(ctx context.Context, l *Leader) error {
			return l.saveNotices(ctx, func(f *Facts) []string {
				if k := f.rootKey(name); k != nil {
					return []string{k.Pin + ".removal.jws"}
				}
				return nil
			})
		}})
}

// copyRootFiles copies the files of the newest trust set beside the files in the first place, and says where they are.
func (l *Leader) copyRootFiles() string {
	set := l.Facts().Company.SetDir
	lead := "The new files of your root are in your bundle, in " + set + "."
	if len(l.places) == 0 {
		return lead
	}
	to := l.in(l.places[0], publishFolderName)
	entries, err := os.ReadDir(filepath.Join(l.s.dir, filepath.FromSlash(set)))
	if err == nil {
		err = os.MkdirAll(to, 0o700)
	}
	for _, e := range entries {
		if err != nil || !e.Type().IsRegular() {
			continue
		}
		var data []byte
		if data, err = os.ReadFile(filepath.Join(l.s.dir, filepath.FromSlash(set), e.Name())); err == nil {
			err = copyFile(filepath.Join(to, e.Name()), data)
		}
	}
	if err != nil {
		return lead
	}
	return "The new files of your root are in the folder that you chose, under " + publishFolderName + "."
}

// serviceNames are the services whose certificate of a root key is asked about.
func serviceNames(f *Facts, revokedOnly bool) []string {
	var names []string
	for _, i := range f.Company.Intermediates {
		if !revokedOnly || i.RevokedOnly {
			names = append(names, i.Delegation)
		}
	}
	return names
}

// rootsAway is the step that puts the root cards away.
func rootsAway(part int, cards []string, after func(l *Leader)) Work {
	return Work{View: &AwayStep{Base: Base{Kind: "root-away", Part: part, Title: "Put the root cards away", Needs: "a place for each"}, Cards: cards},
		Do: func(ctx context.Context, l *Leader) error {
			a, err := l.Form(ctx, Now{Phase: PhaseForm}, actRootAway)
			if err != nil {
				return err
			}
			for i, card := range cards {
				if !slices.Contains(a.there, card) {
					l.left = append(l.left, Left{Kind: leftCardPlace, Card: card, ApartFrom: cards[(i+1)%len(cards)]})
				}
			}
			after(l)
			return nil
		}}
}

// readDay reads a day as the bundle writes one, and says whether it is after today.
func readDay(day string, now time.Time) (time.Time, bool) {
	t, err := time.Parse(time.DateOnly, day)
	return t, err == nil && day > now.UTC().Format(time.DateOnly)
}
