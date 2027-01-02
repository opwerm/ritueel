package appcmd

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// keeper is the [app.Keeper] on the list of owners and the files of unfinished plans (records 0020 and 0028).
type keeper struct {
	store *owners.Store
	now   func() time.Time
	// fault hears what could not be read and does not stop the app.
	fault func(error)

	mu sync.Mutex
	// planOwner is the folder name of the owner whose plan was read or written last, "" when there is none.
	planOwner string
	// practice is true for the list of practising, which holds no marks of the person. builtAgain is true once the person's own
	// list was built again in this run.
	practice, builtAgain bool
}

var _ app.Keeper = (*keeper)(nil)

// errBuiltAgain says that the list was built again, and what it does not know any more (record 0042, rule 6).
var errBuiltAgain = errors.New("the list of your owners was not there or damaged, so ritueel built it again from your folders. " +
	"If you marked a card “Never empty this card”, that mark is gone: set it again")

// The IDs of the goals that have a plan file here.
const (
	goalGPG      = "first-gpg"
	goalRoot     = "first-root"
	goalSign     = "sign-intermediate"
	goalAddCard  = "add-card"
	goalLostCard = "lost-card"
	goalRenew    = "renew"
	goalLostRoot = "lost-root"
	goalFound    = "found-keys"
	goalSoftware = "first-software"
)

// answersOf are the answers that the plan file keeps of a plan (record 0028). The goal of a lost card names the card first in
// its days, and the new card after it once the person wants one.
func answersOf(p app.Plan) guide.Answers {
	if a, ok := cloudAnswersOf(p); ok {
		return a
	}
	a := guide.Answers{Key: guide.KeyGPG, Place: guide.PlaceCards, Names: guide.Names{Root: p.Roots}}
	switch p.Goal {
	case goalRoot:
		a.Goal, a.Key = guide.GoalMakeRoot, guide.KeyRoot
	case goalSign:
		a.Goal, a.Key, a.Request, a.Service = guide.GoalSignIntermediate, guide.KeyRoot, p.Request, p.Service
	case goalSoftware: // its days are the card of the signing key, when the key lives on a card
		a.Goal, a.Key, a.Below = guide.GoalMakeSoftware, guide.KeySoftware, p.Below
		if len(p.Days) > 0 {
			a.Names.Signing = p.Days
		}
	case goalAddCard:
		a.Goal, a.Names.NewDaily = guide.GoalAddCard, p.Days
	case goalLostCard:
		a.Goal, a.Lost, a.DailyCards = guide.GoalLostCard, p.Days[0], 1
		a.Names.Daily, a.Names.NewDaily = p.Days[:1], p.Days[1:]
	case goalLostRoot: // its root cards are the lost one, the other one and the new one; its days are new cards
		a.Goal, a.Lost = guide.GoalLostCard, p.Roots[0]
		if p.Root {
			a.Key = guide.KeyRoot
		}
		// the first of the two root cards is that of the published key, which is lost when new day-to-day cards are due
		a.Names.Root = []string{p.Roots[1], p.Roots[0]}
		if len(p.Days) > 0 {
			a.Names.Root, a.DailyCards, a.Names.NewDaily = []string{p.Roots[0], p.Roots[1]}, len(p.Days), p.Days
		}
		if len(p.Roots) > 2 {
			a.Names.NewRoot = p.Roots[2]
		}
	case goalRenew: // the first of its cards is that which signs
		a.Goal = guide.GoalRenew
		if p.Root {
			a.Key = guide.KeyRoot
		}
	case goalReplaceRoot, goalEndRoot:
		rootKeyAnswers(p, &a)
	case goalEndBrought:
		broughtAnswers(p, &a)
	case goalNewPair:
		pairAnswers(p, &a)
	default:
		a.Goal, a.OldKey, a.DailyCards, a.Names.Daily = guide.GoalMakeGPG, !p.NoOldKey, len(p.Days), p.Days
	}
	return a
}

// planOf is the plan of the answers that a plan file holds, and false for one that the app cannot go on with.
func planOf(a guide.Answers) (app.Plan, bool) {
	if a.Place == guide.PlaceCloud {
		return cloudPlanOf(a)
	}
	if p, ok := broughtPlanOf(a); ok {
		return p, true
	}
	if p, ok := pairPlanOf(a); ok {
		return p, true
	}
	p := app.Plan{Roots: a.Names.Root}
	if a.Place != guide.PlaceCards || len(a.Names.Root) != 2 {
		return p, false
	}
	switch {
	case a.Goal == guide.GoalMakeSoftware:
		p.Goal, p.Below = goalSoftware, a.Below
		if a.Below == guide.PlaceCards {
			p.Days = a.Names.Signing
		}
	case a.Goal == guide.GoalMakeRoot:
		p.Goal = goalRoot
	case a.Goal == guide.GoalSignIntermediate && a.Request != "":
		p.Goal, p.Request, p.Service = goalSign, a.Request, a.Service
	case a.Goal == guide.GoalRenew && (a.Key == guide.KeyGPG || a.Key == guide.KeyRoot):
		p.Goal, p.Root = goalRenew, a.Key == guide.KeyRoot
	case a.Goal == guide.GoalMakeGPG && len(a.Names.Daily) > 0:
		p.Goal, p.Days, p.NoOldKey = goalGPG, a.Names.Daily, !a.OldKey
	case a.Goal == guide.GoalAddCard && a.Key == guide.KeyGPG && len(a.Names.NewDaily) == 1:
		p.Goal, p.Days = goalAddCard, a.Names.NewDaily
	case a.Goal == guide.GoalLostCard && a.Key == guide.KeyGPG && slices.Contains(a.Names.Daily, a.Lost) && len(a.Names.NewDaily) <= 1:
		p.Goal, p.Days = goalLostCard, append([]string{a.Lost}, a.Names.NewDaily...)
	case a.Goal == guide.GoalLostCard && (a.Key == guide.KeyGPG || a.Key == guide.KeyRoot) && slices.Contains(a.Names.Root, a.Lost):
		other := a.Names.Root[0]
		if other == a.Lost {
			other, p.Days = a.Names.Root[1], a.Names.NewDaily
		}
		p.Goal, p.Root, p.Roots = goalLostRoot, a.Key == guide.KeyRoot, []string{a.Lost, other}
		if a.Names.NewRoot != "" {
			p.Roots = append(p.Roots, a.Names.NewRoot)
		}
	case a.Key == guide.KeyRoot && (a.Goal == guide.GoalReplace || a.Goal == guide.GoalEnd):
		rootKeyPlan(a, &p)
	default:
		return p, false
	}
	return p, true
}

// list is the list, built again from the bundles when there is none or it is damaged.
func (k *keeper) list() (l *owners.List, damaged bool, err error) {
	l, err = k.store.Read()
	var broken *owners.Damaged
	if errors.As(err, &broken) || errors.Is(err, owners.ErrMissing) {
		l, _, err = k.store.Rebuild()
		// a person with no list and no folder never had a mark
		if err == nil && !k.practice && !k.builtAgain && (broken != nil || len(l.Owners) > 0) {
			k.builtAgain = true
			k.fault(errBuiltAgain)
		}
		return l, broken != nil, err
	}
	return l, false, err
}

// edit changes the list, and reads it again when another program changed it meanwhile.
func (k *keeper) edit(change func(*owners.List) error) (err error) {
	for range 3 {
		l, damaged, err2 := k.list()
		if err2 != nil {
			return err2
		}
		if err = change(l); err != nil {
			return err
		}
		if damaged {
			_, err = k.store.Restore(l, k.now())
		} else {
			err = k.store.Save(l)
		}
		if !errors.Is(err, owners.ErrChanged) && !errors.Is(err, owners.ErrBusy) {
			return err
		}
	}
	return err
}

// Read implements [app.Keeper].
func (k *keeper) Read() (app.Book, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	l, _, err := k.list()
	if err != nil {
		return app.Book{}, err
	}
	book := app.Book{BuiltAgain: k.builtAgain}
	kinds := map[string]wanted.CardKind{}
	for _, o := range l.Owners {
		book.Owners = append(book.Owners, app.BookOwner{ID: o.Folder, Name: o.Name, Bundles: slices.Clone(o.Bundles)})
		for _, dir := range o.Bundles {
			cardKinds(dir, kinds)
		}
	}
	for _, c := range l.Cards {
		serial, err := openpgpapp.ParseSerial(c.Serial)
		// how a card looks is kept also for a card that has no name yet
		if err == nil && (c.Look != "" || c.Note != "") {
			if book.Looks == nil {
				book.Looks = map[openpgpapp.Serial]app.Look{}
			}
			book.Looks[serial] = app.Look{Name: c.Look, Note: c.Note}
		}
		if err == nil && c.NeverEmpty {
			if book.NeverEmpty == nil {
				book.NeverEmpty = map[openpgpapp.Serial]bool{}
			}
			book.NeverEmpty[serial] = true
		}
		if err != nil || c.Name == "" {
			continue // a card with no name is shown as one that ritueel does not know
		}
		known := app.KnownCard{Serial: serial, Name: c.Name, Colour: c.Colour, Role: roleOf(c.Name, kinds[c.Serial])}
		if known.Colour == "" {
			known.Colour = map[string]string{app.RoleRoot: "blue", app.RoleDay: "rose"}[known.Role]
		}
		book.Cards = append(book.Cards, known)
	}
	book.Plan = k.plan(l)
	return book, nil
}

// cardKinds takes the kinds of the cards of a bundle, by serial number. A folder that cannot be read says nothing.
func cardKinds(dir string, into map[string]wanted.CardKind) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	names, err := wanted.ListCardNames(fsys)
	if err != nil {
		return
	}
	for _, name := range names {
		if c, err := wanted.LoadCard(fsys, name); err == nil {
			into[c.SerialKey()] = c.Kind
		}
	}
}

// signingCards is the start of the name of a signing card of a software key, which is a day-to-day card.
const signingCards = "sign-"

// roleOf is the role of a card. The kind of a test card does not say it, so there the name does. A card that no folder
// knows, with a name that is none of those that ritueel gives, has no role: the person named it.
func roleOf(name string, kind wanted.CardKind) string {
	switch {
	case kind == wanted.CardDayToDay:
		return app.RoleDay
	case kind == wanted.CardRoot:
		return app.RoleRoot
	case strings.HasPrefix(name, app.RoleDay), strings.HasPrefix(name, signingCards):
		return app.RoleDay
	case kind == "" && !strings.HasPrefix(name, app.RoleRoot):
		return app.RoleNew
	}
	return app.RoleRoot
}

// plan is the newest unfinished plan that the app can go on with, and nil when there is none.
func (k *keeper) plan(l *owners.List) *app.Plan {
	var newest *app.Plan
	k.planOwner = ""
	for _, o := range l.Owners {
		p, err := k.store.ReadPlan(o)
		if err != nil {
			if !errors.Is(err, owners.ErrMissing) {
				k.fault(err)
			}
			continue
		}
		kept, ok := planOf(p.Answers)
		if len(p.FoundKeys) > 0 { // the store holds them to the plan of that goal
			kept, ok = app.Plan{Goal: goalFound, FoundKeys: p.FoundKeys}, true
		}
		i := slices.IndexFunc(o.Bundles, func(dir string) bool { return filepath.Base(dir) == p.Bundle })
		if i < 0 || !ok || (newest != nil && !p.AgreedAt.After(newest.AgreedAt)) {
			continue
		}
		kept.Owner, kept.Dir, kept.AgreedAt = o.Name, o.Bundles[i], p.AgreedAt
		newest = &kept
		k.planOwner = o.Folder
	}
	return newest
}

// maxOwnerName is the most characters of the name of an owner in the list.
const maxOwnerName = 64

// serialLike is what a plan refuses in the name of a folder: it could be the serial number of a card.
var serialLike = regexp.MustCompile(`[0-9]{6}`)

// NewBundle implements [app.Keeper].
func (k *keeper) NewBundle(owner string) (dir string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if r := []rune(owner); len(r) > maxOwnerName {
		owner = strings.TrimSpace(string(r[:maxOwnerName]))
	}
	var above string
	err = k.edit(func(l *owners.List) error {
		o := l.Owner(owner)
		if o == nil {
			if o, err = l.AddOwner(owner); err != nil {
				return err
			}
		}
		base, name := o.Folder, o.Name
		if serialLike.MatchString(base) {
			base = "keys"
		}
		above = k.store.OwnerPath(*o)
		for n := 1; n <= 100; n++ {
			folder := base
			if n > 1 {
				folder += "-" + strconv.Itoa(n)
			}
			dir = filepath.Join(above, folder)
			if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err = l.AddBundle(name, dir); err == nil {
				return nil
			}
		}
		return errors.New("no name is free for the folder of the keys")
	})
	if err != nil {
		return "", err
	}
	return dir, os.MkdirAll(above, 0o700)
}

// AddBundle adds a folder with keys that lies elsewhere to the owner with the name, who is added when the list has none. The
// folder stays where it is. A card that the list knows stays as the list has it.
func (k *keeper) AddBundle(owner, dir string, cards []owners.Card) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if r := []rune(owner); len(r) > maxOwnerName {
		owner = strings.TrimSpace(string(r[:maxOwnerName]))
	}
	return k.edit(func(l *owners.List) error {
		if l.Owner(owner) == nil {
			if _, err := l.AddOwner(owner); err != nil {
				return err
			}
		}
		if err := l.AddBundle(owner, dir); err != nil {
			return err
		}
		for _, c := range cards {
			taken := slices.ContainsFunc(l.Cards, func(o owners.Card) bool { return o.Name == c.Name })
			if _, known := l.Card(c.Serial); known || taken {
				continue
			}
			if err := l.SetCard(c.Serial, c.Name, ""); err != nil {
				return err
			}
		}
		return nil
	})
}

// KeepCard implements [app.Keeper]. A name belongs to one card: the card that had it before loses it.
func (k *keeper) KeepCard(c app.KnownCard) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	serial := wanted.SerialKey(c.Serial.String())
	return k.edit(func(l *owners.List) error {
		for _, other := range slices.Clone(l.Cards) {
			if other.Name == c.Name && other.Serial != serial {
				if err := l.SetCard(other.Serial, "", other.Colour); err != nil {
					return err
				}
			}
		}
		return l.SetCard(serial, c.Name, c.Colour)
	})
}

// NameCard implements [app.Keeper]. The list has no role of a card: see [roleOf] for one that no folder knows.
func (k *keeper) NameCard(serial openpgpapp.Serial, name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := wanted.SerialKey(serial.String())
	return k.edit(func(l *owners.List) error {
		if err := l.NameCard(key, name); !errors.Is(err, owners.ErrNameTaken) {
			return err
		}
		return app.ErrNameTaken
	})
}

// ForgetCard takes the name from one card, as an ended plan does with a card that holds no finished key: once it is emptied it can
// be used again.
func (k *keeper) ForgetCard(serial openpgpapp.Serial) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := wanted.SerialKey(serial.String())
	return k.edit(func(l *owners.List) error {
		c, known := l.Card(key)
		if !known {
			return nil
		}
		return l.SetCard(key, "", c.Colour)
	})
}

// KeepLook implements [app.Keeper].
func (k *keeper) KeepLook(serial openpgpapp.Serial, look app.Look) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.edit(func(l *owners.List) error {
		return l.SetLook(serial.String(), look.Name, look.Note)
	})
}

// KeepNeverEmpty implements [app.Keeper]: the mark "Never empty this card" (record 0042). The word is held against the
// list as it is now.
func (k *keeper) KeepNeverEmpty(serial openpgpapp.Serial, on bool, typed, role string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.edit(func(l *owners.List) error {
		if on {
			return l.MarkNeverEmpty(serial.String())
		}
		return l.UnmarkNeverEmpty(serial.String(), typed, role)
	})
}

// ForgetCards drops the names of the cards, as a new practice does: the cards of an earlier one were emptied since. How
// they look stays: that is on the cards. A mark stays too: a person takes it away.
func (k *keeper) ForgetCards() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.edit(func(l *owners.List) error {
		l.Cards = slices.DeleteFunc(l.Cards, func(c owners.Card) bool { return c.Look == "" && c.Note == "" && !c.NeverEmpty })
		for i := range l.Cards {
			l.Cards[i].Name, l.Cards[i].Colour = "", ""
		}
		return nil
	})
}

// owner is the owner with the folder name.
func (k *keeper) owner(match func(owners.Owner) bool) (owners.Owner, error) {
	l, _, err := k.list()
	if err != nil {
		return owners.Owner{}, err
	}
	if i := slices.IndexFunc(l.Owners, match); i >= 0 {
		return l.Owners[i], nil
	}
	return owners.Owner{}, errors.New("the owner of the plan is not in the list")
}

// KeepPlan implements [app.Keeper].
func (k *keeper) KeepPlan(p app.Plan) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	o, err := k.owner(func(o owners.Owner) bool { return slices.Contains(o.Bundles, p.Dir) })
	if err != nil {
		return err
	}
	file, err := k.store.ReadPlan(o)
	if errors.Is(err, owners.ErrMissing) {
		file, err = &owners.Plan{}, nil
	}
	if err != nil {
		return err
	}
	file.AgreedAt, file.Bundle = p.AgreedAt, filepath.Base(p.Dir)
	file.Answers, file.FoundKeys = answersOf(p), p.FoundKeys
	if p.Goal == goalFound {
		file.Answers = owners.FoundKeysAnswers()
	}
	if err := k.store.SavePlan(o, file); err != nil {
		return err
	}
	k.planOwner = o.Folder
	return nil
}

// DropPlan implements [app.Keeper].
func (k *keeper) DropPlan() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.planOwner == "" {
		return nil
	}
	o, err := k.owner(func(o owners.Owner) bool { return o.Folder == k.planOwner })
	if err != nil {
		return err
	}
	file, err := k.store.ReadPlan(o)
	if err == nil {
		err = k.store.DropPlan(o, file)
	}
	if errors.Is(err, owners.ErrMissing) {
		err = nil
	}
	if err == nil {
		k.planOwner = ""
	}
	return err
}

// LookFolder reads what the person is told before a folder goes off the list: see package folderoff.
func (k *keeper) LookFolder(ctx context.Context, dir string) (*folderoff.Facts, error) {
	return folderoff.Look(ctx, k.store, dir)
}
