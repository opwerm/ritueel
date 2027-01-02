package app

import (
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/window"
)

// This file is what the goals for keys that are there have in common: the wish and its plan as ui/src/app/engine/changes.ts has
// them, and the facts that the sheets of the keys and of the cards are drawn from. A goal of it is a [keyJob] in a file of its own.

// ChangesWant is a wish about keys or cards that are there.
type ChangesWant struct {
	Goal    string `json:"goal"`
	Card    string `json:"card,omitempty"`
	Key     string `json:"key,omitempty"`
	Place   string `json:"place,omitempty"`
	Account string `json:"account,omitempty"`
	Service string `json:"service,omitempty"`
	Way     string `json:"way,omitempty"`
}

// The goals of a [ChangesWant] that this package names.
const (
	wantLostCard = "lost-card"
	wantAddCard  = "add-card"
	wantRenew    = "renew"
	// wantFoundKeys is the wish of "Keys we found" on the Publish page: its key is the page.
	wantFoundKeys = "found-keys"
)

// readChange reads a [ChangesWant]. ok is false for another wish.
func readChange(m window.Message) (w ChangesWant, ok bool) {
	err := m.Read(&w)
	return w, err == nil && w.Goal != ""
}

// ChangesPreview is the plan of a change, before anything starts.
type ChangesPreview struct {
	Lead     string          `json:"lead"`
	Warn     string          `json:"warn,omitempty"`
	NotBuilt string          `json:"notBuilt,omitempty"`
	Rows     List[ChangeRow] `json:"rows"`
	Ready    string          `json:"ready"`
	Who      List[Who]       `json:"who"`
	Guide    *Link           `json:"guide,omitempty"`
	CanStart bool            `json:"canStart"`
	Why      string          `json:"why,omitempty"`
}

// canStart reports whether the plan can be started.
func (p ChangesPreview) canStart() bool { return p.CanStart }

// ChangeRow is one part of the plan of a change.
type ChangeRow struct {
	Title string `json:"title"`
	Does  string `json:"does"`
}

// Who is what somebody must do.
type Who struct {
	Owner string `json:"owner,omitempty"`
	Text  string `json:"text"`
}

const notPublished = "ritueel does not publish your keys in this window yet. You do that yourself at the end."

// cannot is a plan that can be read and not be started. why says it in one sentence.
func (p ChangesPreview) cannot(why string) ChangesPreview {
	p.CanStart, p.Why = false, why
	return p
}

// unbuilt is the plan of a wish of the pages for which this version has no goal. ok is false for a wish that is none of them.
func unbuilt(wish window.Message) (ChangesPreview, bool) {
	w, ok := readChange(wish)
	what := map[string]string{
		"card-up": "Bringing a card up to date", "replace": "A new key", "end": "Ending an old key",
		"stolen": "A stolen key", "sign": "Signing for a service", "practise": "Practising",
	}[w.Goal]
	if !ok || what == "" {
		return ChangesPreview{}, false
	}
	why := what + " is not built in this window yet."
	return ChangesPreview{Lead: why, NotBuilt: why}.cannot(why), true
}

// keyJob is a job for keys that are there. Before its plan or its steps are asked for, it finds the bundle that its wish is about.
type keyJob interface {
	Job
	// find takes the facts of every bundle and returns those of the bundle of the wish. A wish about a key or a card that is not
	// there is a window.ErrNotNow.
	find(s sight) (*Facts, error)
}

// sight is what a wish about keys that are there is read from.
type sight struct {
	bundles []*Facts
	// cardID is the ID that the page has for a card, and owner the ID of the owner of a bundle folder.
	cardID func(c CardFacts) string
	owner  func(dir string) string
	s      *Sitting
}

// sight is what stands there now. The caller holds the lock.
func (s *Sitting) sight() sight {
	var book Book
	if s.facts != nil {
		book = s.facts.Book
	}
	return sight{s: s, bundles: s.bundles, cardID: func(c CardFacts) string { return s.cards.idOf(c.Serial) }, owner: func(dir string) string {
		i := slices.IndexFunc(book.Owners, func(o BookOwner) bool { return slices.Contains(o.Bundles, dir) })
		if i < 0 {
			return ""
		}
		return book.Owners[i].ID
	}}
}

// gpgKeyID is the ID of the main key of an owner, as the sheet of the key has it in its address.
func gpgKeyID(owner string) string { return owner + "/main" }

// mainCards are the root cards with the main keys, the published one first.
func (f *Facts) mainCards() []string {
	return slices.DeleteFunc([]string{f.Published, f.Standby}, func(n string) bool { return n == "" })
}

// dayCards are the day-to-day cards that hold keys that are valid, in the order of their names.
func (f *Facts) dayCards() (out []string) {
	for name, c := range f.Cards {
		if c.Keys && name != f.Published && name != f.Standby {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, strings.Compare)
	return out
}

// oldDayCards are the day-to-day cards with keys under the main key that a new pair replaced, in the order of their names.
func (f *Facts) oldDayCards() (out []string) {
	for name, c := range f.Cards {
		if c.Old && !c.Keys {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, strings.Compare)
	return out
}

// oldStandby is the card of the standby of the main key that a new pair replaced, "" for none.
func (f *Facts) oldStandby() string {
	if f.Pair == nil || f.Pair.Standby == "" {
		return ""
	}
	return f.Labels[f.Pair.Standby]
}

/* ---- the sheets ---- */

// ChangesView are the facts that the sheets of the keys and of the cards are written from.
type ChangesView struct {
	Today     CalendarDay        `json:"today"`
	TodayText string             `json:"todayText"`
	Keys      List[KeyFacts]     `json:"keys"`
	Cards     List[CardSheet]    `json:"cards"`
	NextDay   Thing              `json:"nextDay"`
	Folders   List[ListedFolder] `json:"folders"`
	Settings  string             `json:"settings"`
	Backups   List[string]       `json:"backups"`
	Done      List[Who]          `json:"done"`
	// Found is the folder that "Use my keys on another computer" looks at, and Refused why one was not taken.
	Found   *FoundKeys `json:"found,omitempty"`
	Refused string     `json:"refused,omitempty"`
	// Off is the folder that "Take this folder off the list" is about.
	Off *FolderOff `json:"off,omitempty"`
}

// CalendarDay is a day in the calendar. The month counts from 1.
type CalendarDay struct {
	Year  int `json:"year"`
	Month int `json:"month"`
	Day   int `json:"day"`
}

// KeyFacts are the facts of one key.
type KeyFacts struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Way   string `json:"way"`
	Place string `json:"place"`
	Title string `json:"title"`
	// Address is the release address of a software key.
	Address      string             `json:"address,omitempty"`
	Names        List[string]       `json:"names"`
	Things       List[Thing]        `json:"things"`
	Until        string             `json:"until"`
	RenewBy      string             `json:"renewBy"`
	Fingerprints List[NamedText]    `json:"fingerprints"`
	Out          List[string]       `json:"out"`
	Cards        List[KeyCard]      `json:"cards"`
	Places       List[ChangedPlace] `json:"places"`
	// Cloud is set for a key in AWS KMS: where it is, for the person's own screen.
	Cloud *KeyCloud `json:"cloud,omitempty"`
	// End is the day of the end of an old key. FixedDay is true when this program cannot change it.
	End      *KeyEnd `json:"end,omitempty"`
	FixedDay bool    `json:"fixedDay,omitempty"`
}

// KeyCloud is where a key in AWS KMS is.
type KeyCloud struct {
	Account       string `json:"account"`
	Region        string `json:"region"`
	ReplicaRegion string `json:"replicaRegion"`
	// Name, Key and SigningRole are of a signing key of a software key: its name, its ARN and the role that signs with it.
	Name        string `json:"name,omitempty"`
	Key         string `json:"key,omitempty"`
	SigningRole string `json:"signingRole,omitempty"`
}

// KeyEnd is the day after which an old key can end.
type KeyEnd struct {
	Day  CalendarDay `json:"day"`
	Text string      `json:"text"`
	Due  bool        `json:"due"`
}

// NamedText is a text under a name.
type NamedText struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// KeyCard is a root card of a key.
type KeyCard struct {
	ID     string       `json:"id"`
	Name   string       `json:"name"`
	Others List[string] `json:"others"`
}

// ChangedPlace is a place where a new key can be made. This version has one: root cards, for the main keys of a GPG key.
type ChangedPlace struct {
	Place string `json:"place"`
	Thing Thing  `json:"thing"`
}

// CardSheet are the facts of one card.
type CardSheet struct {
	ID     string        `json:"id"`
	Keys   List[KeyLink] `json:"keys"`
	Owners List[string]  `json:"owners"`
	Gone   *Gone         `json:"gone,omitempty"`
	Lost   *WouldEnd     `json:"lost,omitempty"`
}

// KeyLink is a key on a card, with the ID of its sheet.
type KeyLink struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Gone is why a card holds no valid key.
type Gone struct {
	Why string `json:"why"`
	Day string `json:"day"`
}

// WouldEnd is what the loss of a card would take.
type WouldEnd struct {
	Keys  int    `json:"keys"`
	Cards string `json:"cards"`
	// Root is set for a root card: its loss is another goal than that of a day-to-day card.
	Root bool `json:"root,omitempty"`
}

// bothSheets is the sheet of a card that holds keys of two bundles: its loss takes all of them. Either can be nil. A sheet without a key,
// of a key that ended, says nothing while the other has one. A key that both name, from two copies of one folder, is there once.
func bothSheets(a, b *CardSheet) *CardSheet {
	switch {
	case a == nil || len(a.Keys) == 0 && b != nil:
		return b
	case b == nil || len(b.Keys) == 0:
		return a
	}
	more := slices.DeleteFunc(slices.Clone(b.Keys), func(k KeyLink) bool {
		return slices.ContainsFunc(a.Keys, func(had KeyLink) bool { return had.ID == k.ID })
	})
	out := *a
	out.Keys = slices.Concat(a.Keys, more)
	switch {
	case a.Lost == nil:
		out.Lost = b.Lost
	case b.Lost != nil:
		lost := *a.Lost
		lost.Keys += b.Lost.Keys - (len(b.Keys) - len(more))
		out.Lost = &lost
	}
	return &out
}

// changesView draws the sheets from the bundles. It is nil while no bundle has main keys on cards. The caller holds the lock.
func (s *Sitting) changesView() *ChangesView {
	if s.facts == nil {
		return nil
	}
	now := s.cfg.Now()
	at := s.sight()
	v := &ChangesView{Today: CalendarDay{Year: now.Year(), Month: int(now.Month()), Day: now.Day()}, TodayText: dayText(now)}
	sheets := map[string]*CardSheet{}
	for _, f := range s.bundles {
		owner := at.owner(f.Dir)
		// another card can have the same name in another folder, and its keys are not those of this one
		ours := func(name string) bool {
			k, ok := s.facts.Book.card(f.Cards[name].Serial)
			return ok && k.Name == name
		}
		if owner != "" && f.Company != nil {
			key, roots := rootSheet(f, owner, at)
			v.Keys = append(v.Keys, key)
			for name, sheet := range roots {
				if ours(name) {
					sheets[name] = bothSheets(sheets[name], sheet)
				}
			}
		}
		if owner != "" && f.hasSoftwareKeys() {
			keys, software := softwareSheets(f, owner, at)
			v.Keys = append(v.Keys, keys...)
			for name, sheet := range software {
				if ours(name) {
					sheets[name] = bothSheets(sheets[name], sheet)
				}
			}
		}
		if owner == "" || f.Published == "" {
			continue
		}
		main := KeyFacts{ID: gpgKeyID(owner), Kind: "top", Way: wayGPG, Place: placeCards, Names: f.mainCards(), Until: f.Until, RenewBy: renewBy(f.dayUntil())}
		for _, name := range f.mainCards() {
			c := f.Cards[name]
			main.Things = append(main.Things, f.thing(name))
			main.Cards = append(main.Cards, KeyCard{ID: at.cardID(c), Name: name})
			if p := f.Prints[name]; p != "" {
				main.Fingerprints = append(main.Fingerprints, NamedText{Name: name, Text: spaced(p)})
			}
			sheet := &CardSheet{ID: at.cardID(c), Keys: List[KeyLink]{{ID: main.ID, Text: "Your GPG key"}},
				Lost: &WouldEnd{Keys: 1, Cards: "A new root card takes its place.", Root: true}}
			// A card can hold a root key of a certificate root as well. The GPG key stands first, whichever folder was read first.
			if ours(name) {
				sheets[name] = bothSheets(sheet, sheets[name])
			}
		}
		// a new pair of main keys, when no other replacement goes on
		if f.Pair == nil && (f.Brought == nil || f.Brought.Ended) && f.Ended[f.Published] == "" {
			main.Places = List[ChangedPlace]{{Place: placeCards, Thing: Thing{Name: freeRootName(f), Kind: KindCard, Role: RoleRoot, Colour: colourOf(RoleRoot, 0)}}}
		}
		v.Keys = append(v.Keys, main)
		if b := f.Brought; b != nil && !b.Ended {
			old := KeyFacts{ID: owner + broughtKeyID, Kind: broughtTile, Way: wayGPG, Place: fromFile, Names: List[string]{"old key"},
				Things: List[Thing]{broughtThing()}, FixedDay: true, Fingerprints: List[NamedText]{{Name: "old key", Text: spaced(b.Fingerprint)}}}
			if !b.Day.IsZero() {
				y, m, d := b.Day.UTC().Date()
				old.End = &KeyEnd{Day: CalendarDay{Year: y, Month: int(m), Day: d}, Text: dayText(b.Day.UTC()), Due: !s.cfg.Now().Before(b.Over)}
			}
			v.Keys = append(v.Keys, old)
		}
		for name, c := range f.Cards {
			if c.Lost && ours(name) {
				sheets[name] = &CardSheet{ID: at.cardID(c), Gone: &Gone{Why: "lost", Day: ""}}
			}
		}
		for _, name := range f.dayCards() {
			id := owner + "/" + name
			v.Keys = append(v.Keys, KeyFacts{ID: id, Kind: "day", Way: wayGPG, Place: placeCards, Names: List[string]{name}, Things: List[Thing]{f.thing(name)},
				Until: f.dayUntil(), RenewBy: renewBy(f.dayUntil())})
			if ours(name) {
				sheets[name] = &CardSheet{ID: at.cardID(f.Cards[name]), Keys: List[KeyLink]{{ID: id, Text: "Your keys on " + name}}, Lost: &WouldEnd{Keys: 1}}
			}
		}
		// A report of a loss says what to type: the window does not end the keys of these cards itself.
		for _, name := range f.oldDayCards() {
			id := owner + "/" + name
			v.Keys = append(v.Keys, KeyFacts{ID: id, Kind: "day", Way: wayGPG, Place: placeCards, Names: List[string]{name}, Things: List[Thing]{f.thing(name)}})
			if ours(name) {
				sheets[name] = &CardSheet{ID: at.cardID(f.Cards[name]), Keys: List[KeyLink]{{ID: id, Text: "Your keys under your old main key, on " + name}}, Lost: &WouldEnd{Keys: 1}}
			}
		}
	}
	if len(v.Keys) == 0 && s.opened == nil && s.refusedFolder == "" && s.off == nil && !s.offered {
		return nil
	}
	// in the order of the list of cards, so that the state is the same each time
	for _, k := range s.facts.Book.Cards {
		if c := sheets[k.Name]; c != nil && c.ID == s.cards.idOf(k.Serial) {
			v.Cards = append(v.Cards, *c)
		}
	}
	name := s.facts.Book.free("day", 1)
	if len(name) == 1 {
		v.NextDay = Thing{Name: name[0], Kind: KindCard, Role: RoleDay, Colour: colourOf(RoleDay, s.facts.Book.days())}
	}
	if s.opened != nil {
		found := s.opened.FoundKeys
		v.Found = &found
	}
	v.Refused = s.refusedFolder
	v.Folders, v.Off = s.listedFolders(), s.off
	return v
}

// days is how many day-to-day cards have a name.
func (b *Book) days() (n int) {
	for _, c := range b.Cards {
		if c.Role == RoleDay {
			n++
		}
	}
	return n
}

// dayUntil is the last day of the keys under the published key, "" while there are none.
func (f *Facts) dayUntil() string {
	if f.DayEnd.IsZero() {
		return ""
	}
	return dayText(f.DayEnd)
}

// renewBy is one month before the end of a key, "" for no end.
func renewBy(until string) string {
	t, err := time.Parse("2 Jan 2006", until)
	if err != nil {
		return ""
	}
	return dayText(t.AddDate(0, -1, 0))
}
