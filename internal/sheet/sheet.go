// Package sheet gives the facts of the sheet of a key and of a card, read from a bundle and nothing else. Nothing
// calls it yet: the app will.
//
// The JSON form is that of KeyFacts and CardFacts of the screens, with what the screens derive for themselves today:
// what signs what, the test mark, and what can be done with the key or card and whether that is built. What only the
// app knows (where the person put the cards, what the person ticked or saved, where a new key could be made) is left
// empty. Which card lacks a key that a renewal made is not said yet. It writes nothing, opens no card and no key file,
// and reads no clock of its own.
//
// Nothing is guessed. A bundle whose history does not hold, or whose files do not agree with it, gives no key and no
// card, and a sentence in [Facts.NotKnown]. A single fact that the bundle does not hold is the text [NotKnown].
package sheet

import (
	"context"
	"errors"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// NotKnown stands where the bundle does not say a fact.
const NotKnown = "not known"

// Owner is whose bundle is read. ID begins the id of each key. Name is set only when the app keeps keys of several
// owners.
type Owner struct{ ID, Name string }

// Facts are the sheets of one bundle.
type Facts struct {
	Keys  []Key  `json:"keys"`
	Cards []Card `json:"cards"`
	// NotKnown says in sentences what could not be read.
	NotKnown []string `json:"notKnown,omitempty"`
}

// Key is the facts of one key: KeyFacts of the screens.
type Key struct {
	ID string `json:"id"`
	// Kind is top, old, brought or day. An old key is one on a card that a new pair of main keys replaced.
	Kind  string `json:"kind"`
	Way   string `json:"way"`
	Place string `json:"place"`
	Owner string `json:"owner,omitempty"`
	// Title is the name of the root or of the project, and empty for a person's GPG key.
	Title   string `json:"title"`
	Address string `json:"address,omitempty"`
	// Names are of the cards or of the key, the published one first.
	Names        []string      `json:"names"`
	Things       []Thing       `json:"things"`
	Until        string        `json:"until"`
	RenewBy      string        `json:"renewBy"`
	Fingerprints []Fingerprint `json:"fingerprints"`
	// Out and Places are always empty: a bundle does not say them.
	Out    []string   `json:"out"`
	Cards  []KeyCard  `json:"cards"`
	Places []struct{} `json:"places"`
	// Under is a day-to-day card whose keys belong to the old main key.
	Under bool `json:"under,omitempty"`
	Test  bool `json:"test,omitempty"`
	// SignedBy is the id of the key that signed for this one, and Signs the ids of those that it signed for.
	SignedBy string   `json:"signedBy,omitempty"`
	Signs    []string `json:"signs"`
	Doings   []Doing  `json:"doings"`
}

// Thing is something that holds a key and can be drawn.
type Thing struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Role string `json:"role"`
}

// Fingerprint is the fingerprint of one key, by the name of its card or key.
type Fingerprint struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// KeyCard is a root card of a key, with what else it holds.
type KeyCard struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Others []string `json:"others"`
}

// Card is the facts of one card: CardFacts of the screens.
type Card struct {
	// ID is the name of the card.
	ID     string    `json:"id"`
	Keys   []CardKey `json:"keys"`
	Owners []string  `json:"owners"`
	Under  bool      `json:"under,omitempty"`
	Pin    *Pin      `json:"pin,omitempty"`
	// Lost is what a loss would take. It is set only when the program can answer a loss of this card.
	Lost   *Loss   `json:"lost,omitempty"`
	Doings []Doing `json:"doings"`
}

// CardKey is one key on a card.
type CardKey struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Pin says which PIN a card has and what it takes.
type Pin struct {
	Which    string `json:"which"`
	Shortest int    `json:"shortest"`
	Longest  int    `json:"longest"`
}

// Loss is what a loss of a card would take.
type Loss struct {
	Keys  int    `json:"keys"`
	Cards string `json:"cards"`
}

// Doing is one thing that a person may want to do, and whether the program does it today.
type Doing struct {
	// Do is renew, replace, end, publish, sign, add-card or lost-card.
	Do    string `json:"do"`
	Built bool   `json:"built"`
	// Why says what stands in the way, in one sentence, when it is not built.
	Why string `json:"why,omitempty"`
}

var (
	rootCardPin = Pin{Which: "root-card", Shortest: 6, Longest: 8}
	dayCardPin  = Pin{Which: "gpg", Shortest: 6, Longest: 127}
)

// Read reads the sheets of the bundle that fsys reads, at the time now. The only errors are those of the context.
func Read(ctx context.Context, fsys fsx.FS, now time.Time, owner Owner) (*Facts, error) {
	r := &reader{ctx: ctx, fsys: fsys, now: now.UTC(), owner: owner}
	out := r.read()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type reader struct {
	ctx   context.Context
	fsys  fsx.FS
	now   time.Time
	owner Owner
	facts Facts
}

// The sentences of what could not be read. None holds a byte of the bundle.
const (
	saysNoBundle = "This folder is not a bundle of ritueel."
	saysHistory  = "The history of this bundle does not hold, so nothing about its keys is known. ritueel check history says why."
	saysFiles    = "Files of this bundle are missing or are not the ones that its history names, so nothing about its keys is known."
	saysOpen     = "A ceremony stopped and is not closed. What it did is not shown."
	saysCardName = "The name of a root card is not known."
	// a signing key in the cloud key service is known, and this page has no place for it
	saysCloudSigning = "Your main key signed for a signing key in AWS KMS. This page does not show it yet. ritueel status names it."
)

func (r *reader) empty(why ...string) *Facts {
	return &Facts{Keys: []Key{}, Cards: []Card{}, NotKnown: why}
}

func (r *reader) note(sentence string) {
	if !slices.Contains(r.facts.NotKnown, sentence) {
		r.facts.NotKnown = append(r.facts.NotKnown, sentence)
	}
}

func (r *reader) read() *Facts {
	insp, err := history.Inspect(r.ctx, r.fsys)
	if errors.Is(err, history.ErrNotBundle) {
		return r.empty(saysNoBundle)
	}
	if err != nil || insp.Report == nil || !insp.Report.Clean() || insp.State == nil {
		return r.empty(saysHistory)
	}
	r.facts = *r.empty()
	if len(insp.State.Unfinished) > 0 {
		r.note(saysOpen)
	}
	var ok bool
	switch {
	case r.company(insp.State):
		ok = true
	case insp.State.NewestListed != nil:
		ok = r.root(insp.State.NewestListed)
	default:
		ok = r.person(insp)
	}
	if !ok {
		return r.empty(saysFiles)
	}
	return &r.facts
}

// id is the id of a key of the owner.
func (r *reader) id(tile string) string { return r.owner.ID + "/" + tile }

// add adds a key, with every list of it present.
func (r *reader) add(k Key) {
	k.Owner = r.owner.Name
	k.Out, k.Places = []string{}, []struct{}{}
	if k.Cards == nil {
		k.Cards = []KeyCard{}
	}
	if k.Signs == nil {
		k.Signs = []string{}
	}
	r.facts.Keys = append(r.facts.Keys, k)
}

// onCard puts a key on the card with the name, and makes the card when it is new.
func (r *reader) onCard(name string, pin Pin, key CardKey) *Card {
	i := slices.IndexFunc(r.facts.Cards, func(c Card) bool { return c.ID == name })
	if i < 0 {
		c := Card{ID: name, Keys: []CardKey{}, Owners: []string{}, Pin: &pin, Doings: []Doing{}}
		if r.owner.Name != "" {
			c.Owners = []string{r.owner.Name}
		}
		r.facts.Cards = append(r.facts.Cards, c)
		i = len(r.facts.Cards) - 1
	}
	c := &r.facts.Cards[i]
	if key.ID != "" && !slices.Contains(c.Keys, key) {
		c.Keys = append(c.Keys, key)
	}
	return c
}

// doing says whether the program does the goal today for a key of this kind in this place, as its own lists say.
func doing(do string, goal guide.GoalID, key guide.KeyType, place string) Doing {
	d := Doing{Do: do, Why: "This is not built yet."}
	g, ok := guide.GoalOf(goal)
	if !ok {
		return d
	}
	way, ok := g.Way(key)
	if !ok {
		return d
	}
	// The renewal of a software key, and the renewal with a key file, are built in `ritueel apply` only: the window
	// has no renewal for them. The limit of the way says so.
	applyOnly := goal == guide.GoalRenew && (key == guide.KeySoftware || guide.Place(place) == guide.PlaceFile)
	if slices.Contains(way.Built, guide.Place(place)) && !applyOnly {
		return Doing{Do: do, Built: true}
	}
	if way.Limit != "" {
		d.Why = way.Limit
	}
	return d
}

// day writes a time as the screens write a day.
func day(t time.Time) string {
	if t.IsZero() {
		return NotKnown
	}
	return t.UTC().Format("2 January 2006")
}

// earliest is the first of the times that are set, and the zero time when none is.
func earliest(times ...time.Time) time.Time {
	var out time.Time
	for _, t := range times {
		if !t.IsZero() && (out.IsZero() || t.Before(out)) {
			out = t
		}
	}
	return out
}

// settings are the wanted settings, nil when they cannot be read.
func (r *reader) settings() *wanted.Settings {
	s, err := wanted.LoadSettings(r.fsys)
	if err != nil {
		return nil
	}
	return s
}

// cardFiles are the card files that can be read.
func (r *reader) cardFiles() []*wanted.Card {
	names, err := wanted.ListCardNames(r.fsys)
	if err != nil {
		r.note("The card files cannot be read, so some cards are not shown.")
		return nil
	}
	var out []*wanted.Card
	for _, name := range names {
		card, err := wanted.LoadCard(r.fsys, name)
		if err != nil {
			r.note("A card file cannot be read, so a card may not be shown.")
			continue
		}
		out = append(out, card)
	}
	return out
}

// escaped is a text of the bundle that is shown.
func escaped(s string) string { return jsonset.Escape(s) }

// rootCardName is the name of the root card with the serial: the one of its adoption, else that of a card file. It is
// "" when neither says it.
func rootCardName(serial string, f *personalstate.Facts, files []*wanted.Card) string {
	key := wanted.SerialKey(serial)
	if f != nil {
		for s, sealed := range f.RootCards {
			if wanted.SerialKey(s) == key && sealed.Current != nil {
				return sealed.Current.Card
			}
		}
	}
	for _, c := range files {
		if c.Kind == wanted.CardRoot && c.SerialKey() == key {
			return c.Name
		}
	}
	return ""
}
