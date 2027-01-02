package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
	"ritueel.id/ritueel/internal/wanted"
)

// What the words for a person read: ritueel alone, keys, cards and files (record 0022, rules 2 and 5). They find the
// folders as record 0020, rule 9 says, judge each bundle with package status, open no key and change nothing.

// The states of a folder, as the member "state" has them.
const (
	folderRead       = "read"
	folderMissing    = "missing"
	folderNoKeys     = "no-keys"
	folderNotJudged  = "not-judged"
	folderUnreadable = "unreadable"
)

// The states of the list of owners, as the member "list_state" has them.
const (
	listRead    = "read"
	listMissing = "missing"
	listDamaged = "damaged"
	listNewer   = "newer"
)

// The codes of the warnings of these words.
const (
	warnListMissing    = "list-missing"
	warnListDamaged    = "list-damaged"
	warnListNewer      = "list-newer"
	warnFolderLeftOut  = "folder-left-out"
	warnPlanUnreadable = "plan-unreadable"
)

// noHomeMessage is the usage error of a run that has no folder to look at.
const noHomeMessage = "this program does not know your home folder, so it cannot find the list of your owners: give a folder with --dir DIR"

// looked is what one run read.
type looked struct {
	now    time.Time
	owners []ownerLook
	// here is true when the folder is the one in which the person stands.
	here bool
	// list is nil when the list was not looked at: with --dir, or in a bundle.
	list *listLook
}

type listLook struct {
	path, place, state string
	// why says why a list cannot be used.
	why  string
	list *owners.List
	left []owners.LeftOut
}

type ownerLook struct {
	name, github string
	bundles      []bundleLook
	plan         *owners.Plan
	// planFault says why the file of a plan cannot be read.
	planFault string
}

type bundleLook struct {
	path, state string
	// err is why a folder is missing, cannot be read or is no bundle.
	err error
	// name is the name of the person or the company, and kind the kind of key, "" when neither is known.
	name  string
	kind  guide.KeyType
	res   *status.Result
	cards []heldCard
	left  []thing
}

// What a card holds, as the member "holds" has it.
const (
	holdsPublished    = "published-main-key"
	holdsStandby      = "standby-main-key"
	holdsReplaced     = "replaced-main-key"
	holdsFormer       = "revoked-main-key"
	holdsRootKey      = "root-key"
	holdsSign         = "sign"
	holdsAuthenticate = "authenticate"
	holdsEncrypt      = "encrypt"
)

// heldCard is one card as one bundle knows it.
type heldCard struct {
	serial, name string
	kind         wanted.CardKind
	holds        []string
	// listed is true when the bundle has no name for the card and the name is the one of the list. It can be shown, and
	// proves nothing.
	listed bool
	// lost is true when the bundle records that keys of the card were revoked. unknown is true when what the card holds
	// cannot be read.
	lost, unknown bool
}

// lookAround reads the folder of --dir, or else the bundle in which the person stands, or else every folder of the list.
func lookAround(ctx context.Context, c *Call) (*looked, error) {
	l := &looked{now: c.Env.Now()}
	dir := c.Global.Dir
	if dir == "" {
		here, err := bundleHere()
		if err != nil {
			return nil, err
		}
		if here {
			dir, l.here = ".", true
		}
	}
	if dir != "" {
		b, err := lookAt(ctx, dir, l.now)
		if err != nil {
			return nil, err
		}
		if b.err != nil { // the person named this one folder, so there is nothing else to show
			return nil, b.err
		}
		l.owners = []ownerLook{{name: cmp.Or(b.name, folderName(dir)), bundles: []bundleLook{b}}}
		return l, nil
	}
	if c.Env.Home == "" {
		return nil, UsageError{Msg: noHomeMessage}
	}
	return l, l.lookAtList(ctx, c.Env.Home, c.Env.ConfigDir)
}

// folderName is the name of a folder that may be given as ".".
func folderName(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return filepath.Base(dir)
}

// lookAtList reads the list and each folder in it. When there is no list that can be used, it looks at the folders in the
// default place, and says so. It writes no new list: these words change nothing.
func (l *looked) lookAtList(ctx context.Context, home, settings string) error {
	store, err := owners.Open(home, settings)
	if err != nil {
		return err
	}
	at := &listLook{path: store.ListPath(), place: store.DataPath(), state: listRead}
	l.list = at
	at.list, err = store.Read()
	var damaged *owners.Damaged
	switch {
	case err == nil:
	case errors.Is(err, owners.ErrMissing):
		at.state = listMissing
	case errors.Is(err, owners.ErrNewer):
		at.state, at.why = listNewer, err.Error()
	case errors.As(err, &damaged):
		at.state, at.why = listDamaged, damaged.Why
	default:
		return fmt.Errorf("the list of your owners: %w", err)
	}
	if at.list == nil {
		if at.list, at.left, err = store.Rebuild(); err != nil {
			return fmt.Errorf("look for keys in %s: %w", at.place, err)
		}
	}
	for _, o := range at.list.Owners {
		owner := ownerLook{name: o.Name, github: o.GitHub}
		for _, path := range o.Bundles {
			b, err := lookAt(ctx, path, l.now)
			if err != nil {
				return err
			}
			for i, c := range b.cards { // a card without a file in the bundle can have a name in the list
				if known, ok := at.list.Card(c.serial); ok && c.name == "" {
					b.cards[i].name, b.cards[i].listed = known.Name, known.Name != ""
				}
			}
			owner.bundles = append(owner.bundles, b)
		}
		plan, err := store.ReadPlan(o)
		if err != nil && !errors.Is(err, owners.ErrMissing) {
			owner.planFault = err.Error()
		}
		owner.plan = plan
		if b, _ := owner.goalStart(); b != nil { // the plan says what is left: that the folder holds no key yet is no thing of its own
			b.left = slices.DeleteFunc(b.left, saidByPlan)
		}
		l.owners = append(l.owners, owner)
	}
	return nil
}

// lookAt reads one folder. The error is only of a run that was stopped: a folder that cannot be read has its own fault.
func lookAt(ctx context.Context, path string, now time.Time) (bundleLook, error) {
	b := bundleLook{path: path, state: folderRead}
	fsys, err := fsx.OpenFS(path)
	if err != nil {
		b.state, b.err = folderUnreadable, err
		if errors.Is(err, fs.ErrNotExist) {
			b.state = folderMissing
		}
		return b, nil
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	settings, settingsErr := owners.Look(fsys)
	if settingsErr == nil && settings.Name != "" {
		b.name, b.kind = settings.Name, guide.KeyRoot
		switch {
		case settings.Personal:
			b.kind = guide.KeyGPG
		case wanted.IsSoftware(fsys):
			b.kind = guide.KeySoftware
		}
	}
	b.res, err = status.Run(ctx, fsys, now)
	switch {
	case ctx.Err() != nil:
		return b, ctx.Err()
	case errors.Is(err, status.ErrNotPersonal):
		b.state = folderNotJudged
		return b, nil
	case errors.Is(err, history.ErrNotBundle): // in the list it holds no keys, and as the folder of --dir it is an error
		b.state, b.err = folderNoKeys, err
		return b, nil
	case err != nil:
		b.state, b.err = folderUnreadable, err
		return b, nil
	}
	switch h := b.res.History; {
	case b.res.Company != nil:
		b.kind, b.name = guide.KeyRoot, cmp.Or(b.res.Company.State.Name, b.name)
	case b.res.Key != nil:
		b.kind = guide.KeyGPG
	case errors.Is(settingsErr, fs.ErrNotExist) && h != nil && h.Records == 0 && len(b.res.Findings) == 0:
		b.state = folderNoKeys
		return b, nil
	}
	if b.cards, err = b.heldCards(ctx, fsys, now); err != nil {
		return b, err
	}
	b.left, err = b.whatIsLeft(ctx, fsys, now)
	return b, err
}

// heldCards are the cards that the bundle knows, by their names: those of its card files, and those that only its history
// names. What a card holds is what the ceremonies say, never what the card file wishes.
func (b *bundleLook) heldCards(ctx context.Context, fsys fsx.FS, now time.Time) ([]heldCard, error) {
	var cards []heldCard
	names, err := wanted.ListCardNames(fsys)
	if err != nil {
		names = nil // a folder without card files has none; apply says what is wrong with one that cannot be read
	}
	for _, name := range names {
		if c, err := wanted.LoadCard(fsys, name); err == nil {
			cards = append(cards, heldCard{serial: c.SerialKey(), name: name, kind: c.Kind})
		}
	}
	switch {
	case b.res.Company != nil:
		cards = companyCards(cards, b.res.Company.State)
	case b.res.Key != nil:
		st, err := personalstate.Read(ctx, fsys)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil { // status has just read it, so another program is writing: nothing is said about what a card holds
			for i := range cards {
				cards[i].unknown = true
			}
			break
		}
		cards = personalCards(cards, fsys, st, b.res, now)
	}
	slices.SortStableFunc(cards, func(a, b heldCard) int { return cmp.Compare(a.name, b.name) })
	return cards, nil
}

// bySerial returns the card with the serial, which it adds with the name when it is not there.
func bySerial(cards *[]heldCard, serial, name string) *heldCard {
	key := wanted.SerialKey(serial)
	i := slices.IndexFunc(*cards, func(c heldCard) bool { return c.serial == key })
	if i < 0 {
		*cards = append(*cards, heldCard{serial: key, name: name})
		i = len(*cards) - 1
	}
	return &(*cards)[i]
}

func companyCards(cards []heldCard, st *ceremony.CompanyState) []heldCard {
	for _, k := range st.Keys {
		i := slices.IndexFunc(cards, func(c heldCard) bool { return c.name == k.Card })
		if i < 0 { // the record names the card, and its card file with the serial number is gone
			cards = append(cards, heldCard{name: k.Card, kind: wanted.CardRoot})
			i = len(cards) - 1
		}
		cards[i].holds = append(cards[i].holds, holdsRootKey)
	}
	return cards
}

func personalCards(cards []heldCard, fsys fsx.FS, st *personalstate.State, res *status.Result, now time.Time) []heldCard {
	if st.Facts != nil {
		for id := range st.Facts.Cards {
			bySerial(&cards, id.Serial, id.Name)
		}
	}
	written, err := st.WrittenCards(fsys)
	for _, serial := range written {
		bySerial(&cards, serial, "")
	}
	for _, k := range st.MainKeys {
		if k.CardSerial == "" {
			continue
		}
		c, what := bySerial(&cards, k.CardSerial, ""), holdsPublished
		switch {
		case k.Revoked || k.Role == personalstate.RoleFormer:
			what = holdsFormer
		case k.Role == personalstate.RoleStandby:
			what = holdsStandby
		case k.Role == personalstate.RoleReplaced:
			what = holdsReplaced
		}
		c.kind = cmp.Or(c.kind, wanted.CardRoot)
		c.holds = append(c.holds, what)
	}
	for i := range cards {
		c := &cards[i]
		subkeys, subErr := st.CardSubkeys(fsys, c.serial, now)
		switch {
		case subErr == nil, errors.Is(subErr, personalstate.ErrNoSuchCard), errors.Is(subErr, personalstate.ErrRootCard), errors.Is(subErr, personalstate.ErrNothingToRevoke):
		default:
			c.unknown = true
		}
		for _, s := range subkeys {
			if !slices.Contains(c.holds, s.Capability) {
				c.holds = append(c.holds, s.Capability)
			}
		}
		if slices.ContainsFunc(res.Cards, func(k status.CardKey) bool { return !k.Waits && wanted.SerialKey(k.Serial) == c.serial }) {
			c.holds = append(c.holds, holdsEncrypt)
		}
		c.lost = st.LostCard(c.serial)
		c.unknown = c.unknown || err != nil
	}
	return cards
}

// one is a card of all bundles together: the same serial number is the same card (record 0020, rule 13).
type oneCard struct {
	serial, name, colour string
	// look and note say how the card looks, as the person said it. Only the list has them.
	look, note string
	kind       wanted.CardKind
	held       []heldBy
}

type heldBy struct {
	owner, path string
	bundle      *bundleLook
	card        heldCard
}

// cards joins the cards of all bundles with what the list has for them. Where the names differ, that of a bundle is right.
func (l *looked) cards() []oneCard {
	var out []oneCard
	for i := range l.owners {
		o := &l.owners[i]
		for j := range o.bundles {
			b := &o.bundles[j]
			for _, c := range b.cards {
				at := slices.IndexFunc(out, func(x oneCard) bool { return c.serial != "" && x.serial == c.serial })
				if at < 0 {
					out = append(out, oneCard{serial: c.serial})
					at = len(out) - 1
				}
				x := &out[at]
				x.name, x.kind = cmp.Or(x.name, c.name), cmp.Or(x.kind, c.kind)
				x.held = append(x.held, heldBy{owner: o.name, path: b.path, bundle: b, card: c})
			}
		}
	}
	if l.list == nil {
		return out
	}
	for _, c := range l.list.list.Cards {
		at := slices.IndexFunc(out, func(x oneCard) bool { return x.serial == c.Serial })
		if at < 0 {
			out = append(out, oneCard{serial: c.Serial})
			at = len(out) - 1
		}
		x := &out[at]
		x.colour, x.look, x.note = c.Colour, c.Look, c.Note
		// two bundles can call one card by two names, and the list says which one the person uses
		used := len(x.held) == 0 || slices.ContainsFunc(x.held, func(h heldBy) bool { return h.card.name == c.Name })
		if c.Name != "" && (used || x.name == "") {
			x.name = c.Name
		}
	}
	return out
}
