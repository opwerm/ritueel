package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// Keeper is what the app keeps between two programs: the list of owners with their bundles, the names of the cards, and the plan
// of the goal that is not finished. Nothing in it is trusted: what is done is read from the bundles. No error of it is shown.
type Keeper interface {
	Read() (Book, error)
	// NewBundle enters the owner and a new bundle of theirs into the list, and returns the folder for it. The folder does not
	// exist yet, and the one above it does.
	NewBundle(owner string) (dir string, err error)
	// KeepCard enters a card or changes its name.
	KeepCard(c KnownCard) error
	// KeepLook keeps how a card looks, as the person said it. The card needs no name for that.
	KeepLook(serial openpgpapp.Serial, look Look) error
	// KeepNeverEmpty sets the mark "never empty this card", or takes it away with the words that the person typed. The mark
	// is always in the person's own list. See [owners.Lock.UnmarkNeverEmpty].
	KeepNeverEmpty(serial openpgpapp.Serial, on bool, typed, role string) error
	// NameCard gives a card without a name its name, in the person's own list, and no role. A name that the list has for a
	// card, or a card that has one, is [ErrNameTaken].
	NameCard(serial openpgpapp.Serial, name string) error
	// KeepPlan keeps the plan of the goal in place of the one before it, and DropPlan forgets it.
	KeepPlan(p Plan) error
	DropPlan() error
}

// Book is what a [Keeper] holds.
type Book struct {
	Owners []BookOwner
	Cards  []KnownCard
	// Looks is how cards look, also cards without a name.
	Looks map[openpgpapp.Serial]Look
	// NeverEmpty are the cards that the person marked with "Never empty this card" (record 0042), also cards without a name.
	NeverEmpty map[openpgpapp.Serial]bool
	// BuiltAgain is true when the list was not there or damaged in this run, so that it came back without its marks.
	BuiltAgain bool
	// Plan is nil when no goal waits.
	Plan *Plan
}

// BookOwner is a person or an organisation with the folders of their bundles.
type BookOwner struct {
	ID, Name string
	Bundles  []string
}

// Look is how a card looks, as the person said it: the name of the cover on it, and their own words. It is kept in the
// list on this computer and goes nowhere else. Nothing is decided by it.
type Look struct {
	Name, Note string
}

// KnownCard is a card that has a name.
type KnownCard struct {
	Serial       openpgpapp.Serial
	Name, Colour string
	// Role is RoleRoot or RoleDay, and RoleNew for a card that the person named and that no role is known of.
	Role string
}

// card returns the card with the serial number.
func (b *Book) card(serial openpgpapp.Serial) (KnownCard, bool) {
	i := slices.IndexFunc(b.Cards, func(c KnownCard) bool { return c.Serial == serial })
	if i < 0 {
		return KnownCard{}, false
	}
	return b.Cards[i], true
}

// free are n names that no card has yet: root-a, root-b and so on.
func (b *Book) free(prefix string, n int) []string {
	var out []string
	for letter := 'a'; letter <= 'z' && len(out) < n; letter++ {
		name := prefix + "-" + string(letter)
		if !slices.ContainsFunc(b.Cards, func(c KnownCard) bool { return c.Name == name }) {
			out = append(out, name)
		}
	}
	return out
}

// Facts are what stands on the disk: the book, and the bundle of the goal. A goal reads from them what is done.
type Facts struct {
	Book Book
	// Publishes is true when this program has a Publish page: it has the network and a window.
	Publishes bool
	// Window is true when a window shows the goals, and false for a terminal.
	Window bool
	// Started is true when the bundle folder is there. Without it everything below is empty.
	Started bool
	// Open is the folder of a ceremony that was stopped and not closed yet, "" when there is none.
	Open string
	// Adopted is true when the old key is in the bundle. Test is true for a bundle of test keys.
	Adopted, Test bool
	// Brought is that key once another key took its place, and nil before and without one.
	Brought *BroughtKey
	// NoEarlier is true for the bundle of a person who had no key before: its root file lists no old one.
	NoEarlier bool
	// Name and Address are the person, as ritueel.yaml has them.
	Name, Address string
	// Until is the end of the published key, or of the adopted one while there is no other.
	Until string
	// DayEnd is the first end of a subkey under the published key, the zero time while there is none.
	DayEnd time.Time
	// Cards are the card files by their names.
	Cards map[string]CardFacts
	// Published and Standby are the names of the cards with the main keys, "" while there are none.
	Published, Standby string
	// former are the cards whose main key was the published one until it was ended and another took its place, with how many day-to-day
	// cards that key had.
	former map[string]int
	// Company is a made certificate root of a bundle of a root or of a company, on two cards or in a cloud key service, as the
	// renewal judges it. It is nil for a person's bundle and while no root is made.
	Company *ceremony.CompanyState
	// Labels are the names of the cards that hold the main keys, by the labels of the keys.
	Labels map[string]string
	// MainLabels are the labels of every main key that the history holds: a label names one key for ever.
	MainLabels []string
	// Pair is set while a new pair of main keys took the place of a published key that is not ended yet.
	Pair *ReplacedPair
	// underEnds are the ends of the published key and of the keys that it binds, which a new pair must not outlive.
	underEnds []time.Time
	// Ended are the labels of the main keys and of the root keys that were ended, by the names of their cards.
	Ended map[string]string
	// HalfEnded is the end of a key that stopped between its new files and its record: nil when none did. Everything else in the
	// facts is then as it was before that end, so the key still counts as one that signs. See halfended.go.
	HalfEnded *ceremony.StoppedRevoke
	// Sealed are the files of this bundle that the passphrase of the owner opens, oldest first. A certificate root on the cards
	// of the person's GPG key has none for these cards: see [lockedBundle].
	Sealed []SealedFile
	// Encrypted is true when the published key has its encryption key.
	Encrypted bool
	// Root is set for the bundle of a certificate root. Name is then the name of the root, "" while it has none.
	Root *RootFacts
	// Dir is the bundle folder, and Prints are the fingerprints of the main keys by the names of their cards.
	Dir    string
	Prints map[string]string
	// certificate is the public certificate of the published key, and trustSet the folder of the newest set of public files.
	certificate []byte
	trustSet    string
	// bornFiles are the names of the files that can end a key, of the birth that made the standby key.
	bornFiles []string
	// Software is set for the bundle of the GPG key of a software project: see software.go.
	Software *SoftwareFacts

	// what a plan of a goal is judged with
	now           func() time.Time
	env           ceremony.Env
	realRootCards bool
	// taken is true for the facts after the end of a plan took the files of a card back: see [Facts.without].
	taken bool
}

// RootFacts are what the bundle of a certificate root says beside its cards.
type RootFacts struct {
	// Cloud is true when the settings keep the keys of the root in a cloud key service.
	Cloud bool
	// Account, Region and ReplicaRegion say where the key of a root in a cloud key service is, for the person's own screen.
	Account, Region, ReplicaRegion string
	// Made is true once the two root keys were made.
	Made bool
	// Cards are the names of the root cards, as ritueel.yaml has them, and once the root is made those whose key signs.
	Cards []string
	// Until is the end of the certificates, and Certificates the file with both, in the bundle.
	Until, Certificates string
}

// starterName is the name in the starter ritueel.yaml: a root with it has no name yet.
const starterName = "Example"

// CardFacts is a card file with what the history says of the card.
type CardFacts struct {
	Serial openpgpapp.Serial
	Kind   wanted.CardKind
	// Ready is true when the card was adopted or set up, Keys when it has its day-to-day keys, and Loaded when it has the
	// newest encryption key.
	Ready, Keys, Loaded bool
	// Old is true when the card holds keys under the published key that a new pair replaced: they work until that key ends.
	// Keys stays false for them, so no goal takes them for keys of the new main key.
	Old bool
	// Lost is true when the keys of the card were ended.
	Lost bool
	// Day is true when the card file asks for the part of a day-to-day card, and Over when the keys on it were made under a main key
	// that was ended since, while another took its place: no new key goes on such a card.
	Day, Over bool
	// Blank is true when the journal proves that the card got no key and no secret of ritueel: see [Facts.blank].
	Blank bool
}

// SealedFile is a file that a passphrase opens. PIV is true for the secrets of a root card.
type SealedFile struct {
	Path string
	PIV  bool
}

// MainKeys reports whether the main keys on cards are made.
func (f *Facts) MainKeys() bool { return f.Published != "" }

// readFacts reads the bundle folder dir. A folder that is not there is a bundle that was not started, and a bundle that cannot be
// read or whose history is not clean is an error.
func readFacts(ctx context.Context, book Book, dir string) (*Facts, error) {
	f := &Facts{Book: book, Cards: map[string]CardFacts{}, Labels: map[string]string{}, Ended: map[string]string{}, former: map[string]int{}, Dir: dir, Prints: map[string]string{}}
	if dir == "" {
		return f, nil
	}
	disk, err := fsx.OpenFS(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, fmt.Errorf("app: the folder of the keys cannot be opened: %w", err)
	}
	defer func() { _ = disk.Close() }()
	fsys := disk
	f.Started = true
	data, err := fsx.ReadFile(fsys, wanted.SettingsPath)
	var settings *wanted.Settings
	if err == nil {
		settings, err = wanted.ParseSettings(wanted.SettingsPath, data)
	}
	if err != nil {
		if _, none := fsx.ReadDir(fsys, "history"); errors.Is(none, fs.ErrNotExist) {
			return f, nil // the program ended while it made the bundle: the files are written again
		}
		return nil, err
	}
	if p := settings.Person; p != nil {
		f.Name, f.Address = p.Name, p.Address
		f.Test = openpgp.HasTestMark(p.Name + " <" + p.Address + ">")
		f.NoEarlier = hasNoEarlierKey(fsys)
	}
	if settings.CertificateOnly() {
		f.Root = &RootFacts{Cloud: settings.KMS != nil}
		if k := settings.KMS; k != nil {
			f.Root.Account, f.Root.Region, f.Root.ReplicaRegion = k.Account, k.Region, k.ReplicaRegion
		}
		if settings.Name != starterName {
			f.Name = settings.Name
		}
		for _, k := range settings.RootKeys() {
			f.Root.Cards = append(f.Root.Cards, k.Card)
		}
		if root, err := wanted.LoadRoot(fsys, "x509"); err == nil {
			f.Test = root.Test
		}
	}
	if err := f.cards(fsys); err != nil {
		return nil, err
	}
	f.blank(fsys)
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	if len(insp.Unfinished) > 0 {
		f.Open = insp.Unfinished[0]
	}
	if insp.State == nil {
		// a run of revoke that stopped before its record: read without its files, so that it can be run again
		view, without, left := ceremony.LeftByRevoke(ctx, fsys)
		if left == nil {
			return nil, errors.New("app: the history of the bundle is not clean")
		}
		fsys, insp, f.HalfEnded = view, without, left
	}
	if f.Root != nil {
		if err := f.root(fsys, insp.State); err != nil {
			return nil, err
		}
		return f, nil
	}
	done, err := personalstate.ReadFacts(fsys, insp.State)
	if err != nil {
		return nil, err
	}
	f.sealed(done) // a root card can be ready before there is a key
	if !settings.Personal && wanted.IsSoftware(fsys) {
		return f, f.software(fsys, insp, done, settings)
	}
	if !settings.Personal {
		// the day of the judgement is that of the plan, so it is not asked here
		if root, err := ceremony.ReadCompanyState(fsys, insp.State, time.Time{}); err == nil && root.Made {
			f.company(root)
		}
		return f, nil
	}
	if done.Adoptions == 0 && done.FirstBirths == 0 {
		return f, nil
	}
	f.Adopted = done.Adoptions > 0
	// A ceremony that the program ended in may have left files that no record lists yet. They are passed over, and no
	// others: without this the program would not start, and nobody could close the ceremony.
	read := personalstate.ReadFromFacts
	if f.Open != "" {
		read = personalstate.ReadWhileOpen
	}
	st, err := read(fsys, insp, done)
	if err != nil {
		return nil, err
	}
	f.keys(st)
	f.brought(fsys, st)
	f.trustSet = st.SetDir
	for _, e := range done.BornBeside(f.labelOf(f.Standby)) {
		if i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Label == e.Label }); i >= 0 {
			f.bornFiles = append(f.bornFiles, st.MainKeys[i].Fingerprint+"."+e.Reason+".asc")
		}
	}
	return f, nil
}

// root reads which root cards are adopted, and whether the root keys are made.
func (f *Facts) root(fsys fsx.FS, st *history.State) error {
	adopted, err := personalstate.ReadRootCards(fsys, st)
	if err != nil {
		return err
	}
	for name, c := range f.Cards {
		if r := adopted[wanted.SerialKey(c.Serial.String())].Current; r != nil {
			c.Ready = true
			f.Cards[name] = c
			f.Sealed = append(f.Sealed, SealedFile{Path: r.File.Path, PIV: true})
		}
	}
	slices.SortFunc(f.Sealed, func(a, b SealedFile) int { return strings.Compare(a.Path, b.Path) })
	company, err := ceremony.ReadCompanyState(fsys, st, time.Now())
	if errors.Is(err, ceremony.ErrNotFirst) {
		return nil
	}
	if err != nil || !company.Made {
		return err
	}
	f.Root.Made, f.Root.Certificates = true, company.SetDir+"/"+trustset.CABundleFile
	f.company(company)
	if !f.Root.Cloud {
		// root_keys keeps the entry of a key that ended, and has one for a key that is not made yet
		f.Root.Cards = slices.DeleteFunc(f.Root.Cards, func(name string) bool { return f.rootKey(name) == nil })
	}
	var end time.Time
	for _, k := range company.Keys {
		if end.IsZero() || k.CertificateEnd.Before(end) {
			end = k.CertificateEnd
		}
	}
	f.Root.Until = end.UTC().Format("2 Jan 2006")
	return nil
}

// company takes over a certificate root that is made, and which of its keys were ended.
func (f *Facts) company(c *ceremony.CompanyState) {
	f.Company = c
	for _, k := range c.Revoked {
		f.Ended[k.Card] = k.Label
	}
}

// recorded are the labels of the keys on cards that a completed record holds, with their cards.
func (f *Facts) recorded() map[string]string {
	out := maps.Clone(f.Labels)
	if c := f.Company; c != nil {
		// a key that ended or was revoked holds its label for ever: its files stay under it
		for _, k := range c.Revoked {
			out[k.Label] = k.Card
		}
		for _, k := range c.Retired {
			out[k.Label] = k.Card
		}
		for _, k := range c.Keys {
			out[k.Label] = k.Card
		}
	}
	return out
}

// labelOf is the label of the main key on the card, "" for none.
func (f *Facts) labelOf(card string) string {
	for label, name := range f.Labels {
		if name == card {
			return label
		}
	}
	return ""
}

const cardDir = "want/cards"

// cards reads the card files.
func (f *Facts) cards(fsys fsx.FS) error {
	ents, err := fsx.ReadDir(fsys, cardDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok || fsx.HasTempPrefix(e.Name()) {
			continue
		}
		c, err := wanted.LoadCard(fsys, name)
		if err != nil {
			return err
		}
		serial, err := serialOf(c.Serial)
		if err != nil {
			return err
		}
		f.Cards[name] = CardFacts{Serial: serial, Kind: c.Kind, Day: slices.Contains(c.Applications, wanted.AppOpenPGP)}
	}
	return nil
}

// nameOf is the name of the card file with the serial number.
func (f *Facts) nameOf(serial openpgpapp.Serial) string {
	for name, c := range f.Cards {
		if c.Serial == serial {
			return name
		}
	}
	return ""
}

// ReplacedPair is the published key that a new pair replaced, with its standby, until it is ended.
type ReplacedPair struct {
	// Label is the label of the replaced key and Card its root card. Standby is the label of the standby that stood behind it,
	// "" for none. Day is the last day of the overlap.
	Label, Card, Standby string
	Day                  time.Time
}

// under takes over the ends of the published key k and of its keys that are not revoked. An encryption key that a newer one
// replaced ends as it is.
func (f *Facts) under(st *personalstate.State, k personalstate.MainKey) {
	if k.HasEnd {
		f.underEnds = append(f.underEnds, k.End)
	}
	current := ""
	if e := st.Facts.Encryption.Current; e != nil {
		current = e.Fingerprint
	}
	for _, s := range k.Subkeys {
		old := slices.Contains(s.Capabilities, "encrypt") && !strings.EqualFold(s.Fingerprint, current)
		if !s.Revoked && s.HasEnd && !old {
			f.underEnds = append(f.underEnds, s.End)
		}
	}
}

// keys takes over the main keys and their subkeys.
func (f *Facts) keys(st *personalstate.State) {
	if p := st.Published(); p != nil {
		f.under(st, *p)
		if old := st.Replaced(); old != nil && old.Role == personalstate.RoleReplaced && !old.Revoked {
			f.Pair = &ReplacedPair{Label: old.Label, Day: p.OverlapUntil}
			if serial, err := openpgpapp.ParseSerial(old.CardSerial); err == nil {
				f.Pair.Card = f.nameOf(serial)
			}
			if left := st.LeftStandbys(); len(left) > 0 {
				f.Pair.Standby = left[0].Label
			}
		}
	}
	for _, k := range st.MainKeys {
		f.MainLabels = append(f.MainLabels, k.Label)
		if k.Active && k.HasEnd {
			f.Until = k.End.UTC().Format("2 Jan 2006")
		}
		serial, err := openpgpapp.ParseSerial(k.CardSerial)
		if err != nil {
			continue // the adopted key has no card
		}
		name := f.nameOf(serial)
		f.Labels[k.Label] = name
		f.Prints[name] = k.Fingerprint
		if k.Revoked {
			f.Ended[name] = k.Label
			if k.Role == personalstate.RoleFormer {
				f.former[name] = f.over(st, k.Delegations)
			}
			if k.Role != personalstate.RolePublished {
				continue
			}
		}
		switch k.Role {
		case personalstate.RolePublished:
			f.Published, f.certificate = name, k.Certificate
			for _, s := range k.Subkeys {
				if !s.Revoked && s.HasEnd && (f.DayEnd.IsZero() || s.End.Before(f.DayEnd)) {
					f.DayEnd = s.End
				}
			}
			for card, c := range f.Cards {
				c.Keys = slices.Contains(k.Delegations, "delegations/"+delegationOf(signing, card))
				if c.Lost = st.LostCard(c.Serial.String()); c.Lost {
					c.Keys, c.Loaded = false, false
				}
				f.Cards[card] = c
			}
			if e := st.Facts.Encryption.Current; e != nil {
				f.Encrypted = e.Under == k.Fingerprint
			}
		case personalstate.RoleReplaced:
			for card, c := range f.Cards {
				c.Old = slices.Contains(k.Delegations, "delegations/"+delegationOf(signing, card)) && !st.LostCard(c.Serial.String())
				f.Cards[card] = c
			}
		case personalstate.RoleStandby:
			if live := st.LiveStandby(); live != nil && live.Label == k.Label { // not the one behind a key that a new pair replaced
				f.Standby = name
			}
		}
	}
}

// over marks the day-to-day cards of a former key, by its delegations, and returns how many of them were not lost before.
func (f *Facts) over(st *personalstate.State, delegations []string) (n int) {
	for name, c := range f.Cards {
		if slices.Contains(delegations, "delegations/"+delegationOf(signing, name)) {
			c.Over = true
			f.Cards[name] = c
			if !st.LostCard(c.Serial.String()) {
				n++
			}
		}
	}
	return n
}

// BroughtKey is the main key that the person had before and brought along, once a key of the bundle took its place.
type BroughtKey struct {
	Label, Fingerprint string
	// Ended is true when its end is on record. Day is the last day of both keys: after it the old key may end in good order,
	// from the moment Over on. Both are the zero time when the bundle gives no day. A retire_on that the person wrote in the
	// root file takes the place of the recorded day, as the engine reads it.
	Ended     bool
	Day, Over time.Time
}

// brought takes over the key that was brought along.
func (f *Facts) brought(fsys fsx.FS, st *personalstate.State) {
	a := st.Adopted()
	if a == nil || f.Published == "" {
		return
	}
	b := &BroughtKey{Label: a.Label, Fingerprint: a.Fingerprint, Ended: a.Revoked}
	f.Brought = b
	if r, err := st.RetirementAt(time.Time{}); err == nil && r != nil {
		b.Day, b.Over = r.OverlapEnds.Add(-time.Second), r.OverlapEnds
	}
	roots, err := wanted.ListRoots(fsys)
	if err != nil {
		return // the engine says what is wrong with a wanted file
	}
	for _, root := range roots {
		for _, k := range root.Keys() {
			if k.Label == a.Label && k.Role == wanted.RoleAdopted && k.Fingerprint == a.Fingerprint && !k.RetireOn.IsZero() {
				b.Day, b.Over = k.RetireOn.Time(), k.RetireOn.Time().Add(24*time.Hour)
			}
		}
	}
}

// sealed takes over which cards are ready, and the files that a passphrase locks.
func (f *Facts) sealed(done *personalstate.Facts) {
	for name, c := range f.Cards {
		serial := c.Serial.String()
		if r := done.RootCards[wanted.SerialKey(serial)].Current; r != nil {
			c.Ready = true
			f.Sealed = append(f.Sealed, SealedFile{Path: r.File.Path, PIV: true})
		}
		if s := done.SealedOf(name, serial).Current; s != nil {
			c.Ready = true
			f.Sealed = append(f.Sealed, SealedFile{Path: s.Path})
			if l, ok := done.LoadedOf(name, serial); ok && done.Encryption.Current != nil {
				c.Loaded = l.Key.Fingerprint == done.Encryption.Current.Fingerprint
			}
		}
		f.Cards[name] = c
	}
	slices.SortFunc(f.Sealed, func(a, b SealedFile) int { return strings.Compare(a.Path, b.Path) })
}

// exists reports whether something has the path.
func exists(path string) bool {
	_, err := lstat(filepath.Clean(path))
	return err == nil
}
