//go:build linux

package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardtouch"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/handoff/evidence/openpgpcard"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// The kit of the tests: a computer with model cards, a person who answers every question, and a walker who does what the page asks. No device
// is listed or opened, and no window.

// The secrets of the person. None of them can stand in hexadecimal text by chance.
const (
	ownersPass = "wijd-molen-kraan-vlos"
	exportPass = "oude-sleutel-zomer"
	keyPass    = "ander-slot-voor-thuis"
	rootPINs   = "zq7xw4"
	dayPINs    = "wy8vk3"

	testName    = "Quokka Tester (TEST ONLY)"
	testAddress = "quokka@example.org"
	testRoot    = "Quokka Lab Root"
)

// The serial numbers of the cards by the names that the goal gives them, and of a card that nobody named. The last three are the root cards of a
// bundle of companytest.
var serials = map[string]uint32{"root-a": 20000101, "root-b": 20000202, "day-a": 20000303, "day-b": 20000404, "strange": 20000909, "root-c": 20000505, "root-d": 20000606,
	"root-1": 1234567, "root-2": 7654321, "added-c": 8800002, "sign-a": 20000707}

var allSecrets = []string{ownersPass, exportPass, keyPass, rootPINs, dayPINs}

// memory is a Keeper that lives as long as the test, as the files would.
type memory struct {
	mu    sync.Mutex
	dir   string
	book  Book
	fails error
}

func (m *memory) Read() (Book, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := Book{Cards: slices.Clone(m.book.Cards), Looks: maps.Clone(m.book.Looks), NeverEmpty: maps.Clone(m.book.NeverEmpty), BuiltAgain: m.book.BuiltAgain}
	for _, o := range m.book.Owners {
		o.Bundles = slices.Clone(o.Bundles)
		b.Owners = append(b.Owners, o)
	}
	if m.book.Plan != nil {
		p := *m.book.Plan
		b.Plan = &p
	}
	return b, m.fails
}

func (m *memory) NewBundle(owner string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// an owner of the same name gets the bundle, as the list of the program has it
	for i, o := range m.book.Owners {
		if o.Name == owner {
			dir := filepath.Join(m.dir, fmt.Sprintf("keys-%d-%d", i+1, len(o.Bundles)+1))
			m.book.Owners[i].Bundles = append(slices.Clone(o.Bundles), dir)
			return dir, nil
		}
	}
	n := len(m.book.Owners) + 1
	dir := filepath.Join(m.dir, fmt.Sprintf("keys-%d", n))
	m.book.Owners = append(m.book.Owners, BookOwner{ID: fmt.Sprintf("owner-%d", n), Name: owner, Bundles: []string{dir}})
	return dir, nil
}

func (m *memory) KeepCard(c KnownCard) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.book.Cards = slices.DeleteFunc(m.book.Cards, func(k KnownCard) bool { return k.Serial == c.Serial || k.Name == c.Name })
	m.book.Cards = append(m.book.Cards, c)
	return nil
}

func (m *memory) KeepLook(serial openpgpapp.Serial, look Look) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.book.Looks == nil {
		m.book.Looks = map[openpgpapp.Serial]Look{}
	}
	m.book.Looks[serial] = look
	return nil
}

func (m *memory) KeepNeverEmpty(serial openpgpapp.Serial, on bool, typed, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !on {
		i := slices.IndexFunc(m.book.Cards, func(c KnownCard) bool { return c.Serial == serial })
		word := role
		if i >= 0 {
			word = m.book.Cards[i].Name
		}
		if word == "" || typed != word {
			return owners.ErrMarkWord
		}
	}
	marks := maps.Clone(m.book.NeverEmpty)
	if marks == nil {
		marks = map[openpgpapp.Serial]bool{}
	}
	if on {
		marks[serial] = true
	} else {
		delete(marks, serial)
	}
	m.book.NeverEmpty = marks
	return nil
}

func (m *memory) NameCard(serial openpgpapp.Serial, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if slices.ContainsFunc(m.book.Cards, func(c KnownCard) bool { return c.Name == name || c.Serial == serial }) {
		return ErrNameTaken
	}
	m.book.Cards = append(slices.Clone(m.book.Cards), KnownCard{Serial: serial, Name: name, Role: RoleNew})
	return nil
}

func (m *memory) KeepPlan(p Plan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.book.Plan = &p
	return nil
}

func (m *memory) DropPlan() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.book.Plan = nil
	return nil
}

// ForgetCard drops one card that the list knows, as an ended plan does.
func (m *memory) ForgetCard(serial openpgpapp.Serial) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.book.Cards = slices.DeleteFunc(slices.Clone(m.book.Cards), func(k KnownCard) bool { return k.Serial == serial })
	return nil
}

// ForgetCards drops the cards that the list knows, as a practice list does before a new practice.
func (m *memory) ForgetCards() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.book.Cards = nil
	return nil
}

// AddBundle adds a folder that lies elsewhere.
func (m *memory) AddBundle(owner, dir string, cards []owners.Card) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.book.Owners, func(o BookOwner) bool { return o.Name == owner })
	if i < 0 {
		m.book.Owners = append(m.book.Owners, BookOwner{ID: fmt.Sprintf("owner-%d", len(m.book.Owners)+1), Name: owner})
		i = len(m.book.Owners) - 1
	}
	m.book.Owners[i].Bundles = append(m.book.Owners[i].Bundles, dir)
	return nil
}

// spots are the places of the computer.
type spots struct {
	*computer
	mu            sync.Mutex
	folders, keys []Spot
}

func (s *spots) Folders() ([]Spot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.folders), nil
}

func (s *spots) OldKeys() ([]Spot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys), nil
}

func (s *spots) Documents() (Spot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.folders, func(f Spot) bool { return f.Name == "Documents" }); i >= 0 {
		return s.folders[i], nil
	}
	return Spot{}, errors.New("there is no folder for documents")
}

// set puts one file in the place of the old key while the program runs.
func (s *spots) set(key Spot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = []Spot{key}
}

// rig is the computer with its cards. It outlives a Sitting, as a computer does a program.
type rig struct {
	t        *testing.T
	keeper   *memory
	practice *memory // the list of practising, when the program has one
	// stored gives the keeper of each start in the place of keeper, when a test uses the one on the disk.
	stored   func() Keeper
	places   *spots
	computer *computer
	maker    *attesttest.Maker
	roots    map[uint32]*rootcardtest.Card
	mg       map[uint32]*mgmtcardtest.Card
	days     map[uint32]*dayModel
	person   *person0
	real     bool // the app takes root cards that are no test cards
	want     string
	// sign is set for a walk through "sign an intermediate".
	sign *signer
	// cloud is the made-up key service of a person with an account of AWS.
	cloud *cloudWorld
	// open gives another keeper in place of keeper, each time the program starts, as a computer has it. keeping is the one
	// of now, and release lets go of what it holds.
	open    func(now func() time.Time) (Keeper, func())
	keeping Keeper
	release func()
	// change is the wish for keys that are there, and sent is true once the program took it. later answers "not now" to a new card.
	change      string
	sent, later bool
	// home is the folder that the page of a card reads the list from, and cardOptions gives it simulated cards.
	home        string
	cardOptions func(cardreset.Options) cardreset.Options
	// sides are the passkey sides of the cards, for a test that makes them blink.
	sides cardtouch.Side
	// born is set for a person who has no GPG key yet.
	born bool
	// the publish part: a world of made-up key servers, the folders of the list and of the public key file, and what a test puts
	// in the place of the publish process
	world            *servertest.World
	lists, documents string
	noNetwork        bool
	process          func(ctx context.Context, task []byte) error

	mu    sync.Mutex
	tasks []string
	now   time.Time
	ports map[string]uint32
	tell  func(usbreader.Change)
	// firmware is what a card says of itself, by its serial number. A card that is not in it says nothing.
	firmware map[uint32][3]byte
	// says are the cards whose answer to who they are comes from the model of the management application.
	says map[uint32]*mgmtcardtest.Card
	// opened are the serial numbers of the cards that were opened for something.
	opened []uint32
	faults []error
	// states are all states of all sittings, and on hears each of them. It runs while the sitting is locked.
	states []View
	on     func(View)

	s     *Sitting
	end   context.CancelFunc
	ended chan struct{}
	// crash is what the walker does next, after the program ended in the middle of something.
	crash atomic.Pointer[func()]
}

// kill ends the program at once. What it wrote after this moment is lost: the disk is as it was now, and only the cards may know more. The walker
// starts the program again. It can be called while the sitting is locked.
func (r *rig) kill() {
	for _, d := range r.days {
		d.dead.Store(true)
	}
	for _, c := range r.roots {
		c.Dead.Store(true)
	}
	kept := r.t.TempDir()
	if err := os.CopyFS(kept, os.DirFS(r.keeper.dir)); err != nil {
		r.t.Error(err)
	}
	r.end()
	again := func() {
		r.stop()
		if err := os.RemoveAll(r.keeper.dir); err != nil {
			r.t.Fatal(err)
		}
		if err := os.CopyFS(r.keeper.dir, os.DirFS(kept)); err != nil {
			r.t.Fatal(err)
		}
		for _, d := range r.days {
			d.dead.Store(false)
		}
		for _, c := range r.roots {
			c.Dead.Store(false)
		}
		r.start()
	}
	r.crash.Store(&again)
}

const oneDay = `{"way":"gpg","place":"cards","days":1,"old":true,"cloudSign":false}`

func newRig(t *testing.T) *rig {
	t.Helper()
	start := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	c := newComputer(t)
	r := &rig{
		t: t, now: start, keeper: &memory{dir: dir}, places: &spots{computer: c}, computer: c, want: oneDay,
		maker: attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: start}),
		roots: map[uint32]*rootcardtest.Card{}, mg: map[uint32]*mgmtcardtest.Card{}, days: map[uint32]*dayModel{}, ports: map[string]uint32{},
	}
	for _, name := range []string{"Blue stick", "Red stick", "Documents"} {
		path := filepath.Join(dir, "places", name)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		r.places.folders = append(r.places.folders, Spot{Name: name, Path: path})
	}
	r.oldKey(testName)
	for _, name := range []string{"root-a", "root-b"} {
		r.rootCard(name, rootcardtest.Options{})
	}
	for _, name := range []string{"day-a", "day-b", "strange"} {
		r.dayCard(name, openpgpcardtest.Options{})
	}
	r.person = newPerson(r)
	r.world = servertest.New(publish.OpenPGPOrg, publish.Ubuntu)
	r.lists, r.documents = filepath.Join(t.TempDir(), "ritueel"), r.places.folders[2].Path
	return r
}

// oldKey puts the exported key of a person on the computer.
func (r *rig) oldKey(name string) {
	r.t.Helper()
	id := exporttest.Identity{Name: name, Email: testAddress}
	if plain, test := strings.CutSuffix(name, " (TEST ONLY)"); test {
		id.Name, id.Comment = plain, "TEST ONLY"
	}
	key := exporttest.Make(r.t, exporttest.Spec{Algorithm: exporttest.P384, Passphrase: exportPass, Subkeys: exporttest.EncryptionAndSigning,
		Identities: []exporttest.Identity{id}})
	path := filepath.Join(r.keeper.dir, "old-key.gpg")
	if err := os.WriteFile(path, key.File, 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.places.set(Spot{Name: "old-key.gpg", Path: path})
}

// rootCard and dayCard give the named card a new PIV part and a new OpenPGP part. A card has both, and the other one is that
// of the factory when the test says nothing of it.
func (r *rig) rootCard(name string, o rootcardtest.Options) {
	r.pivPart(name, o)
	if r.days[serials[name]] == nil {
		r.gpgPart(name, openpgpcardtest.Options{})
	}
}

func (r *rig) dayCard(name string, o openpgpcardtest.Options) {
	r.gpgPart(name, o)
	if r.roots[serials[name]] == nil {
		r.pivPart(name, rootcardtest.Options{})
	}
}

func (r *rig) pivPart(name string, o rootcardtest.Options) {
	o.Serial = serials[name]
	r.roots[o.Serial] = rootcardtest.New(r.t, o)
	r.mg[o.Serial] = mgmtcardtest.New(mgmtcardtest.Options{Serial: o.Serial})
}

func (r *rig) gpgPart(name string, o openpgpcardtest.Options) {
	n := serials[name]
	d := &dayModel{t: r.t, maker: r.maker, number: int64(n), created: map[openpgpcardtest.Slot]time.Time{}, touch: map[openpgpcardtest.Slot]byte{}, there: true}
	o.Serial = openpgpapp.Serial(n).String()
	o.Touch = func() (time.Duration, bool) { return time.Second, !d.untouched }
	d.model = openpgpcardtest.New(o)
	r.days[n] = d
	r.mg[n] = mgmtcardtest.New(mgmtcardtest.Options{Serial: n})
}

// clock goes on by one second each time that somebody looks at it.
func (r *rig) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = r.now.Add(time.Second)
	return r.now
}

/* ---- the ports ---- */

func (r *rig) portOf(name string) string { return fmt.Sprintf("1-%d", serials[name]%1000) }

func (r *rig) plugged(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ports[r.portOf(name)] != 0
}

func (r *rig) plug(name string) {
	r.mu.Lock()
	port, there := r.portOf(name), r.ports[r.portOf(name)] != 0
	r.ports[port] = serials[name]
	tell := r.tell
	r.mu.Unlock()
	if !there {
		if c := r.roots[serials[name]]; c != nil && c.Pulled() {
			c.Insert()
		}
		if d := r.days[serials[name]]; d != nil {
			d.there = true
		}
		tell(usbreader.Change{Kind: usbreader.Came, Plug: usbreader.Plug{Port: port}})
	}
}

func (r *rig) unplug(name string) {
	r.mu.Lock()
	port, there := r.portOf(name), r.ports[r.portOf(name)] != 0
	delete(r.ports, port)
	tell := r.tell
	r.mu.Unlock()
	if there {
		tell(usbreader.Change{Kind: usbreader.Left, Plug: usbreader.Plug{Port: port}})
	}
}

// found opens a card for the program, when it is there.
func (r *rig) found(serial uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opened = append(r.opened, serial)
	for _, s := range r.ports {
		if s == serial {
			return nil
		}
	}
	return usbreader.ErrUnplugged
}

func (r *rig) root(ctx context.Context, serial uint32, row int, job rootcard.Job) (*rootcard.Card, error) {
	if err := r.found(serial); err != nil {
		return nil, err
	}
	if r.roots[serial] == nil {
		return nil, fmt.Errorf("rig: card %d has no part for a root", serial)
	}
	o := r.roots[serial].Options(job)
	o.Serial, o.Row = serial, cmp.Or(row, o.Row)
	card, err := rootcard.Open(ctx, o)
	if err == nil {
		r.t.Cleanup(func() { _ = card.Close() })
	}
	return card, err
}

func (r *rig) day(serial openpgpapp.Serial) (*openpgpapp.Session, error) {
	if err := r.found(uint32(serial)); err != nil {
		return nil, err
	}
	if r.days[uint32(serial)] == nil {
		return nil, fmt.Errorf("rig: the card has no part for GPG keys")
	}
	return openpgpapp.Open(&dayWire{Transport: r.days[uint32(serial)].model.Transport(), k: r.days[uint32(serial)]}, serial, openpgpapp.Options{})
}

// opens makes an opener of a root card for a ceremony: a nil card must not become an interface that is not nil.
func opens[C any](r *rig, job rootcard.Job, as func(*rootcard.Card) C) func(context.Context, uint32, int) (C, error) {
	return func(ctx context.Context, serial uint32, row int) (C, error) {
		card, err := r.root(ctx, serial, row, job)
		if err != nil {
			var none C
			return none, err
		}
		return as(card), nil
	}
}

// purposed is [opens] for a card that is opened for the key of one purpose.
func purposed[C any](r *rig, job rootcard.Job, as func(*rootcard.Card) C) func(context.Context, uint32, int, string) (C, error) {
	return func(ctx context.Context, serial uint32, row int, purpose string) (C, error) {
		var none C
		if err := r.found(serial); err != nil {
			return none, err
		}
		o := r.roots[serial].Options(job)
		o.Serial, o.Row, o.Purpose = serial, row, purpose
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return none, err
		}
		r.t.Cleanup(func() { _ = card.Close() })
		return as(card), nil
	}
}

func (r *rig) readers() Readers {
	return Readers{
		Touch: r.sides,
		Watch: func(ctx context.Context, tell func(usbreader.Change)) error {
			r.mu.Lock()
			r.tell = tell
			var there []string
			for port := range r.ports {
				there = append(there, port)
			}
			r.mu.Unlock()
			slices.Sort(there)
			for _, port := range there {
				tell(usbreader.Change{Kind: usbreader.WasThere, Plug: usbreader.Plug{Port: port}})
			}
			<-ctx.Done()
			return ctx.Err()
		},
		Identify: func(p usbreader.Plug) (mgmtapp.Identity, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.ports[p.Port] == 0 {
				return mgmtapp.Identity{}, usbreader.ErrUnplugged
			}
			// a card of the test's own answers as the model of the management application does
			if card := r.says[r.ports[p.Port]]; card != nil {
				return mgmtapp.Identify(card.Transport(), mgmtapp.Options{})
			}
			return mgmtapp.Identity{Serial: openpgpapp.Serial(r.ports[p.Port]), Firmware: r.firmware[r.ports[p.Port]]}, nil
		},
		RootPIN: func(ctx context.Context, serial uint32) (RootPINCard, error) {
			c, err := r.root(ctx, serial, 0, rootcard.JobSetPIN)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		RootUnlock: opens(r, rootcard.JobUnblockPIN, func(c *rootcard.Card) ceremony.PINUnlockCard { return c }),
		RootCheck: func(ctx context.Context, serial uint32, row int) (ceremony.PINCheckCard, error) {
			c, err := r.root(ctx, serial, row, rootcard.JobCheckPIN)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		HandPIV: func(ctx context.Context, serial uint32, job rootcard.Job) (ceremony.HandPINCard, error) {
			c, err := r.root(ctx, serial, 0, job)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		DayHand: func(_ context.Context, serial openpgpapp.Serial) (daycard.PINActSession, error) {
			s, err := r.day(serial)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		DayPIN: func(_ context.Context, serial openpgpapp.Serial) (daycard.PINSession, error) {
			s, err := r.day(serial)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Cards: next.Cards{
			Day: func(_ context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
				s, err := r.day(serial)
				if err != nil {
					return nil, err
				}
				return s, nil
			},
			Management: func(_ context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
				if err := r.found(uint32(serial)); err != nil {
					return nil, err
				}
				s, err := mgmtapp.Open(r.mg[uint32(serial)].Transport(), serial, mgmtapp.Options{})
				if err != nil {
					return nil, err
				}
				return s, nil
			},
			Ports: func() ([]string, error) {
				r.mu.Lock()
				defer r.mu.Unlock()
				var out []string
				for port := range r.ports {
					out = append(out, port)
				}
				slices.Sort(out)
				return out, nil
			},
			Root:         opens(r, rootcard.JobAdopt, func(c *rootcard.Card) ceremony.RootCard { return c }),
			Sign:         opens(r, rootcard.JobSign, func(c *rootcard.Card) ceremony.RootSignCard { return c }),
			MainKeyBirth: opens(r, rootcard.JobBirth, func(c *rootcard.Card) ceremony.MainKeyBirthCard { return c }),
			MainKeySign:  opens(r, rootcard.JobSign, func(c *rootcard.Card) ceremony.MainKeySignCard { return c }),
			CompanyBirth: purposed(r, rootcard.JobBirth, func(c *rootcard.Card) ceremony.CompanyBirthCard { return c }),
			CompanySign:  purposed(r, rootcard.JobSign, func(c *rootcard.Card) ceremony.MainKeySignCard { return c }),
			CompanyRenew: purposed(r, rootcard.JobSign, func(c *rootcard.Card) ceremony.RootSignCard { return c }),
		},
	}
}

// dayModel is a day-to-day card. Its attestations come from the made-up maker, because those of the model chain to nobody.
type dayModel struct {
	t       *testing.T
	model   *openpgpcardtest.Card
	maker   *attesttest.Maker
	number  int64
	created map[openpgpcardtest.Slot]time.Time
	touch   map[openpgpcardtest.Slot]byte
	// untouched is a person who does not touch the card, and there is false when it was pulled out in the middle of its work.
	untouched, there bool
	// before hears each command that comes to the card.
	before func(ins byte)
	// dead is set from the end of the program to its next start: no command of the ended program reaches the card.
	dead atomic.Bool
}

// dayWire is the reader of a day-to-day card.
type dayWire struct {
	openpgpapp.Transport
	k          *dayModel
	occurrence byte
	token      []byte
	pending    []byte // what is left of a certificate that is too long for one answer
}

func (w *dayWire) next() []byte {
	n := min(len(w.pending), 256)
	out := slices.Clone(w.pending[:n])
	w.pending = w.pending[n:]
	if len(w.pending) == 0 {
		return append(out, 0x90, 0x00)
	}
	return append(out, 0x61, byte(min(len(w.pending), 256)))
}

func (w *dayWire) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if w.k.before != nil {
		w.k.before(command[1])
	}
	if !w.k.there || w.k.dead.Load() {
		return nil, usbreader.ErrUnplugged
	}
	if command[1] == 0xC0 && len(w.pending) > 0 {
		return w.next(), nil
	}
	w.pending = nil
	out, err := w.Transport.Transmit(command, budget)
	if err != nil || len(out) < 2 || out[len(out)-2] != 0x61 && binary.BigEndian.Uint16(out[len(out)-2:]) != 0x9000 {
		return out, err
	}
	ins, tag := command[1], binary.BigEndian.Uint16(command[2:4])
	var data []byte
	if len(command) > 5 && command[4] != 0 {
		data = command[5 : 5+int(command[4])]
	}
	slots := []openpgpcardtest.Slot{openpgpcardtest.Signature, openpgpcardtest.Decryption, openpgpcardtest.Authentication}
	switch {
	case ins == 0xA5:
		w.occurrence = command[2]
	case ins == 0xDA && tag >= 0xCE && tag <= 0xD0 && len(data) == 4:
		w.k.created[slots[tag-0xCE]] = time.Unix(int64(binary.BigEndian.Uint32(data)), 0).UTC()
	case ins == 0xDA && tag >= 0xD6 && tag <= 0xD8 && len(data) > 0:
		w.k.touch[slots[tag-0xD6]] = data[0]
	case ins == 0xCA && tag == 0x7F21:
		slot, subject := slots[2-int(w.occurrence)], "YubiKey OPGP Attestation SIG"
		if slot == openpgpcardtest.Authentication {
			subject = "YubiKey OPGP Attestation AUT"
		}
		public := w.k.model.PublicKey(slot)
		fields := attesttest.CardFieldsOf(w.k.t, attesttest.SubkeyFile(w.k.t, public, w.k.created[slot]))
		fields = fields.With(attesttest.CardSerial, attesttest.Integer(w.k.t, w.k.number))
		if touch := w.k.touch[slot]; touch != 1 {
			fields = fields.With(attesttest.CardTouch, attesttest.Octets(w.k.t, touch))
		}
		w.pending, w.token = w.k.maker.OpenPGPChain(w.k.t, public, attesttest.Slot{Subject: subject, Card: &fields})
		return w.next(), nil
	case ins == 0xCA && tag == 0x00FC && w.token != nil:
		w.pending = w.token
		return w.next(), nil
	}
	return out, nil
}

/* ---- the program ---- */

// start runs the program: a new Sitting on what is there.
func (r *rig) start() *Sitting {
	r.t.Helper()
	verifier, err := openpgpcard.New(r.maker.Bundle(r.t))
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var run publish.Run
	if !r.noNetwork {
		run = r.publishProcess
	}
	var practice Keeper
	if r.practice != nil {
		practice = r.practice
	}
	r.keeping = r.keeper
	if r.stored != nil {
		r.keeping = r.stored()
	}
	if r.open != nil {
		r.keeping, r.release = r.open(r.clock)
	}
	s, err := New(ctx, Config{
		Publish: run, Lists: r.lists, Cloud: r.cloud.connect(), Home: r.home, CardOptions: r.cardOptions,
		Window: r.person, Keeper: r.keeping, Practice: practice, Places: r.places, Readers: r.readers(), Now: r.clock, RealRootCards: r.real,
		Change: ceremony.ChangeInputs{Evidence: map[handoff.Store]handoff.EvidenceVerifier{handoff.StoreOpenPGPCard: verifier}},
		Env: ceremony.Env{Self: func() (buildinfo.Program, error) {
			return buildinfo.Program{Version: "v0.0.0-test", OSArch: "linux/amd64", SHA256: strings.Repeat("ab", 32)}, nil
		}},
		Fault: func(err error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.faults = append(r.faults, err)
		},
	})
	if err != nil {
		cancel()
		r.t.Fatalf("the program does not start: %v", err)
	}
	s.mu.Lock()
	s.seen = func(v View) {
		r.mu.Lock()
		r.states = append(r.states, v)
		on := r.on
		r.mu.Unlock()
		if on != nil {
			on(v)
		}
	}
	s.mu.Unlock()
	r.tell = nil
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Watch(ctx)
	}()
	for {
		r.mu.Lock()
		ready := r.tell != nil
		r.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(time.Millisecond)
	}
	r.s, r.end, r.ended = s, cancel, done
	r.t.Cleanup(r.stop)
	return s
}

// publishProcess is the publish process in this process: the same code, with the made-up servers as its network.
func (r *rig) publishProcess(ctx context.Context, task []byte) ([]byte, error) {
	r.mu.Lock()
	r.tasks = append(r.tasks, string(task))
	hook := r.process
	r.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, task); err != nil {
			return nil, err
		}
	}
	var out bytes.Buffer
	if err := publish.Serve(ctx, r.world, bytes.NewReader(task), &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// stop ends the program and waits until it holds nothing any more.
func (r *rig) stop() {
	r.end()
	<-r.ended
	r.s.Settle()
	if r.release != nil {
		r.release()
		r.release = nil
	}
}

// do sends an act of the page.
func (r *rig) do(text string) error {
	r.t.Helper()
	m, err := window.NewMessage(text)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.s.Act(context.Background(), m)
}

// view is the state after a number.
func (r *rig) view(after int64) (int64, View) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // long, because a busy computer opens a locked file slowly
	defer cancel()
	n, v, err := r.s.View(ctx, after)
	if err != nil {
		_, last, _ := r.s.View(context.Background(), 0)
		r.t.Fatalf("no new state came: %v; the last one: %s; said %q; faults %v", err, asJSON(r.t, last), r.person.said, r.faults)
	}
	return n, v.(View)
}

// walk does what the page asks, until a state is the wanted one.
func (r *rig) walk(until func(View) bool) View {
	r.t.Helper()
	var n int64
	for range 5000 {
		var v View
		n, v = r.view(n)
		if crash := r.crash.Swap(nil); crash != nil {
			(*crash)()
			n = 0
			continue
		}
		if until(v) {
			return v
		}
		if r.person.mu.Lock(); len(r.person.said) > 8 {
			r.person.mu.Unlock()
			break
		}
		r.person.mu.Unlock()
		r.react(v)
	}
	_, last := r.view(0)
	r.t.Fatalf("the goal goes round and round at %s; it said %q; faults %v", asJSON(r.t, last.Goal), slices.Compact(r.person.said), r.faults)
	return View{}
}

// pinOf and lookOf are the acts on the pages of the PIN and of the look of the new card with the ID.
func pinOf(id string) string { return `{"do":"ask","kind":"new-pin","card":"` + id + `"}` }

func lookOf(id, look, note string) string {
	return `{"do":"look","card":"` + id + `","look":"` + look + `","note":"` + note + `"}`
}

// react does the one thing that the page asks for. A state can be old by then, so an act that comes too late is nothing.
func (r *rig) react(v View) {
	r.t.Helper()
	act := func(text string) {
		if err := r.do(text); err != nil && !errors.Is(err, window.ErrNotNow) {
			r.t.Fatalf("%s: %v", text, err)
		}
	}
	g := v.Goal
	if g == nil && r.sign == nil {
		switch {
		case r.change == "":
			act(`{"do":"start","want":` + r.want + `}`)
		case !r.sent:
			err := r.do(`{"do":"change","want":` + r.change + `}`)
			if err != nil && !errors.Is(err, window.ErrNotNow) {
				r.t.Fatalf("%s: %v", r.change, err)
			}
			r.sent = err == nil
		}
		return
	}
	if v.Choose != nil && v.Choose.Kind == chooseEndPlace {
		act(r.endFolder())
		return
	}
	if r.signStep(v, act) || g == nil || r.cloudStep(g, act) {
		return
	}
	if !g.Open {
		act(`{"do":"continue"}`)
		return
	}
	step := g.Steps[g.At]
	switch now := g.Now; {
	case now.Phase == PhaseMissed:
		act(`{"do":"again"}`)
	case r.born && step.base().Kind == StepOldKey && now.Phase == PhaseForm: // before the question of the passphrase
		act(`{"do":"old-key-none"}`)
	case now.Ask != nil && now.Ask.Kind == AskNewPIN:
		act(pinOf(now.Fresh))
	case now.Ask != nil:
		act(`{"do":"ask","kind":"` + now.Ask.Kind + `"}`)
	case now.Phase == PhaseLook:
		act(lookOf(now.Fresh, "", ""))
	case now.Phase == PhasePick:
		if i := slices.IndexFunc(now.Pick, pickable); i >= 0 {
			act(`{"do":"pick","card":"` + now.Pick[i].ID + `"}`)
		} else if card, ok := step.(*NewCardStep); ok {
			r.plug(card.Card)
		}
	case now.Phase == PhasePlug:
		if card, ok := step.(*NewCardStep); ok {
			r.plug(card.Card)
		}
		if step.base().Kind == "end-key" {
			for _, name := range now.Missing {
				r.plug(name)
			}
		}
	case now.Phase == PhaseCards:
		cards := step.(*TouchStep).Cards
		for name := range serials {
			if len(now.Extra) > 0 && !slices.Contains(cards, name) && r.plugged(name) {
				r.unplug(name)
			}
		}
		for _, name := range now.Missing {
			r.plug(name)
		}
	case now.Phase == PhaseDone && (step.base().Kind == "root-certificate" || step.base().Kind == StepKeyring):
		act(`{"do":"next"}`)
	case now.Phase == PhaseDone && step.base().Kind == "publish": // a server has every key that is sent: nothing is left but to go on
		act(`{"do":"publish-next"}`)
	case now.Phase == PhaseForm:
		switch step.base().Kind {
		case StepRootName:
			act(`{"do":"root-name","name":"` + testRoot + `"}`)
		case StepOverlapDay:
			day := r.clock().AddDate(0, 6, 0)
			act(fmt.Sprintf(`{"do":"overlap-day","day":{"year":%d,"month":%d,"day":%d}}`, day.Year(), day.Month(), day.Day()))
		case "root-certificate":
			act(`{"do":"root-certificate-save"}`)
		case StepProject:
			act(`{"do":"project","name":"` + testProject + `","address":"releases@example.org"}`)
		case StepKeyring:
			act(`{"do":"keyring-save"}`)
		case "publish":
			// a person reads what the servers have, and goes on then
			if answered(v) {
				act(`{"do":"publish-next"}`)
			}
		case StepOldKey:
			if now.OldKey != nil && now.OldKey.Opened != nil {
				act(`{"do":"next"}`)
			}
		case StepWho:
			act(`{"do":"who","name":"Quokka Tester (TEST ONLY)","address":"quokka@example.org"}`)
		case StepEndPlaces:
			act(`{"do":"places-chosen"}`)
		case "files":
			act(`{"do":"save-files"}`)
		case "use-card":
			act(`{"do":"card-use-later","card":"` + g.Steps[g.At].(*UseCardStep).Card + `"}`)
		case "root-away":
			act(`{"do":"root-away","there":["root-a"]}`)
		case "end-key":
			act(`{"do":"end-choose"}`)
		case "new-card-now":
			act(fmt.Sprintf(`{"do":"card-now","now":%t}`, !r.later))
		case "card-back":
			act(`{"do":"card-is-back","placed":true}`)
		}
	}
}

// answered is a state whose Publish page has heard every server.
func answered(v View) bool {
	return len(v.Publish) == 1 && !slices.ContainsFunc(v.Publish[0].Servers, func(s PublishServer) bool { return s.Which == hasLooking })
}

// finished is a state in which the goal was done.
func finished(v View) bool { return v.Goal == nil && v.Just != nil }

/* ---- the person ---- */

// person0 answers every question. Each question also goes to the real desk of the window, which refuses one that it could not show.
type person0 struct {
	r    *rig
	desk *question.Desk

	mu sync.Mutex
	// instead gives another answer than the right one. handled is false for the right one.
	instead func(title string) (secret string, err error, handled bool)
	asked   []string
	said    []string
	// yes are the questions before a send.
	yes  []question.Step
	held int
	// chosen are the questions for a new secret.
	chosen []question.Choice
	// pins are the pages that asked for PINs.
	pins []question.PINs
	// secrets are the lines of the questions for a secret that is there already.
	secrets []string
}

type noWindow struct{}

func (noWindow) Safe(context.Context) error { return nil }
func (noWindow) Show(context.Context) error { return nil }
func (noWindow) Leave()                     {}

func newPerson(r *rig) *person0 {
	desk, err := question.NewDesk(noWindow{})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(desk.Close)
	return &person0{r: r, desk: desk}
}

var _ window.Asker = (*person0)(nil)

// can holds that the real desk takes the question: it looks at the question before it looks at the time.
func (p *person0) can(title string, ask func(context.Context) error) {
	over, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ask(over); !errors.Is(err, context.Canceled) {
		p.r.t.Errorf("the window cannot show the question %q: %v", title, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, title)
}

func (p *person0) answer(ctx context.Context, title, right string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	instead := p.instead
	p.mu.Unlock()
	if instead != nil {
		if secret, err, handled := instead(title); handled {
			return []byte(secret), err
		}
	}
	return []byte(right), nil
}

func (p *person0) Secret(ctx context.Context, q question.Secret) ([]byte, error) {
	p.can(q.Title, func(ctx context.Context) error { _, err := p.desk.Secret(ctx, q); return err })
	p.mu.Lock()
	p.secrets = append(p.secrets, strings.Join(q.Lines, " "))
	p.mu.Unlock()
	right, ok := map[string]string{"Open your old key": exportPass, "Type your passphrase for ritueel": ownersPass, "Open the locked file of your old key": keyPass}[q.Title]
	if !ok {
		p.r.t.Errorf("a question that nobody expects: %q", q.Title)
	}
	return p.answer(ctx, q.Title, right)
}

func (p *person0) Choose(ctx context.Context, c question.Choice) ([]byte, error) {
	p.can(c.Title, func(ctx context.Context) error { _, err := p.desk.Choose(ctx, c); return err })
	p.mu.Lock()
	p.chosen = append(p.chosen, c)
	p.mu.Unlock()
	right := map[question.What]string{question.RootCardPIN: rootPINs, question.GPGPIN: dayPINs, question.Passphrase: ownersPass}[c.What]
	if c.What == question.Passphrase && strings.Contains(c.Title, "old key") {
		right = keyPass
	}
	return p.answer(ctx, c.Title, right)
}

func (p *person0) PINs(ctx context.Context, q question.PINs) ([][]byte, error) {
	p.can(q.Title, func(ctx context.Context) error { _, err := p.desk.PINs(ctx, q); return err })
	p.mu.Lock()
	p.pins = append(p.pins, q)
	p.mu.Unlock()
	var out [][]byte
	for _, c := range q.PINs {
		right := rootPINs
		if c.What == question.GPGPIN {
			right = dayPINs
		}
		pin, err := p.answer(ctx, "PIN of "+c.Card, right)
		if err != nil {
			return nil, err
		}
		out = append(out, pin)
	}
	return out, nil
}

func (p *person0) Confirm(ctx context.Context, q question.Plan) error {
	p.can(q.Title, func(ctx context.Context) error { return p.desk.Confirm(ctx, q) })
	if _, err := p.answer(ctx, q.Title, ""); err != nil {
		return err
	}
	if again, err := q.Again(ctx); err != nil || again != q.Digest {
		p.r.t.Errorf("the plan changed after it was shown: %v", err)
	}
	return ctx.Err()
}

func (p *person0) Begin(ctx context.Context, s question.Step) error {
	p.can(s.Title, func(ctx context.Context) error { return p.desk.Begin(ctx, s) })
	if s.Title == publishTitle {
		p.mu.Lock()
		p.yes = append(p.yes, s)
		p.mu.Unlock()
	}
	if s.Button == readButton {
		p.mu.Lock()
		p.said = append(p.said, s.Title+": "+strings.Join(s.Lines, " "))
		p.mu.Unlock()
	}
	_, err := p.answer(ctx, s.Title, "")
	return err
}

func (p *person0) Hold(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.held++
	return sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.held--
	}), nil
}

// count is how many times a question was asked.
func (p *person0) count(title string) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.asked {
		if a == title {
			n++
		}
	}
	return n
}

func (p *person0) free() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.held == 0
}

/* ---- what must never stand anywhere ---- */

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b := &bytes.Buffer{}
	e := json.NewEncoder(b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// clean holds that no state had a secret, a serial number, a path or a null, that nothing holds the window, and that no secret is on the disk or in a fault.
func (r *rig) clean() {
	r.t.Helper()
	r.mu.Lock()
	states, faults := slices.Clone(r.states), slices.Clone(r.faults)
	r.mu.Unlock()
	var numbers []string
	for _, n := range serials {
		numbers = append(numbers, fmt.Sprint(n))
	}
	seen := map[string]bool{}
	for _, v := range states {
		// two pages of a state have full paths. The page that chooses: of the places, and of the place that is looked at
		if c := v.Choose; c != nil {
			other := *c
			other.Places, other.Folder = nil, nil
			if c.Folder != nil {
				f := *c.Folder
				f.Place = ""
				other.Folder = &f
			}
			v.Choose = &other
		}
		// and the page of the files: the folders of the list, and the one that is taken off it
		if c := v.Changes; c != nil {
			other := *c
			other.Folders = slices.Clone(c.Folders)
			for i := range other.Folders {
				other.Folders[i].Path = ""
			}
			if c.Off != nil {
				off := *c.Off
				off.Path = ""
				other.Off = &off
			}
			v.Changes = &other
		}
		if strings.Contains(asJSON(r.t, v), r.computer.home) {
			r.t.Fatalf("a path of the person stands in a state: %s", asJSON(r.t, v))
		}
		text := asJSON(r.t, v)
		if seen[text] {
			continue
		}
		seen[text] = true
		for _, bad := range slices.Concat(allSecrets, numbers, []string{"null", r.keeper.dir}) {
			if strings.Contains(text, bad) {
				r.t.Fatalf("%q stands in a state: %s", bad, text)
			}
		}
	}
	for _, err := range faults {
		for _, bad := range allSecrets {
			if strings.Contains(err.Error(), bad) {
				r.t.Error("a secret stands in a fault")
			}
		}
	}
	for _, said := range r.person.said {
		for _, bad := range slices.Concat(allSecrets, numbers, []string{r.keeper.dir}) {
			if strings.Contains(said, bad) {
				r.t.Errorf("%q stands in a sentence: %q", bad, said)
			}
		}
	}
	err := filepath.WalkDir(r.keeper.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		for _, bad := range allSecrets {
			if bytes.Contains(data, []byte(bad)) {
				r.t.Errorf("a secret stands in the file %s", d.Name())
			}
		}
		return err
	})
	if err != nil {
		r.t.Error(err)
	}
	if !r.person.free() {
		r.t.Error("the window is still held")
	}
}
