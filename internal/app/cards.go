package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardtouch"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/wanted"
)

// Readers are the ways to the cards that are plugged in. The program gives the drivers of this computer, and a test gives models.
type Readers struct {
	// Watch tells each card that comes and leaves, and Identify asks one which card it is: see package usbreader. Both are required.
	Watch    func(ctx context.Context, tell func(usbreader.Change)) error
	Identify func(usbreader.Plug) (mgmtapp.Identity, error)
	// Cards open a card for a ceremony. Day, Management and Ports are required.
	Cards next.Cards
	// RootPIN and DayPIN open a card to read how many tries its PIN has, and to set the PIN of a new one. A nil RootPIN is the
	// driver of the computer. DayPIN is required.
	RootPIN func(ctx context.Context, serial uint32) (RootPINCard, error)
	DayPIN  func(ctx context.Context, serial openpgpapp.Serial) (daycard.PINSession, error)
	// RootCheck opens a root card to check a PIN after a wrong one. A nil one is the driver of the computer.
	RootCheck func(ctx context.Context, serial uint32, row int) (ceremony.PINCheckCard, error)
	// RootUnlock opens a root card that is locked for a new PIN: [ceremony.PINUnlockIn.Open]. A nil one is the driver of the computer.
	RootUnlock func(ctx context.Context, serial uint32, row int) (ceremony.PINUnlockCard, error)
	// HandPIV opens a card to test or change a PIN of its PIV part by hand. A nil one is the driver of the computer.
	HandPIV ceremony.HandPINOpen
	// DayHand opens the GPG part of a card to test or change a PIN of it by hand. A nil one offers neither.
	DayHand func(ctx context.Context, serial openpgpapp.Serial) (daycard.PINActSession, error)
	// Touch opens the passkey side of a card, over which it blinks and says that it was touched. A nil one is the computer.
	// The program names it, and only then is the page told when no card can blink ([View.NoBlink]).
	Touch cardtouch.Side
}

// RootPINCard is a root card that is open for its PIN and for no other work: a [rootcard.Card].
type RootPINCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	SetPIN(ctx context.Context, said rootcard.CalledNew, pin []byte) (rootcard.Outcome, error)
	ResumePIN(ctx context.Context, said rootcard.CalledNew, pin []byte) (rootcard.Found, rootcard.Outcome, error)
	Close() error
}

func openRootPIN(ctx context.Context, serial uint32) (RootPINCard, error) {
	c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: wanted.FirstBundleRow, Job: rootcard.JobSetPIN})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// allowed are the serial numbers that one ceremony may open.
type allowed map[uint32]bool

var errOtherCard = errors.New("app: a run asked for a card that its plan does not name")

func (a allowed) check(serial uint32) error {
	if !a[serial] {
		return errOtherCard
	}
	return nil
}

// only gives the ways to the cards of a, and to no other card. A nil way stays nil: the driver behind it opens the serial number that the
// plan names and no other.
func (a allowed) only(c next.Cards) next.Cards {
	out := next.Cards{Ports: c.Ports}
	out.Day = func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
		if err := a.check(uint32(serial)); err != nil {
			return nil, err
		}
		return c.Day(ctx, serial)
	}
	out.Management = func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		if err := a.check(uint32(serial)); err != nil {
			return nil, err
		}
		return c.Management(ctx, serial)
	}
	out.Root = guard(a, c.Root)
	out.Sign = guard(a, c.Sign)
	out.MainKeyBirth = guard(a, c.MainKeyBirth)
	out.MainKeySign = guard(a, c.MainKeySign)
	out.CompanyBirth = guardPurpose(a, c.CompanyBirth)
	out.CompanySign = guardPurpose(a, c.CompanySign)
	out.CompanyRenew = guardPurpose(a, c.CompanyRenew)
	return out
}

// guardPurpose is [guard] for a card that is opened for the key of one purpose.
func guardPurpose[C any](a allowed, open func(context.Context, uint32, int, string) (C, error)) func(context.Context, uint32, int, string) (C, error) {
	if open == nil {
		return nil
	}
	return func(ctx context.Context, serial uint32, row int, purpose string) (C, error) {
		if err := a.check(serial); err != nil {
			var none C
			return none, err
		}
		return open(ctx, serial, row, purpose)
	}
}

func guard[C any](a allowed, open func(context.Context, uint32, int) (C, error)) func(context.Context, uint32, int) (C, error) {
	if open == nil {
		return nil
	}
	return func(ctx context.Context, serial uint32, row int) (C, error) {
		if err := a.check(serial); err != nil {
			var none C
			return none, err
		}
		return open(ctx, serial, row)
	}
}

// seat is a card that is plugged in. serial is 0 until the card said it. id is its name for the page while nobody knows the card.
type seat struct {
	plug   usbreader.Plug
	serial openpgpapp.Serial
	id     string
	// asked is true when the card was read, or will not be read any more. tried is true once it was asked, also when
	// it was busy.
	asked, tried bool
	// failed is true for a card that could not be read: nobody knows which one it is. A key that says that it has no serial
	// number, and a card that was pulled out while it was asked, are none.
	failed bool
	// who is what the card said of itself, zero when it said nothing.
	who mgmtapp.Identity
}

// readAgain is the time between two looks at a card that another program holds.
const readAgain = 500 * time.Millisecond

// table are the cards that are plugged in. A card is known by its serial number and never by its port or its order.
type table struct {
	identify func(usbreader.Plug) (mgmtapp.Identity, error)
	// moved is called after every change.
	moved func()
	// use is held by whoever talks to a card, so that a card is not asked which one it is in the middle of a ceremony.
	use sync.Mutex

	mu    sync.Mutex
	seats []*seat
	ids   map[openpgpapp.Serial]string
	count int
	wake  chan struct{}
	// gone are the cards that were pulled out since the last forgetGone and are not back, and back the one that was put
	// back last.
	gone map[openpgpapp.Serial]bool
	back openpgpapp.Serial
	// came counts how many times each card was plugged in.
	came map[openpgpapp.Serial]int
}

func newTable(identify func(usbreader.Plug) (mgmtapp.Identity, error), moved func()) *table {
	return &table{identify: identify, moved: moved, ids: map[openpgpapp.Serial]string{}, gone: map[openpgpapp.Serial]bool{}, came: map[openpgpapp.Serial]int{}, wake: make(chan struct{}, 1)}
}

// forgetGone begins anew to keep which cards are pulled out and put back.
func (t *table) forgetGone() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.gone)
	t.back = 0
}

// pulled reports whether a card was pulled out since forgetGone and is not back, and which card was put back last.
func (t *table) pulled() (gone bool, back openpgpapp.Serial) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.gone) > 0, t.back
}

// newID is an ID for the page. It says nothing about the card.
func (t *table) newID() string {
	t.count++
	return "card-" + strconv.Itoa(t.count)
}

// told takes one change of the ports.
func (t *table) told(c usbreader.Change) {
	t.mu.Lock()
	if c.Kind == usbreader.Left {
		t.seats = slices.DeleteFunc(t.seats, func(s *seat) bool {
			if s.plug == c.Plug && s.serial != 0 {
				t.gone[s.serial] = true
			}
			return s.plug == c.Plug
		})
	} else {
		t.seats = append(t.seats, &seat{plug: c.Plug, id: t.newID()})
	}
	t.mu.Unlock()
	select {
	case t.wake <- struct{}{}:
	default:
	}
	t.moved()
}

// read asks each card that came which one it is, until ctx ends.
func (t *table) read(ctx context.Context) {
	for {
		again := false
		for _, s := range t.unread() {
			if ctx.Err() != nil {
				return
			}
			again = t.ask(s) || again
		}
		var later <-chan time.Time
		if again {
			later = time.After(readAgain)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.wake:
		case <-later:
		}
	}
}

func (t *table) unread() []*seat {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(t.seats), func(s *seat) bool { return s.asked })
}

// ask asks one card and reports whether it can be asked again.
func (t *table) ask(s *seat) (again bool) {
	t.use.Lock()
	who, err := t.identify(s.plug)
	t.use.Unlock()
	t.mu.Lock()
	s.tried = true
	switch {
	case err == nil:
		s.asked, s.serial = true, who.Serial
		s.who = who
		t.came[who.Serial]++
		if t.gone[who.Serial] {
			delete(t.gone, who.Serial)
			t.back = who.Serial
		}
		if id := t.ids[who.Serial]; id != "" {
			s.id = id
		}
		t.ids[who.Serial] = s.id
	case errors.Is(err, usbreader.ErrBusy), errors.Is(err, usbreader.ErrNoPermission):
		again = true
	default:
		s.asked, s.failed = true, !isAny(err, mgmtapp.ErrNoSerial, usbreader.ErrUnplugged, usbreader.ErrReplaced)
	}
	t.mu.Unlock()
	t.moved()
	return again
}

// plugged are the cards that are there now, in the order of their IDs. A copy.
func (t *table) plugged() []seat {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]seat, 0, len(t.seats))
	for _, s := range t.seats {
		out = append(out, *s)
	}
	return out
}

// here reports whether the card is plugged in.
func (t *table) here(serial openpgpapp.Serial) bool {
	return slices.ContainsFunc(t.plugged(), func(s seat) bool { return s.serial == serial && serial != 0 })
}

// times is how many times the card was plugged in until now.
func (t *table) times(serial openpgpapp.Serial) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.came[serial]
}

// lacks reports whether the card said that it does not have the application, and off whether it said that it has it and that it
// is switched off over USB. Such a part cannot be seen, and it keeps its keys. A card that says nothing of its applications is
// taken to have them all.
func (t *table) lacks(serial openpgpapp.Serial, app mgmtapp.Apps) (lacks, off bool) {
	for _, s := range t.plugged() {
		if s.serial != serial || serial == 0 || !s.who.HasUSB {
			continue
		}
		there := s.who.USB.Supported&app != 0
		return !there, there && s.who.USB.Enabled&app == 0
	}
	return false, false
}

// idOf is the ID of a card for the page, which it keeps when it is pulled out and put back.
func (t *table) idOf(serial openpgpapp.Serial) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ids[serial] == "" {
		t.ids[serial] = t.newID()
	}
	return t.ids[serial]
}

// firmwareText is the firmware as a person reads it, "" when the card gave none.
func firmwareText(v [3]byte) string {
	if v == ([3]byte{}) {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
}

// oldFirmware reports whether the card says a firmware that no card of a key may have.
func oldFirmware(v [3]byte) bool {
	return v != ([3]byte{}) && slices.Compare(v[:], mgmtapp.MinFirmware[:]) < 0
}

// formWord is the size and the plug of a card, by the form factor byte of its maker's tools. "" is a code that ritueel does
// not know, and then nothing is said.
func formWord(form byte) string {
	words := []string{1: "a", 2: "a-nano", 3: "c", 4: "c-nano", 5: "c-lightning", 6: "a-bio", 7: "c-bio"}
	if int(form) >= len(words) {
		return ""
	}
	return words[form]
}

// The shapes of a card, which decide how it is drawn and where it is touched.
const (
	shapeFull = "full" // full size with a round contact
	shape5C   = "5c"   // USB-C without NFC, with a contact on each long edge
	shapeNano = "nano"
	shapeBio  = "bio" // with a reader of fingerprints
)

// shapeOf is the shape of a card, and "" when what the card said does not give it.
func shapeOf(who mgmtapp.Identity) string {
	switch formWord(who.FormFactor) {
	case "a-nano", "c-nano":
		return shapeNano
	case "a-bio", "c-bio":
		return shapeBio
	case "a":
		if who.HasNFC {
			return shapeFull
		}
	case "c":
		switch {
		case who.HasNFC:
			return shapeFull
		case who.NoNFC:
			return shape5C
		}
	}
	return ""
}

// noPart says in one sentence why a card cannot have the role, by the applications that it has and that are switched on
// over USB. "" is a card that can, or one that says nothing of them.
func noPart(who mgmtapp.Identity, role string) string {
	need, place, part := mgmtapp.AppPIV, "a root key", "a root key (PIV)"
	if role == RoleDay {
		need, place, part = mgmtapp.AppOpenPGP, "a GPG key", "GPG keys (OpenPGP)"
	}
	switch {
	case !who.HasUSB:
		return ""
	case who.USB.Supported&(mgmtapp.AppPIV|mgmtapp.AppOpenPGP) == 0 && who.USB.Supported&mgmtapp.AppFIDO2 != 0:
		return cardfacts.PasskeysOnly
	case who.USB.Supported&need == 0:
		return "This card has no place for " + place + "."
	case who.USB.Enabled&need == 0:
		return "Its part for " + part + " is switched off."
	}
	return ""
}

// shownDigits is how many digits of a serial number are shown.
const shownDigits = 4

// lastDigits are the digits by which a person tells a plugged card from the others: the last four, and more only while
// another plugged card ends the same way. They are for the screen of the person and stand in no error and no file.
func lastDigits(serial openpgpapp.Serial, seats []seat) string {
	if serial == 0 {
		return ""
	}
	own := serial.String()
	n := min(shownDigits, len(own))
	for ; n < len(own); n++ {
		if !slices.ContainsFunc(seats, func(p seat) bool {
			return p.serial != serial && strings.HasSuffix(p.serial.String(), own[len(own)-n:])
		}) {
			break
		}
	}
	return own[len(own)-n:]
}

// serialOf is the number in a card file.
func serialOf(text string) (openpgpapp.Serial, error) {
	s, err := openpgpapp.ParseSerial(text)
	if err != nil {
		return 0, fmt.Errorf("app: a card file has no serial number that can be used")
	}
	return s, nil
}

// The colours of the cards, by their usual names. A card with another name gets the next one of its kind.
var (
	rootColours = []string{"blue", "gold", "olive", "plum"}
	dayColours  = []string{"rose", "teal", "slate"}
)

// colourOf is the colour of the n-th card of a role, from 0.
func colourOf(role string, n int) string {
	if role == RoleRoot {
		return rootColours[n%len(rootColours)]
	}
	return dayColours[n%len(dayColours)]
}
