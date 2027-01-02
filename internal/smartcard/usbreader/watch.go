package usbreader

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	"atoom.id/key/usbccid"
)

// lookEvery is the time between two looks of [Watch] at the USB ports.
const lookEvery = 500 * time.Millisecond

// Plug is one plugging in of one device: it is over when the device leaves its port, and the same card put back is
// another Plug. Two are the same when == says so. A Plug that [Identify] takes comes only from [Watch].
type Plug struct {
	// Port is the USB port, as [Choice] takes it.
	Port string
	// seen is the device as the USB tree showed it, with the number that the system gives a device each time it is
	// plugged in.
	seen usbccid.Candidate
	// asked says that the card was powered on to be asked which one it is. All copies of a Plug share it.
	asked *atomic.Bool
}

// Place is where the device sits: its port, and the bus and device number that the system gave it. Both numbers are 0 for a
// Plug that did not come from [Watch]. Another program side of the same card is found with them.
func (p Plug) Place() (port string, bus, address int) { return p.Port, p.seen.Bus, p.seen.Address }

// Kind is what happened at a port.
type Kind int

// The kinds.
const (
	// WasThere is a card that sat in its port when the watch began. Nobody has just plugged it in.
	WasThere Kind = iota + 1
	// Came is a card that was plugged in.
	Came
	// Left is a card that was taken out.
	Left
)

// Change is one thing that happened at one port.
type Change struct {
	Kind Kind
	Plug Plug
}

// Watch looks at the USB ports now and then twice a second, and tells each change since the look before. It counts what
// [List] lists: devices of the maker Yubico with a smart-card interface. Like List it reads the tree of the system and
// nothing else, so no card is opened, claimed or asked, and it cannot say which card came: [Identify] does.
//
// Two cards that change places between two looks are found, because the system gives a device a new number each time it
// is plugged in: both ports then tell that a card left and that one came. A card that restarts by itself, as after a
// change of its applications, does the same. What left is told before what came. One case is not seen: while the
// computer sleeps, a card that is exchanged for one of the same model can keep the number. So a step opens its card
// with [Open] or [OpenManagement], which compare the serial number each time.
//
// tell is called on the goroutine of the caller, one change at a time. The next look waits for it, and nothing is lost
// by that but a card that came and left in the meantime.
//
// Watch returns when ctx ends, with the error of ctx, and tells nothing after that. It also returns when the ports cannot
// be read. That is no word that a card left. On a system other than Linux on amd64 or arm64 the error wraps
// [usbccid.ErrNotSupported]. A test never calls Watch, as it never calls [Open].
func Watch(ctx context.Context, tell func(Change)) error {
	return system{discover: usbccid.DiscoverHost}.watch(ctx, tell)
}

// Plugs are the devices that are plugged in now, as one look of [Watch] tells them: it opens nothing. It is for a command,
// which looks once. A test never calls it.
func Plugs() ([]Plug, error) {
	return system{discover: usbccid.DiscoverHost}.plugs()
}

func (s system) plugs() ([]Plug, error) {
	found, err := s.cards()
	if err != nil {
		return nil, err
	}
	now, _ := compare(nil, found)
	return now, nil
}

func (s system) watch(ctx context.Context, tell func(Change)) error {
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	var plugs []Plug
	for first := true; ; first = false {
		if err := ctx.Err(); err != nil {
			return err
		}
		found, err := s.cards()
		if err != nil {
			return err
		}
		var changes []Change
		plugs, changes = compare(plugs, found)
		for _, c := range changes {
			if first {
				c.Kind = WasThere
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			tell(c)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// compare holds the devices of a look to the plugs of the look before. A device that differs in anything, its number
// included, is another one. It returns the plugs of now, and what changed.
func compare(before []Plug, found []usbccid.Candidate) (now []Plug, changes []Change) {
	for _, p := range before {
		if !slices.Contains(found, p.seen) {
			changes = append(changes, Change{Kind: Left, Plug: p})
		}
	}
	for _, c := range found {
		if i := slices.IndexFunc(before, func(p Plug) bool { return p.seen == c }); i >= 0 {
			now = append(now, before[i])
			continue
		}
		p := Plug{Port: c.PortPath, seen: c, asked: new(atomic.Bool)}
		now = append(now, p)
		changes = append(changes, Change{Kind: Came, Plug: p})
	}
	return now, changes
}
