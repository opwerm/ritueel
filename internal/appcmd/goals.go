package appcmd

import (
	"errors"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/goalterm"
	"ritueel.id/ritueel/internal/owners"
)

// errBusy says that another program of the person writes their keys.
var errBusy = errors.New("ritueel app or another ritueel keys make is open already. Finish there, or close it first")

// Goals is what a goal at a terminal needs of the same computer (record 0022): its readers, its places and the list of
// owners, which the app and a goal hold one at a time.
func (c *Computer) Goals() *goalterm.Computer {
	return &goalterm.Computer{
		Readers: c.Readers,
		Places:  finder{Disks: c.Disks},
		Fault:   faultLine,
		Keeper: func(home, settings string, now func() time.Time, fault func(error)) (app.Keeper, func(), error) {
			if home == "" {
				return nil, nil, errors.New("the home folder is not known, so ritueel cannot keep your list of keys")
			}
			store, err := owners.Open(home, settings)
			if err != nil {
				return nil, nil, errors.New("the home folder is not known, so ritueel cannot keep your list of keys")
			}
			unlock, err := lockOne(store.DataPath())
			switch {
			case errors.Is(err, ErrOpen):
				return nil, nil, errBusy
			case err != nil:
				return nil, nil, errors.New("ritueel cannot make its folder in your home folder")
			}
			return &keeper{store: store, now: now, fault: fault}, unlock, nil
		},
		Practice: func(home, settings string, now func() time.Time, fault func(error)) (app.Keeper, error) {
			return practiceKeeper(home, settings, now, fault)
		},
	}
}

// practiceKeeper is the keeper of practising. Its list and its folders are apart from those of the real keys, and it is used
// only while the lock of the real ones is held.
func practiceKeeper(home, settings string, now func() time.Time, fault func(error)) (*keeper, error) {
	store, err := owners.OpenPractice(home, settings)
	if err != nil {
		return nil, errors.New("the home folder is not known, so ritueel cannot practise")
	}
	return &keeper{store: store, now: now, fault: fault, practice: true}, nil
}
