package weblink

import (
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// ErrNotOpened marks a link that no browser took. The person can type the address, so a page shows it.
var ErrNotOpened = errors.New("weblink: the normal browser did not open")

// openWait is how long the program that opens a link may take to say that it failed. When it becomes the browser itself, it
// runs until the person closes that.
const openWait = 3 * time.Second

// Opener opens links in the normal browser of a person.
type Opener struct {
	getenv func(string) string
	// programs are the places of the program that knows the normal browser. The first one that is there is taken.
	programs []string
	wait     time.Duration
}

// NewOpener makes an opener. getenv reads the environment of the person.
func NewOpener(getenv func(string) string) *Opener {
	return &Opener{getenv: getenv, programs: openers, wait: openWait}
}

// passed are the variables that the browser gets: what it needs to find its settings, the screen and the other programs of
// the desktop. Others stay here, because the environment of ritueel can hold the sign-in of a cloud account, and the
// browser runs on for days.
var passed = []string{
	"HOME", "USER", "LOGNAME", "PATH", "LANG", "LANGUAGE", "LC_ALL", "BROWSER",
	"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
	"DESKTOP_SESSION", "GNOME_DESKTOP_SESSION_ID", "KDE_FULL_SESSION", "KDE_SESSION_VERSION",
	"XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP", "XDG_RUNTIME_DIR",
	"XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_HOME", "XDG_DATA_DIRS",
}

// Open opens a link and returns its address, also when the browser did not open ([ErrNotOpened]). A name that is on no list
// is an [ErrUnknown], and nothing starts.
func (o *Opener) Open(l Link) (address string, err error) {
	address, err = Address(l)
	if err != nil {
		return "", err
	}
	program := ""
	for _, p := range o.programs {
		if found, err := exec.LookPath(p); err == nil {
			program = found
			break
		}
	}
	if program == "" {
		return address, fmt.Errorf("%w: this system has no program that knows the normal browser", ErrNotOpened)
	}
	cmd := exec.Command(program, address)
	cmd.Dir = "/" // The browser must not keep a stick busy on which ritueel was started.
	cmd.Env = []string{}
	for _, name := range passed {
		if value := o.getenv(name); value != "" {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	apart(cmd)
	if err := cmd.Start(); err != nil {
		return address, fmt.Errorf("%w: %w", ErrNotOpened, err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case err := <-ended:
		if err != nil {
			return address, fmt.Errorf("%w: %w", ErrNotOpened, err)
		}
	case <-time.After(o.wait):
	}
	return address, nil
}
