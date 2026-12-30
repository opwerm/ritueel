package weblink

import (
	"os/exec"
	"syscall"
)

// openers are the places where a system has xdg-open. The PATH of the person is not searched for it.
var openers = []string{"/usr/bin/xdg-open", "/usr/local/bin/xdg-open", "/run/current-system/sw/bin/xdg-open"}

// apart gives the browser a session of its own: it goes on when ritueel ends, and Ctrl-C at the terminal does not reach it.
func apart(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
