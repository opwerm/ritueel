// Command ritueel is the command line of ritueel. It is the one place that exits and holds the
// process's own streams; everything else is in internal/cli.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"atoom.id/common/harden"
	"atoom.id/common/nodump"

	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

func main() {
	// Only after the program started itself again out of swap. It comes first because a process that is closed to
	// other programs cannot write its own name, and it holds nothing yet.
	tidyAfterStartAgain(os.Args[0])
	// A run holds opened keys, PINs and passphrases. From here on no core file is written, and no other program of the
	// same person reads the memory of this one.
	if err := nodump.Process(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "ritueel: the memory of the program cannot be closed to other programs, so it does not start:", err)
		os.Exit(1)
	}
	ignoreBrokenPipe()
	// the app and the goals at a terminal work with one computer
	computer := appcmd.ThisComputer(os.Getenv)
	env := cli.Env{
		Stdin:            os.Stdin,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
		Build:            buildinfo.Read(),
		Now:              time.Now,
		Harden:           hardenProcess,
		Again:            startAgain,
		StdinIsTerminal:  stdinIsTerminal(),
		CardPorts:        usbreader.List,
		CardOpener:       usbreader.Open,
		ManagementOpener: usbreader.OpenManagement,
		Term:             os.Getenv("TERM"),
		App:              computer,
		Goals:            computer.Goals(),
		Cards:            cli.CardHands{Plugs: usbreader.Plugs, Identify: usbreader.Identify, DayHand: computer.Readers.DayHand},
	}
	// without a home folder every command that is given --dir still works
	if home, err := os.UserHomeDir(); err == nil {
		env.Home = home
	}
	env.ConfigDir = owners.SettingsDir(env.Home, os.Getenv("XDG_CONFIG_HOME"))
	os.Exit(int(cli.Run(context.Background(), os.Args[1:], withNetwork(env))))
}

// The two calls of the protection. A test replaces them; the program never does.
var (
	registerSwapLossHook = harden.OnSwapLoss
	protectProcess       = harden.Process
)

// hardenProcess is the full protection of a process that holds opened keys. The hook is registered first, so that no
// loss of swap comes before it.
func hardenProcess(onSwapLoss func(error)) error {
	registerSwapLossHook(onSwapLoss)
	_, err := protectProcess()
	return err
}

// stdinIsTerminal reports whether standard input is a character device, which is what a terminal is. A
// pipe, a file and a closed standard input are not. It asks the process once and holds no state.
func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
