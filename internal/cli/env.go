package cli

import (
	"context"
	"io"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/goalterm"
	"ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/publish"
)

// Env is everything a run needs from the outside: the three streams, the build information
// and the clock. Nothing in this package reads a global. A nil stream is replaced by an empty
// reader or by io.Discard, and a nil clock by time.Now.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Build  buildinfo.Info
	// Now is the clock; a command that needs the time calls it and reads nothing else.
	Now func() time.Time
	// StdinIsTerminal is true only when Stdin is a terminal. A typed confirmation is read only then
	// (record 0005, rule 9; record 0010, rule 13); the zero value is false, so a run that was not told
	// that a person is there asks for --confirm.
	StdinIsTerminal bool
	// Self describes the program that runs, for the member ritueel of a report, as the plan of a ceremony does; nil means
	// buildinfo.Self, which hashes the file of the running program.
	Self func() (buildinfo.Program, error)
	// Harden protects the process before a command touches a key, a PIN, a passphrase or a card, and registers
	// onSwapLoss to be called when swap appears later. Only the program itself sets it; a test sets a fake. Nil means
	// that the process cannot be protected: such a command then refuses.
	Harden func(onSwapLoss func(reason error)) error
	// Again starts the program again, with the same arguments, where its memory cannot swap. A command calls it when
	// Harden could not keep the memory out of swap, before anything is read or said. It does not return when it could
	// start; else it says why in plain words. Only the program itself sets it; nil means that there is no such place.
	Again func() error
	// Terminal is where the passphrases of an adoption are asked for when --passphrase-fd is not given. Nil means the
	// terminal of Stdin, which is a terminal only when Stdin is the file of one; a test puts a terminal of its own here.
	Terminal prompt.Terminal
	// CardPorts and CardOpener are how a ceremony that makes a key on a card finds and opens the card. Only the program
	// itself sets them, to the USB reader; a test sets ones of its own, so that no test reaches a real card. The zero
	// value means that this program cannot reach a card: a run that makes a key is then an error, before anything is
	// asked. withDefaults does not fill them.
	CardPorts  CardPorts
	CardOpener CardOpener
	// ManagementOpener is how the adoption of a root card reaches the management application of the card; only the program itself sets it,
	// to the USB reader. Nil means that this program cannot reach a card for that: the run is then an error, before anything is asked.
	ManagementOpener ManagementOpener
	// RootCardOpener opens the root card of an adoption. A test sets one of its own; nil is the driver on the USB devices of the machine,
	// which refuses a test binary.
	RootCardOpener RootCardOpener
	// PINCheckOpener opens the root card of cards check-pin. A test sets one of its own; nil is the driver on the USB devices of the
	// machine, which refuses a test binary.
	PINCheckOpener PINCheckOpener
	// PINUnlockOpener opens the root card of cards unlock, as PINCheckOpener does for cards check-pin.
	PINUnlockOpener PINUnlockOpener
	// MainKeyBirthOpener and MainKeySignOpener open a root card of a birth, for the key and for the signatures. A test sets its own; nil is the
	// driver on the USB devices of the machine, which refuses a test binary.
	MainKeyBirthOpener MainKeyBirthOpener
	MainKeySignOpener  MainKeySignOpener
	// CompanyBirthOpener and CompanyKeyOpener open a root card of a company's birth, for the key of one purpose and for its signatures. A test
	// sets its own; nil is the driver on the USB devices of the machine, which refuses a test binary.
	CompanyBirthOpener CompanyBirthOpener
	CompanyKeyOpener   CompanyKeyOpener
	// CompanyRenewOpener opens the root card of a renewal of a company's root, for the key of one purpose. A test sets its own; nil is the
	// driver on the USB devices of the machine, which refuses a test binary.
	CompanyRenewOpener CompanyRenewOpener
	// Term is the value of TERM. A company's birth shows its papers on the alternate screen, and an empty value has none.
	Term string
	// Home is the home folder of the person, as a whole path. The list of owners is found below it. Only the program itself
	// sets it, and a test sets a made-up one. Empty means that this program does not know it: the words that look at the
	// list then ask for --dir.
	Home string
	// App is what the word app needs of the computer: the window, the readers, the disks and the normal browser. Only the
	// program itself sets it, and a test sets a made-up one. Nil means that this program cannot open a window.
	App *appcmd.Computer
	// Cards is how the commands on one card reach it. The zero value means that this program cannot reach a card for them.
	Cards CardHands
	// RootSignOpener opens the root card of the published key for the signatures of a later ceremony. A test sets its own; nil is the driver on
	// the USB devices of the machine, which refuses a test binary.
	RootSignOpener RootSignOpener
	// SigningService reaches the cloud key service for sign release. A test sets its own; nil is the service with the caller's own
	// credentials, which refuses a test binary.
	SigningService SigningService
	// KeyReader reads a requester's key of the store aws-kms for check 7. A test sets its own; nil is the cloud key service with the
	// caller's own credentials, which loads nothing until such a key is read and refuses a test binary.
	KeyReader kms.Connector
	// Network is how publish asks a server. Only the program itself sets it, in a file that the offline build leaves out;
	// a test sets one of its own, so that no test reaches a real server. Nil means that this program cannot reach the
	// network: publish is then an error, before anything is asked.
	Network publish.Network
	// ConfigDir is ritueel's folder of settings, as [owners.SettingsDir] gives it, with the list of owners and the person's
	// own list of key servers. Empty means the list of owners in ~/.config/ritueel below Home, and no list of key servers:
	// publish then stops, because it does not guess which one applies.
	ConfigDir string
	// Goals is what the goal commands need of the computer: its card readers, its places and the list of the person's keys.
	// Only the program itself sets the real one, and a test sets a made-up computer. Nil means that this program cannot
	// lead a goal: `keys make gpg` then fails before anything is asked.
	Goals *goalterm.Computer
	// CloudAdmin and CloudCeremony take the sessions for a company's root in the cloud key service, CloudSigningAdmin the one for a signing key there,
	// and CloudPause waits between two tries of a check. A test sets its own; nil is the caller's own AWS configuration, which refuses a test binary,
	// and the clock.
	CloudAdmin        CloudAdminConnector
	CloudCeremony     CloudCeremonyConnector
	CloudSigningAdmin CloudSigningAdminConnector
	CloudPause        func(ctx context.Context, d time.Duration) error
}

// withDefaults returns the Env with every nil stream replaced, so that the command line
// library never falls back to the process's own streams.
func (e Env) withDefaults() Env {
	if e.Stdin == nil {
		e.Stdin = strings.NewReader("")
	}
	if e.Stdout == nil {
		e.Stdout = io.Discard
	}
	if e.Stderr == nil {
		e.Stderr = io.Discard
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	return e
}
