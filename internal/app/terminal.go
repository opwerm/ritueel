package app

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/next"
)

// This file is what a front at a terminal needs beside the window (record 0022): the yes of the command line, and to hear
// which ceremonies ran. Package goalterm is that front.

// Ran is one ceremony that a goal ran and that is recorded: what the command line needs to run it again. KeyDir and
// EndNotices are the folders of the run, "" for none, and ExportFile is the exported key that the run read, "" when it
// read none.
type Ran struct {
	Kind                                   next.Kind
	Bundle, KeyDir, EndNotices, ExportFile string
	// Revoked is the name of the card whose keys the run ended, and Reason why, as the command line says it.
	Revoked, Reason string
	// AdminProfile and CeremonyProfile are the profiles of the sessions of a run for a root in AWS KMS.
	AdminProfile, CeremonyProfile string
}

// profiles adds the profiles that a run in AWS KMS took its sessions from.
func (l *Leader) profiles(ran Ran) Ran {
	if j, ok := l.s.job.(cloudJob); ok {
		a := j.access()
		ran.AdminProfile, ran.CeremonyProfile = a.admin, a.ceremony
	}
	return ran
}

// confirm says how a run is confirmed, and gives its environment. In the window the person types a name. At a terminal the
// ceremony prints the plan and reads the first eight characters of its digest, as apply does (record 0005, rule 9).
func (l *Leader) confirm(w ceremony.Window) (ceremony.Env, ceremony.Confirm) {
	env := l.env()
	if l.s.cfg.Typed == nil {
		return env, ceremony.Confirm{Window: w}
	}
	env.In, env.Out = l.s.cfg.Typed()
	env.InIsTerminal = true
	return env, ceremony.Confirm{}
}

// gather asks for the secrets of the run when no question of the window came first: a yes that is typed at a terminal is no
// call of the window, so the first secret that the run wants brings them all.
func (a *asker) gather(ctx context.Context) error {
	if a.collected {
		return nil
	}
	return a.collect(ctx)
}
