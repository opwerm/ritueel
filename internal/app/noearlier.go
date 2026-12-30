package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the start of the goal for a person who has no GPG key yet (record 0027). No old key is opened: the person says whose keys
// these are, and the two main keys are born on the two root cards.

// errNoEarlierKey ends the step "open your old key" when the person says that they have none: the goal is led again, without that step.
var errNoEarlierKey = errors.New("app: the person has no earlier key")

const whoTitle = "ritueel cannot use this name and address"

// sayWho is the step "say whose keys these are". It starts the bundle, so that the goal can go on later: keep writes the plan file.
// card is the name of the first root card.
func (l *Leader) sayWho(ctx context.Context, card string, keep func(owner, dir string) error) error {
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actWho)
		if err != nil {
			return err
		}
		p := person{name: a.name, address: a.address, test: openpgp.HasTestMark(a.name + " <" + a.address + ">")}
		if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(bornSettings(p))); err != nil {
			if err := l.Say(ctx, whoTitle, "Type your name, with no space at its start or end, and a mail address like person@example.org."); err != nil {
				return err
			}
			continue
		}
		if !p.test && !l.s.cfg.RealRootCards {
			if err := l.Say(ctx, whoTitle, testOnlyName, "Nothing was written."); err != nil {
				return err
			}
			continue
		}
		if l.s.dir == "" {
			dir, err := l.s.cfg.Keeper.NewBundle(p.name)
			if err != nil {
				return err
			}
			if err := keep(p.name, dir); err != nil {
				return err
			}
			l.s.setDir(dir)
		}
		if err := l.settle(ctx, ""); err != nil {
			return err
		}
		return startBornBundle(l.s.dir, p, card, l.s.cfg.Now())
	}
}

// startBornBundle makes the bundle of a person who has no key yet. Its root file lists the first main key, with replaces: none, so
// that every command knows from the start that nothing is taken over; [wantRootCard] enters the standby with its card. The settings
// come last, so a bundle that has them has the root file too.
func startBornBundle(dir string, p person, card string, now time.Time) error {
	opt := starterOf(p, now)
	opt.NoEarlierKey = true
	return writeStart(dir, opt, bornRoot(p, card), bornSettings(p))
}

func bornRoot(p person, card string) string {
	return "version: 1\nkind: openpgp\n" + testLine(p) + "encryption: false\nkeys:\n" +
		"  - {label: " + rootLabels[0] + ", role: published, card: " + card + ", replaces: none, user_ids: [" + quoted(p.address) + "]}\n"
}

func bornSettings(p person) string { return settingsOf(p, "[openpgp-card, piv]") }

// hasNoEarlierKey reports whether the root file of the bundle lists no old key.
func hasNoEarlierKey(fsys fsx.FS) bool {
	data, err := fsx.ReadFile(fsys, openpgpRootPath)
	return err == nil && !listsAdopted(string(data))
}

func listsAdopted(root string) bool { return strings.Contains(root, "role: adopted") }
