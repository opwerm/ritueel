package cli

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// applyAsker is [next.Asker] of apply: the person at the terminal, and the descriptor of --passphrase-fd for the
// passphrases of the key file when it was given.
type applyAsker struct {
	c       *Call
	console *ceremony.Console
	src     *prompt.Source
	input   passfd.Input
}

func (a *applyAsker) KeyFile(plan *ceremony.PlanOut) (software.PassphraseSource, bool) {
	switch {
	case a.input == nil:
		return a.src, true
	case plan.Adopts():
		return passfd.ForAdoption(a.input, plan.Adoption.SecretProtected), false
	}
	return passfd.ForOpening(a.input), false
}

func (a *applyAsker) CardUserPIN(ctx context.Context, card, serial string, rootCard bool) (apdu.Secret, error) {
	return cardUserPIN(a.src, a.console)(ctx, card, serial, rootCard)
}

func (a *applyAsker) SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error) {
	return setupPrompts{src: a.src, console: a.console}.SealedPassphrase(ctx, path, again)
}

func (a *applyAsker) Backup(underPublished bool) ceremony.EncryptionPrompts {
	return backupPrompts{src: a.src, underPublished: underPublished}
}

func (a *applyAsker) Load() ceremony.LoadPrompts { return backupPrompts{src: a.src} }

// CardSetup is told which card the set-up is of, and whether it is one of the published key, and so which passphrase to
// advise.
func (a *applyAsker) CardSetup(s *files.CardSetup) ceremony.SetupPrompts {
	return setupPrompts{src: a.src, console: a.console, underPublished: s.Published != "", card: s.Card, serial: s.Serial}
}

func (a *applyAsker) RootSigner() ceremony.RootSignerPrompts { return rootSignPrompts{src: a.src} }

func (a *applyAsker) RootCard() ceremony.RootCardPrompts { return rootCardPrompts{src: a.src} }

func (a *applyAsker) CardAnswer() ceremony.CardAnswerPrompts { return cardAnswerPrompts{src: a.src} }

func (a *applyAsker) MainKeys(birth *files.MainKeyBirthPlan) next.MainKeyAsker {
	return mainKeyPrompts{src: a.src, plan: birth}
}

func (a *applyAsker) Company(birth *files.CompanyBirthPlan) ceremony.CompanyPrompts {
	return companyPrompts{src: a.src, plan: birth, in: a.c.Env.Stdin, out: a.c.Env.Stderr, term: a.c.Env.Term}
}
