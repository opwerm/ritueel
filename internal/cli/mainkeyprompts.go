package cli

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// The usage errors of apply of the birth of new main keys on two root cards.
const (
	birthNoDescriptor  = "this apply makes new main keys on two root cards, and each passphrase and PIN is typed at a terminal: leave --passphrase-fd out"
	birthNoTerminal    = "this apply makes new main keys on two root cards, which asks for passphrases and PINs at a terminal only, and standard input is not a terminal: run it at a terminal"
	birthCardPort      = "--card-port names one USB port, and this apply uses two root cards: ritueel finds each card by its serial number, so leave the flag out"
	birthRevocationDir = "apply needs --revocation-dir DIR, the folder for the revocation files; make it first, outside the bundle and its work tree"
	notABirthRevoke    = "--revocation-dir is for the apply that makes new main keys on root cards, and this apply makes none: leave the flag out"
)

// MainKeyBirthOpener is the form of [ceremony.MainKeysIn.Birth].
type MainKeyBirthOpener func(ctx context.Context, serial uint32, row int) (ceremony.MainKeyBirthCard, error)

// MainKeySignOpener is the form of [ceremony.MainKeysIn.Sign].
type MainKeySignOpener func(ctx context.Context, serial uint32, row int) (ceremony.MainKeySignCard, error)

// birthRunIn gives the RunIn of a birth the way to reach both root cards and to ask the person. It judges, before anything is opened, asked or
// written, the command line, that this program can reach a card, that there is a terminal and that the key directory holds the key file.
func birthRunIn(c *Call, in *ceremony.RunIn, plan *files.MainKeyBirthPlan, bundleDir string) error {
	switch {
	case c.FlagSet(flagCardPort):
		return UsageError{Msg: birthCardPort}
	case c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: birthNoDescriptor}
	case c.FlagSet(flagImport):
		return UsageError{Msg: importAlreadyAdopted}
	case c.FlagString(flagRevocationDir) == "":
		return UsageError{Msg: birthRevocationDir}
	case c.Env.CardPorts == nil || c.Env.ManagementOpener == nil:
		return errors.New("this program cannot reach a smart card, and this apply makes keys on two; nothing was written")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: birthNoTerminal}
	}
	if err := ceremony.CheckChangeKeyDir(in.KeyDir, bundleDir, plan.Adopted.Label); err != nil {
		return applyError(err)
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	p := mainKeyPrompts{src: src, plan: plan}
	in.Passphrases, in.PassphrasesAgain = p, true
	in.MainKeys = ceremony.MainKeysIn{
		Prompts:       p,
		Birth:         c.Env.MainKeyBirthOpener,
		Sign:          c.Env.MainKeySignOpener,
		Management:    managementBySerial(c.Env.CardPorts, c.Env.ManagementOpener),
		RevocationDir: c.FlagString(flagRevocationDir),
	}
	return nil
}

// managementBySerial returns the way to open the management application of the root card with a serial number, when several cards are connected.
// It opens one port after another and keeps the card with that number; another card is only asked which card it is. When no port has the card,
// the error is that of a card another program holds, or of a port that could not be opened, or [openpgpapp.ErrWrongSerial].
func managementBySerial(list CardPorts, open ManagementOpener) func(context.Context, openpgpapp.Serial) (ceremony.ManagementSession, error) {
	return func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ports, err := list()
		if err != nil {
			return nil, fmt.Errorf("the connected cards could not be listed: %w", err)
		}
		var held, failed error
		for _, port := range ports {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			s, err := open(usbreader.Choice{Port: port, Serial: serial.String()}, mgmtapp.Options{})
			switch {
			case err == nil:
				return s, nil
			case errors.Is(err, openpgpapp.ErrWrongSerial):
				// Its text holds both serial numbers, so none of it is taken over.
			case errors.Is(err, usbreader.ErrBusy):
				held = fmt.Errorf("another program holds the card at USB port %s: %w", port, err)
			default:
				failed = fmt.Errorf("the card at USB port %s could not be opened: %w", port, err)
			}
		}
		switch {
		case held != nil:
			return nil, held
		case failed != nil:
			return nil, failed
		}
		return nil, openpgpapp.ErrWrongSerial
	}
}

// mainKeyPrompts is [ceremony.MainKeyPrompts] and the source of the passphrase of the key file of the adopted key, at a terminal.
type mainKeyPrompts struct {
	src  *prompt.Source
	plan *files.MainKeyBirthPlan
}

func (p mainKeyPrompts) Passphrase(ctx context.Context, purpose software.Purpose) ([]byte, error) {
	return p.src.BirthKeyPassphrase(ctx, purpose, jsonset.EscapeExact(p.plan.Adopted.Label))
}

func (p mainKeyPrompts) SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error) {
	for _, k := range p.plan.Keys {
		if k.SealedFile.Path == path {
			return p.src.BirthSealedPassphrase(ctx, jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial), jsonset.EscapeExact(path), again)
		}
	}
	return nil, errors.New("the sealed file that is asked for is of no card of the plan")
}

func (p mainKeyPrompts) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	return p.src.BirthPIN(ctx, jsonset.EscapeExact(card), jsonset.EscapeExact(serial))
}

func (p mainKeyPrompts) Fingerprints(ctx context.Context) ([]byte, error) {
	a, b := p.plan.Keys[0], p.plan.Keys[1]
	return p.src.BirthYes(ctx, jsonset.EscapeExact(a.Card), jsonset.EscapeExact(a.Serial), jsonset.EscapeExact(b.Card), jsonset.EscapeExact(b.Serial))
}
