package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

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
// written, the command line, that this program can reach a card, that there is a terminal and that the key directory holds the key file. The run
// itself waits for the two root cards.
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
	// the birth of a standby after the adopted key is revoked reads no key file
	if plan.Adopted != nil {
		if in.KeyDir == "" {
			return UsageError{Msg: needsKeyDir}
		}
		if err := ceremony.CheckChangeKeyDir(in.KeyDir, bundleDir, plan.Adopted.Label); err != nil {
			return applyError(err)
		}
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
		Ports:         c.Env.CardPorts,
		RevocationDir: c.FlagString(flagRevocationDir),
	}
	return nil
}

// managementBySerial returns the way to open the management application of the root card with a serial number, when several cards are connected.
// It opens one port after another and keeps the card with that number; another card is only asked which card it is. When no port has the card and
// every port was read, the error is [openpgpapp.ErrWrongSerial]. Otherwise it says first that the card was not found, and then which ports could
// not be read and why: a [ceremony.CardUnreadPortsError] around a [ceremony.BackendError] when another program holds one of them, else around a
// [ceremony.RefusedError].
func managementBySerial(list CardPorts, open ManagementOpener) func(context.Context, openpgpapp.Serial) (ceremony.ManagementSession, error) {
	return func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ports, err := list()
		if err != nil {
			return nil, fmt.Errorf("the connected cards could not be listed: %w", err)
		}
		var unread []string
		held := false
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
				held = true
				unread = append(unread, "USB port "+port+": another program may hold the card there, such as scdaemon of GnuPG or a PC/SC service; "+
					"to let go of it, run `gpgconf --kill scdaemon` or end that service (ritueel does not do that for you)")
			default:
				unread = append(unread, "USB port "+port+": "+jsonset.Escape(err.Error()))
			}
		}
		if len(unread) == 0 {
			return nil, openpgpapp.ErrWrongSerial
		}
		msg := "the root card with serial number " + serial.String() + " was not found; not every port could be read. " + strings.Join(unread, ". ") +
			". Then run this command again; nothing was written"
		var said error = &ceremony.RefusedError{Reasons: []string{reasonCardUnknown}, Msg: msg}
		if held {
			said = &ceremony.BackendError{Reasons: []string{reasonCardHeld}, Msg: msg}
		}
		return nil, &ceremony.CardUnreadPortsError{Ports: strings.Join(unread, ". "), Err: said}
	}
}

// mainKeyPrompts is [ceremony.MainKeyPrompts] and the source of the passphrase of the key file of the adopted key, at a terminal.
type mainKeyPrompts struct {
	src  *prompt.Source
	plan *files.MainKeyBirthPlan
}

func (p mainKeyPrompts) Passphrase(ctx context.Context, purpose software.Purpose) ([]byte, error) {
	if p.plan.Certifier != nil {
		return p.src.BirthStandbyKeyPassphrase(ctx, purpose, jsonset.EscapeExact(p.plan.Adopted.Label))
	}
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

func (p mainKeyPrompts) Cards(ctx context.Context, ask ceremony.MainKeyCards) error {
	card := func(c ceremony.MainKeyCardName) prompt.BirthCard {
		return prompt.BirthCard{Card: jsonset.EscapeExact(c.Card), Serial: jsonset.EscapeExact(c.Serial)}
	}
	change := prompt.BirthCardChange{Both: [2]prompt.BirthCard{card(ask.Both[0]), card(ask.Both[1])}, Unknown: ask.Unknown,
		Unread: jsonset.Escape(ask.Unread), Connected: ask.Connected}
	for _, c := range ask.Missing {
		change.Missing = append(change.Missing, card(c))
	}
	for _, name := range ask.TakeOut {
		change.TakeOut = append(change.TakeOut, jsonset.EscapeExact(name))
	}
	return p.src.BirthCards(ctx, change)
}

func (p mainKeyPrompts) Deletes(ctx context.Context, doomed []ceremony.MainKeyHalfBorn) ([]byte, error) {
	return p.src.BirthDelete(ctx, birthOldKeys(doomed))
}

// birthOldKeys are the keys of a stopped birth as the question for their delete shows them.
func birthOldKeys(doomed []ceremony.MainKeyHalfBorn) []prompt.BirthOldKey {
	keys := make([]prompt.BirthOldKey, len(doomed))
	for i, k := range doomed {
		keys[i] = prompt.BirthOldKey{Label: jsonset.EscapeExact(k.Label), Card: jsonset.EscapeExact(k.Card), Serial: jsonset.EscapeExact(k.Serial),
			Slot: jsonset.EscapeExact(k.Slot), PublicKeySHA256: jsonset.EscapeExact(k.PublicKeySHA256), Recorded: k.Recorded,
			Ceremony: jsonset.EscapeExact(k.Ceremony)}
	}
	return keys
}

func (p mainKeyPrompts) Fingerprints(ctx context.Context, shown []ceremony.MainKeyShown) ([]byte, error) {
	keys := make([]prompt.BirthKey, len(shown))
	for i, s := range shown {
		serial := ""
		for _, k := range p.plan.Keys {
			if k.Card == s.Card {
				serial = k.Serial
			}
		}
		keys[i] = prompt.BirthKey{Label: jsonset.EscapeExact(s.Label), Card: jsonset.EscapeExact(s.Card), Serial: jsonset.EscapeExact(serial),
			Fingerprint: jsonset.EscapeExact(s.Fingerprint)}
	}
	return p.src.BirthYes(ctx, keys)
}
