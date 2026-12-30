package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
	"ritueel.id/ritueel/internal/window/yes"
)

type fsxWriter = fsx.Writer

// testCard is the kind of a card file that marks a test card.
const testCard = wanted.CardRehearsal

func yesIn(w window.Asker) ceremony.Window { return yes.In(w) }

// asker is the person of one run. It asks every question that it can know before the run right after the yes, on pages that follow each
// other, and then gives the window back, so that the list of touches can be seen. The run gets its answers from memory. A question that nobody
// could know before, such as the one about the new fingerprints, takes the window once more.
type asker struct {
	l       *Leader
	plan    *planned
	release func()

	// tries are the tries of the PINs, read before the yes.
	tries map[string]int
	pins  map[string][]byte
	// export and keyFile are the passphrases of the exported old key and of its locked file.
	export, keyFile []byte
	// collected is true once the secrets of the plan were asked for.
	collected bool
}

var (
	_ ceremony.Window = (*asker)(nil)
	_ next.Asker      = (*asker)(nil)
)

// errTries is a card whose PIN has no try left.
var errTries = errors.New("app: a card has no try left for its PIN")

// lockedError is errTries with the name of the card, for the page.
type lockedError struct{ card string }

func (e *lockedError) Error() string { return errTries.Error() }
func (e *lockedError) Unwrap() error { return errTries }

// wipe clears what the run did not take.
func (a *asker) wipe() {
	for _, pin := range a.pins {
		clear(pin)
	}
	a.pins = nil
	clear(a.export)
	clear(a.keyFile)
}

// needPINs are the cards whose PINs the run asks for, in their order.
func (a *asker) needPINs() (cards []next.Secret) {
	for _, s := range a.plan.needs.Secrets {
		if s.Kind == next.CardUserPIN || s.Kind == next.RootCardPIN {
			cards = append(cards, s)
		}
	}
	return cards
}

// look reads how many tries the PINs have. It sends no PIN.
func (a *asker) look(ctx context.Context) error {
	a.tries, a.pins = map[string]int{}, map[string][]byte{}
	for _, s := range a.needPINs() {
		serial, err := serialOf(s.Serial)
		if err != nil {
			return err
		}
		if s.Kind == next.RootCardPIN {
			a.tries[s.Card], err = a.l.rootTries(ctx, uint32(serial))
		} else {
			a.tries[s.Card], err = a.l.dayTries(ctx, serial)
		}
		if err != nil {
			return err
		}
		if a.tries[s.Card] < 1 {
			return &lockedError{s.Card}
		}
	}
	return nil
}

// Sign implements [ceremony.Window].
func (a *asker) Sign(ctx context.Context, q ceremony.WindowQuestion) (ceremony.WindowAnswer, error) {
	ans, err := yesIn(a.l.s.cfg.Window).Sign(ctx, q)
	if err != nil {
		return ans, err
	}
	return ans, a.collect(ctx)
}

// Begin implements [ceremony.Window].
func (a *asker) Begin(ctx context.Context, q ceremony.WindowQuestion) (ceremony.WindowAnswer, error) {
	ans, err := yesIn(a.l.s.cfg.Window).Begin(ctx, q)
	if err != nil {
		return ans, err
	}
	return ans, a.collect(ctx)
}

// collect asks for the secrets that the plan names, and gives the window back.
func (a *asker) collect(ctx context.Context) error {
	a.collected = true
	w := a.l.s.cfg.Window
	for _, s := range a.plan.needs.Secrets {
		var err error
		switch {
		case s.Kind == next.ExportPassphrase:
			if a.l.old == nil {
				return errors.New("app: the old key was not opened")
			}
			a.export = slices.Clone(a.l.old.pass)
		case s.Kind == next.KeyFilePassphrase && s.New:
			a.keyFile, err = w.Choose(ctx, question.Choice{What: question.Passphrase, Title: "Choose a passphrase for the file of your old key",
				Lines: []string{"ritueel locks your old key in a file with it. It is another passphrase than the one for your cards.",
					"You need it once more in this plan, when your old key signs for the new ones."}})
		case s.Kind == next.KeyFilePassphrase:
			a.keyFile, err = a.askKeyFile(ctx, "")
		}
		if err != nil {
			return err
		}
	}
	if err := a.askPINs(ctx); err != nil {
		return err
	}
	a.release()
	return nil
}

func (a *asker) askKeyFile(ctx context.Context, note string) ([]byte, error) {
	return a.l.s.cfg.Window.Secret(ctx, question.Secret{Title: "Open the locked file of your old key", Label: "Passphrase of that file", Note: note,
		Lines: []string{"Your old key signs for the new ones. This is the passphrase that you chose when ritueel locked it."}})
}

// askPINs asks for the PINs of the run, two on one page.
func (a *asker) askPINs(ctx context.Context) error {
	need := a.needPINs()
	for some := range slices.Chunk(need, 2) {
		q := question.PINs{Title: "Type the PIN of your card", Lines: []string{"The card asks for it before it signs. A wrong one uses up a try."}, Button: "Go on"}
		if len(some) > 1 {
			q.Title = "Type the PINs of your two cards"
		}
		for _, s := range some {
			what := question.GPGPIN
			if s.Kind == next.RootCardPIN {
				what = question.RootCardPIN
			}
			q.PINs = append(q.PINs, question.CardPIN{What: what, Card: s.Card, Tries: a.tries[s.Card]})
		}
		pins, err := a.l.s.cfg.Window.PINs(ctx, q)
		if err != nil {
			return err
		}
		for i, s := range some {
			a.pins[s.Card] = pins[i]
		}
	}
	return nil
}

// pin gives a PIN to the run, once.
func (a *asker) pin(card string) ([]byte, error) {
	pin := a.pins[card]
	if pin == nil {
		return nil, errors.New("app: a run asked for a PIN that its plan does not name")
	}
	delete(a.pins, card)
	return pin, nil
}

// late asks something in the middle of a run: it takes the window for one question.
func (a *asker) late(ctx context.Context, ask func() error) error {
	release, err := a.l.s.cfg.Window.Hold(ctx)
	if err != nil {
		return err
	}
	defer release()
	return ask()
}

// owners is the passphrase of the owner. When it does not open a file, the person types that of the file, which the Leader does not keep.
func (a *asker) owners(ctx context.Context, again bool) (pass []byte, err error) {
	if !again {
		return a.l.passphrase()
	}
	err = a.late(ctx, func() error {
		pass, err = a.l.s.cfg.Window.Secret(ctx, question.Secret{Title: "Your passphrase does not open this file", Label: "Passphrase of this file",
			Lines: []string{"The file was locked with another passphrase. Type that one."}})
		return err
	})
	return pass, err
}

// The methods of [next.Asker], and of the questions that it returns.

// KeyFile implements [next.Asker].
func (a *asker) KeyFile(*ceremony.PlanOut) (software.PassphraseSource, bool) { return a, true }

// Passphrase implements [software.PassphraseSource] for the old key.
func (a *asker) Passphrase(ctx context.Context, p software.Purpose) ([]byte, error) {
	if err := a.gather(ctx); err != nil {
		return nil, err
	}
	from := &a.keyFile
	if p.Role == software.Import {
		from = &a.export
	}
	if *from == nil && p.Role == software.KeyFile {
		if err := a.late(ctx, func() (err error) {
			a.keyFile, err = a.askKeyFile(ctx, "This passphrase does not open the file.")
			return err
		}); err != nil {
			return nil, err
		}
	}
	if *from == nil {
		return nil, errors.New("app: a run asked for a passphrase that its plan does not name")
	}
	pass := *from
	*from = nil // the run clears it
	return pass, nil
}

// CardUserPIN implements [next.Asker].
func (a *asker) CardUserPIN(ctx context.Context, card, _ string, _ bool) (apdu.Secret, error) {
	if err := a.gather(ctx); err != nil {
		return apdu.Secret{}, err
	}
	pin, err := a.pin(card)
	if err != nil {
		return apdu.Secret{}, err
	}
	return apdu.NewSecret(pin), nil
}

// SealedPassphrase implements [next.Asker] and the questions of every ceremony that opens a sealed file.
func (a *asker) SealedPassphrase(ctx context.Context, _ string, again bool) ([]byte, error) {
	return a.owners(ctx, again)
}

// BackupPassphrase opens the backup of the encryption key.
func (a *asker) BackupPassphrase(ctx context.Context, _ string, again bool) ([]byte, error) {
	return a.owners(ctx, again)
}

// NewPassphrase and NewBackupPassphrase lock a new file: with the passphrase of the owner (record 0026).
func (a *asker) NewPassphrase(context.Context) ([]byte, error) { return a.l.passphrase() }

// NewBackupPassphrase is [asker.NewPassphrase] for a backup.
func (a *asker) NewBackupPassphrase(context.Context) ([]byte, error) { return a.l.passphrase() }

// Backup, Load, CardSetup, RootSigner, RootCard and MainKeys implement [next.Asker].
func (a *asker) Backup(bool) ceremony.EncryptionPrompts { return a }

// Load implements [next.Asker].
func (a *asker) Load() ceremony.LoadPrompts { return a }

// CardSetup implements [next.Asker].
func (a *asker) CardSetup(*files.CardSetup) ceremony.SetupPrompts { return a }

// RootSigner implements [next.Asker].
func (a *asker) RootSigner() ceremony.RootSignerPrompts { return a }

// RootCard implements [next.Asker].
func (a *asker) RootCard() ceremony.RootCardPrompts { return a }

// MainKeys implements [next.Asker].
func (a *asker) MainKeys(*files.MainKeyBirthPlan) next.MainKeyAsker { return a }

// CardAnswer implements [next.Asker]: the bundle of the key answers the request of a new root on its own root cards.
func (a *asker) CardAnswer() ceremony.CardAnswerPrompts { return a }

// SourcePassphrase implements [ceremony.CardAnswerPrompts].
func (a *asker) SourcePassphrase(ctx context.Context, _ string, again bool) ([]byte, error) {
	if err := a.gather(ctx); err != nil {
		return nil, err
	}
	return a.owners(ctx, again)
}

// NewHandOverPassphrase implements [ceremony.CardAnswerPrompts]. The person types none: see [asker.handOver].
func (a *asker) NewHandOverPassphrase(ctx context.Context) ([]byte, error) {
	if err := a.gather(ctx); err != nil {
		return nil, err
	}
	return a.handOver()
}

// handOverMark makes the passphrase of an answer another one than that of the sealed files, which a birth holds it to.
const handOverMark = " hand-over"

// handOver is the passphrase of the answers that one bundle of the person writes for another one. It is made from the passphrase of the owner,
// so it is the same after a stop, and the person has nothing more to keep. It locks the same secrets as their passphrase does already.
func (a *asker) handOver() ([]byte, error) {
	pass, err := a.l.passphrase()
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	return slices.Concat(pass, []byte(handOverMark)), nil
}

// Company implements [next.Asker]. The goal of a certificate root makes no recovery keys and takes no pair over, so the questions about a paper
// and about the pair in software are refused.
func (a *asker) Company(birth *files.CompanyBirthPlan) ceremony.CompanyPrompts {
	return &companyAsker{asker: a, birth: birth}
}

// companyAsker answers the questions of the birth of a certificate root that adopted its own cards.
type companyAsker struct {
	*asker
	birth *files.CompanyBirthPlan
}

// errNoPaper is a question about a paper or a pair in software, which no plan of this program has.
var errNoPaper = errors.New("app: this goal makes no recovery keys")

// HandOverPassphrase implements [ceremony.CompanyPrompts]. The file with the secrets of a card is the one that this bundle sealed when it adopted
// the card, with the passphrase of the owner, or the answer of the bundle of their key.
func (a *companyAsker) HandOverPassphrase(ctx context.Context, path string, again bool) ([]byte, error) {
	if err := a.gather(ctx); err != nil {
		return nil, err
	}
	for _, k := range a.birth.Keys {
		switch {
		case k.Sealed != nil && k.Sealed.Path == path:
			return a.owners(ctx, again)
		case k.Answer != nil && k.Answer.Path == path && !again:
			return a.handOver()
		case k.Answer != nil && k.Answer.Path == path:
			// somebody answered at a terminal, with a passphrase of their own
			var pass []byte
			err := a.late(ctx, func() (err error) {
				pass, err = a.l.s.cfg.Window.Secret(ctx, question.Secret{Title: "Type the hand-over passphrase", Label: "Hand-over passphrase",
					Lines: []string{"This answer was locked with a passphrase of its own, when it was made at a terminal."}})
				return err
			})
			return pass, err
		}
	}
	return nil, errors.New("app: a run asked for an answer of another bundle")
}

// NewPassphrase implements [ceremony.CompanyPrompts].
func (a *companyAsker) NewPassphrase(context.Context, string) ([]byte, error) {
	return a.l.passphrase()
}

// SoftwarePassphrase and TakenPassphrase implement [ceremony.CompanyPrompts].
func (a *companyAsker) SoftwarePassphrase(context.Context) ([]byte, error) { return nil, errNoPaper }

// TakenPassphrase is [companyAsker.SoftwarePassphrase] for a pair that is taken over.
func (a *companyAsker) TakenPassphrase(context.Context) ([]byte, error) { return nil, errNoPaper }

// PIN implements [ceremony.CompanyPrompts].
func (a *companyAsker) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	return a.asker.PIN(ctx, card, serial)
}

// SwapCard implements [ceremony.CompanyPrompts]. Both cards were there before the yes, so one that is missing was pulled out.
func (a *companyAsker) SwapCard(context.Context, ceremony.CompanySwap) error {
	return errors.New("app: a root card was pulled out before the start")
}

// CheckPaperScreen and PaperScreen implement [ceremony.CompanyPrompts].
func (a *companyAsker) CheckPaperScreen() error { return errNoPaper }

// PaperScreen is [companyAsker.CheckPaperScreen] for the screen itself.
func (a *companyAsker) PaperScreen(context.Context) (ceremony.PaperScreen, error) {
	return nil, errNoPaper
}

// Deletes implements [ceremony.CompanyPrompts].
func (a *companyAsker) Deletes(ctx context.Context, keys []ceremony.MainKeyHalfBorn) ([]byte, error) {
	return a.asker.Deletes(ctx, keys)
}

// Fingerprints implements [ceremony.CompanyPrompts]: it asks whether the new keys are recorded. They are made, and nothing was signed with them.
func (a *companyAsker) Fingerprints(ctx context.Context, shown []ceremony.CompanyKeyMade) ([]byte, error) {
	words := []string{"These two keys were made now. Nothing was signed with them yet."}
	for _, k := range shown {
		words = append(words, fmt.Sprintf("%s: %s", k.Card, spaced(k.Pin)))
	}
	if err := a.sure(ctx, "Use these two new root keys", words, len(shown)); err != nil {
		return nil, err
	}
	return []byte("yes"), nil
}

// PIN is the PIN of a root card.
func (a *asker) PIN(ctx context.Context, card, _ string) ([]byte, error) {
	if err := a.gather(ctx); err != nil {
		return nil, err
	}
	return a.pin(card)
}

// WhichAdminPIN says that a card has the factory PIN: the person called it new.
func (a *asker) WhichAdminPIN(context.Context, bool) (ceremony.AdminPINAnswer, error) {
	return ceremony.AdminPINFactory, nil
}

// CurrentAdminPIN is the factory PIN too.
func (a *asker) CurrentAdminPIN(context.Context, bool) (apdu.Secret, bool, error) {
	return apdu.Secret{}, true, nil
}

// CurrentPUK is the factory PUK of a new root card.
func (a *asker) CurrentPUK(context.Context, bool) ([]byte, error) { return nil, nil }

// CurrentManagementKey is the factory key of a new root card.
func (a *asker) CurrentManagementKey(context.Context, bool) ([]byte, error) { return nil, nil }

// Cards implements the questions of a birth of main keys. The cards were there before the yes, so one that is missing now was pulled out, and the
// run ends before anything was made.
func (a *asker) Cards(context.Context, ceremony.MainKeyCards) error {
	return errors.New("app: a root card was pulled out before the start")
}

// Fingerprints asks whether the new keys are recorded. They are made, and nothing was signed with them.
func (a *asker) Fingerprints(ctx context.Context, shown []ceremony.MainKeyShown) ([]byte, error) {
	words := []string{"These two keys were made now. Nothing was signed with them yet."}
	for _, k := range shown {
		words = append(words, fmt.Sprintf("%s: %s", k.Card, spaced(k.Fingerprint)))
	}
	if err := a.sure(ctx, "Use these two new main keys", words, len(shown)); err != nil {
		return nil, err
	}
	return []byte("yes"), nil
}

// Deletes asks before the keys of a stopped birth are deleted.
func (a *asker) Deletes(ctx context.Context, keys []ceremony.MainKeyHalfBorn) ([]byte, error) {
	words := []string{"The run before this one stopped, and left a key that is not finished. ritueel deletes it and makes a new one."}
	for _, k := range keys {
		words = append(words, fmt.Sprintf("A key on %s, left by the run of %s.", k.Card, k.Since))
		if !k.Recorded {
			words = append(words, fmt.Sprintf("ritueel did not see this key being made. Say no if %s holds a finished key that you use elsewhere.", k.Card))
		}
	}
	if err := a.sure(ctx, "Delete the unfinished key", words, 0); err != nil {
		return nil, err
	}
	return []byte(ceremony.DeleteAnswer(keys)), nil
}

// sure asks for the typed name once more, in the middle of a run. The run holds its plan, so its digest is the one that was shown.
func (a *asker) sure(ctx context.Context, title string, words []string, signatures int) error {
	f := a.l.Facts()
	digest := a.plan.needs.Digest
	return a.late(ctx, func() error {
		return a.l.s.cfg.Window.Confirm(ctx, question.Plan{Title: title, Name: f.Name, Email: f.Address, Words: words, Signatures: signatures,
			Digest: digest, Again: func(context.Context) (string, error) { return digest, nil }})
	})
}

// spaced is a fingerprint in groups of four, as a person compares it.
func spaced(fingerprint string) string {
	var out []string
	for part := range slices.Chunk([]byte(strings.ToUpper(fingerprint)), 4) {
		out = append(out, string(part))
	}
	return strings.Join(out, " ")
}
