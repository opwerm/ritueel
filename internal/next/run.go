package next

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Inputs are what a run takes from outside the bundle. [Ceremony.Needs] says which of them a plan needs; the others are
// not read.
type Inputs struct {
	// Env is the clock, the program and the console. Its In is read for a typed confirmation only.
	Env ceremony.Env
	// Confirm is the confirmation of a caller that asked for it itself, with the digest of the plan. Without it the run
	// shows the plan and reads the confirmation from Env.In.
	Confirm ceremony.Confirm
	// KeyDir is the key directory, and EndNotices the folder for the files that never go into the bundle: the
	// revocation files and the removal authorisations.
	KeyDir, EndNotices string
	// Export is the exported secret key file, whole, the same that the plan was made from. The caller clears it.
	Export []byte
	// Change is what judges the keys that other key stores hand over, as for the plan.
	Change ceremony.ChangeInputs
	// RecoveryFile is the closed file of the recovery pair in software that a company's birth takes over, and
	// RecoveryName its name.
	RecoveryFile []byte
	RecoveryName string
	// Cards are the ways to the cards, and Ask is the person.
	Cards Cards
	Ask   Asker
	// Swap asks for a root card that is not there, in a ceremony that signs with every root card and makes no key. Nil
	// refuses the run when one of the cards is not plugged in.
	Swap func(ctx context.Context, swap ceremony.CompanySwap) error
	// Events hears what the run does, line by line: see the member of [ceremony.RunIn] with this name.
	Events func(ceremony.Event)
}

// Cards are the ways to the cards. Day, Management and Ports are required for a plan that uses them. The others open a
// root card, and nil is the driver for the cards that are plugged in.
type Cards struct {
	// Day opens the day-to-day card with the serial.
	Day func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error)
	// Management opens the management application of the root card with the serial.
	Management func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error)
	// Ports lists the USB ports that hold a card, and opens none.
	Ports func() ([]string, error)
	// Root opens a root card to read and to adopt it.
	Root func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error)
	// Sign opens a root card for the signatures of the published key.
	Sign func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error)
	// MainKeyBirth and MainKeySign open a root card for the birth of a main key and for its signatures.
	MainKeyBirth func(ctx context.Context, serial uint32, row int) (ceremony.MainKeyBirthCard, error)
	MainKeySign  func(ctx context.Context, serial uint32, row int) (ceremony.MainKeySignCard, error)
	// CompanyBirth, CompanySign and CompanyRenew open a root card for a key of a company, by its purpose.
	CompanyBirth func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.CompanyBirthCard, error)
	CompanySign  func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.MainKeySignCard, error)
	CompanyRenew func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error)
}

// Asker is the person of a run, or a script that answers for one. A method that returns questions asks nothing itself.
// It is called at most once, after the plan is known and before the run asks for the confirmation, and only by the
// ceremonies that its comment names. A secret that a question returns belongs to the run, which wipes it.
type Asker interface {
	// KeyFile is where the passphrases of the key file of the adopted key come from, and for an adoption that of the
	// exported file too. again says that it can be asked again after a wrong one, and the make of an encryption key is
	// refused without it. For an adoption and for a change that the adopted key signs.
	KeyFile(plan *ceremony.PlanOut) (src software.PassphraseSource, again bool)
	// CardUserPIN and SealedPassphrase are questions of a ceremony in which a day-to-day card makes keys: see the members
	// of [ceremony.RunIn] with these names.
	CardUserPIN(ctx context.Context, card, serial string, rootCard bool) (apdu.Secret, error)
	SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// Backup are the questions for the backup of an encryption key that is made. underPublished is true when no key file
	// is opened in the same run.
	Backup(underPublished bool) ceremony.EncryptionPrompts
	// Load are the questions of the load of an encryption key.
	Load() ceremony.LoadPrompts
	// CardSetup are the questions of the set-up of the card.
	CardSetup(setup *files.CardSetup) ceremony.SetupPrompts
	// RootSigner asks for the PIN of a root card that signs: for a change under the published key, for the renewal of a
	// company's root and for the end of one of its keys.
	RootSigner() ceremony.RootSignerPrompts
	// RootCard are the questions of the adoption of a root card.
	RootCard() ceremony.RootCardPrompts
	// CardAnswer are the questions of an answer to a request for card secrets.
	CardAnswer() ceremony.CardAnswerPrompts
	// MainKeys are the questions of the birth of main keys, and the passphrase of the key file of the adopted key.
	MainKeys(birth *files.MainKeyBirthPlan) MainKeyAsker
	// Company are the questions of a company's birth, and of the root key that is added to one: birth then holds that key
	// alone.
	Company(birth *files.CompanyBirthPlan) ceremony.CompanyPrompts
}

// MainKeyAsker is what the birth of main keys asks.
type MainKeyAsker interface {
	ceremony.MainKeyPrompts
	software.PassphraseSource
}

// Run runs the plan with [ceremony.Run], whose errors it returns. A folder or a file that the plan needs and that the
// inputs do not hold is a [*ceremony.UsageError], before anything is shown, asked or written.
func (c *Ceremony) Run(ctx context.Context, in Inputs) (*ceremony.Done, error) {
	if c.plan == nil {
		return nil, errNoPlan
	}
	if err := c.missing(in); err != nil {
		return nil, err
	}
	return ceremony.Run(ctx, c.runIn(in))
}

// missing says which input the plan needs and does not have.
func (c *Ceremony) missing(in Inputs) error {
	needs, err := c.Needs()
	if err != nil {
		return err
	}
	switch {
	case needs.KeyDir != NoKeyDir && in.KeyDir == "":
		return &ceremony.UsageError{Msg: "this ceremony needs the folder of the key files; nothing was written"}
	case needs.EndNotices && in.EndNotices == "":
		return &ceremony.UsageError{Msg: "this ceremony needs a folder for the files that never go into the bundle; nothing was written"}
	case needs.Export && in.Export == nil: // an empty file is another file than that of the plan, which the run says
		return &ceremony.UsageError{Msg: "this ceremony needs the exported key file that its plan was made from; nothing was written"}
	case needs.RecoveryFile && in.RecoveryFile == nil:
		return &ceremony.UsageError{Msg: "this ceremony needs the closed file of the recovery pair in software; nothing was written"}
	case len(needs.Secrets) > 0 && in.Ask == nil:
		return errors.New("this ceremony asks for secrets, and there is nobody to ask; nothing was written")
	}
	return nil
}

// runIn is the plan and the inputs as package ceremony takes them. It gives a run only what its kind uses: a run that
// opens no key file is told of no key directory.
func (c *Ceremony) runIn(in Inputs) ceremony.RunIn {
	run := ceremony.RunIn{Writer: c.b.w, Env: in.Env, Confirm: in.Confirm, Plan: c.plan, Saved: c.saved, Wanted: c.used, Events: in.Events}
	switch c.kind {
	case TestRoot:
		run.KeyDir, run.BundleDir = in.KeyDir, c.b.dir
	case KeyAdoption:
		run.KeyDir, run.BundleDir, run.Export = in.KeyDir, c.b.dir, in.Export
		run.Passphrases, run.PassphrasesAgain = in.Ask.KeyFile(c.plan)
	case Subkeys, EncryptionKey, Renewal, CardRevocation:
		c.changeIn(&run, in)
		if c.revoke != nil { // the run judges and plans it anew, and takes no plan
			run.Plan, run.Wanted, run.RevokeCard = nil, nil, *c.revoke
		}
		if c.named != nil {
			run.Plan, run.Wanted, run.Keys = nil, nil, *c.named
		}
	case CardSetup:
		run.OpenCard = in.Cards.Day
		run.Setup = ceremony.SetupIn{Prompts: in.Ask.CardSetup(c.plan.CardSetup)}
	case EncryptionLoad:
		run.OpenCard, run.PassphrasesAgain = in.Cards.Day, true
		run.Load = ceremony.LoadIn{Prompts: in.Ask.Load()}
	case RootCardAdoption:
		run.RootCard = ceremony.RootCardIn{Prompts: in.Ask.RootCard(), Open: in.Cards.Root, Management: in.Cards.Management}
	case CardAnswer:
		run.CardAnswer = ceremony.CardAnswerIn{Prompts: in.Ask.CardAnswer()}
	case MainKeys:
		ask := in.Ask.MainKeys(c.plan.MainKeyBirth)
		run.KeyDir, run.BundleDir = in.KeyDir, c.b.dir
		run.Passphrases, run.PassphrasesAgain = ask, true
		run.MainKeys = ceremony.MainKeysIn{Prompts: ask, Birth: in.Cards.MainKeyBirth, Sign: in.Cards.MainKeySign,
			Management: in.Cards.Management, Ports: in.Cards.Ports, RevocationDir: in.EndNotices}
	}
	if k := c.kind.company(); k != nil {
		run.BundleDir = c.b.dir
		k.inputs(&run, c.plan, in)
	}
	return run
}

// changeIn fills the inputs of a change of the main key.
func (c *Ceremony) changeIn(run *ceremony.RunIn, in Inputs) {
	run.Change = in.Change
	switch {
	case c.kind == CardRevocation && c.revoke == nil && c.named == nil: // a saved plan is refused by the run before anything is asked
		return
	case c.named != nil && c.plan.SignsNothing(): // keys are only added: no card and no key file is opened
		return
	case c.onRootCard:
		// no key file and no passphrase of one: the root card signs
		run.RootSign = ceremony.RootSignIn{Prompts: in.Ask.RootSigner(), Open: in.Cards.Sign}
		run.PassphrasesAgain = c.kind == EncryptionKey
	default:
		run.KeyDir, run.BundleDir = in.KeyDir, c.b.dir
		run.Passphrases, run.PassphrasesAgain = in.Ask.KeyFile(c.plan)
	}
	if c.cardMakes {
		run.OpenCard, run.CardUserPIN, run.SealedPassphrase = in.Cards.Day, in.Ask.CardUserPIN, in.Ask.SealedPassphrase
	}
	if c.kind == EncryptionKey {
		run.Encryption = ceremony.EncryptionIn{Prompts: in.Ask.Backup(c.onRootCard)}
	}
}
