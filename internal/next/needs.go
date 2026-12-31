package next

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

// Needs is what a person has to bring for a plan. It holds names, serials and paths of the plan, and no secret.
type Needs struct {
	// Cards are the cards that are plugged in, each once.
	Cards []Card
	// Secrets are what the person is asked for. The order is not that of the questions.
	Secrets []Secret
	// KeyDir is which key directory the run opens.
	KeyDir KeyDirNeed
	// EndNotices is true when the run writes files that never go into the bundle, and needs a folder for them.
	EndNotices bool
	// Export is true when the run reads the exported secret key file, the same that the plan was made from.
	Export bool
	// RecoveryFile is true when the run takes over a recovery pair in software from its closed file.
	RecoveryFile bool
	// AdminSession and CeremonySession are true when the run takes a session of the admin role or of the ceremony role of
	// the cloud key service, from Env.Cloud. The renewal of a root there needs the second for its plan too, and a signing key
	// there that a stopped ceremony made the first.
	AdminSession, CeremonySession bool
	// Signs is true when a key signs in the run. A plan that signs nothing sets up a card or opens and seals files.
	Signs bool
	// Digest is the digest of the plan, which the person's confirmation is for. Every run needs one.
	Digest string
}

// Card is a card that a run opens.
type Card struct {
	// Name is the name of the card file without ".yaml", and Serial the serial number. Serial is empty when a plan names
	// only the card file and that file cannot be read: the run then refuses the plan.
	Name, Serial string
	// Root is true for a root card, and false for a day-to-day card.
	Root bool
}

// KeyDirNeed is what a run does with a key directory.
type KeyDirNeed int

const (
	// NoKeyDir is a run that opens no key file.
	NoKeyDir KeyDirNeed = iota
	// NewKeyDir is a run that writes key files into a folder that exists and holds none.
	NewKeyDir
	// OwnKeyDir is a run that opens the key file of the adopted key: the folder of its adoption, or a copy of it.
	OwnKeyDir
)

// SecretKind is what a secret opens or proves.
type SecretKind int

const (
	// ExportPassphrase opens the exported secret key file.
	ExportPassphrase SecretKind = iota + 1
	// KeyFilePassphrase opens the key file of the adopted key.
	KeyFilePassphrase
	// SealedPassphrase opens the sealed file with the secrets of a card.
	SealedPassphrase
	// BackupPassphrase opens the backup of an encryption key.
	BackupPassphrase
	// HandOverPassphrase opens an answer with the secrets of a card for another bundle.
	HandOverPassphrase
	// RecoveryPassphrase opens the file of the recovery pair in software.
	RecoveryPassphrase
	// AdminPIN is the Admin PIN that a day-to-day card has now. When the bundle holds the sealed file of an earlier
	// set-up, the person may choose to open that one in its place.
	AdminPIN
	// CardUserPIN is the PIN of the OpenPGP part of a day-to-day card.
	CardUserPIN
	// RootCardPIN is the PIN of the key part of a root card.
	RootCardPIN
	// PUK is the PUK that a root card has now.
	PUK
	// ManagementKey is the management key that a root card has now.
	ManagementKey
)

// Secret is one thing that a run asks for.
type Secret struct {
	Kind SecretKind
	// Card and Serial name the card that the secret is of, and Path the file in the bundle that it opens; each is empty
	// when it does not apply.
	Card, Serial, Path string
	// New is true for a passphrase that the person chooses now, and types twice.
	New bool
	// Maybe is true for a secret that is asked for only when another one does not open the file.
	Maybe bool
}

// Needs says what the plan needs. It is an error before there is a plan.
func (c *Ceremony) Needs() (Needs, error) {
	if c.plan == nil {
		return Needs{}, errNoPlan
	}
	n := Needs{Signs: true, Digest: c.plan.SHA256}
	switch c.kind {
	case TestRoot:
		n.KeyDir = NewKeyDir
	case KeyAdoption:
		n.KeyDir, n.Export = NewKeyDir, true
		if c.plan.Adoption.SecretProtected {
			n.ask(Secret{Kind: ExportPassphrase})
		}
		n.ask(Secret{Kind: KeyFilePassphrase, New: true})
	case Subkeys, EncryptionKey, Renewal:
		c.changeNeeds(&n)
	case CardRevocation:
		if c.revoke == nil && c.named == nil || c.named != nil && c.plan.SignsNothing() { // a saved plan, or keys that are only added
			n.Signs = false
			break
		}
		c.changeNeeds(&n)
	case CardSetup:
		n.setup(c.plan.CardSetup)
	case EncryptionLoad:
		n.load(c.plan.CardLoad)
	case RootCardAdoption:
		n.rootCard(c.plan.CardAdoption)
	case CardAnswer:
		a := c.plan.CardSecretsAnswer
		n.Signs = false
		n.ask(Secret{Kind: SealedPassphrase, Card: a.Card, Serial: a.Serial, Path: a.Source.Path}, Secret{Kind: HandOverPassphrase, New: true})
	case MainKeys:
		n.mainKeys(c.plan.MainKeyBirth)
	}
	if k := c.kind.company(); k != nil {
		k.needs(&n, c.plan)
	}
	return n, nil
}

func (n *Needs) ask(s ...Secret) { n.Secrets = append(n.Secrets, s...) }

// signer adds a root card that signs, and its PIN.
func (n *Needs) signer(card, serial string) {
	n.Cards = append(n.Cards, Card{Name: card, Serial: serial, Root: true})
	n.ask(Secret{Kind: RootCardPIN, Card: card, Serial: serial})
}

// changeNeeds are the needs of a change of the main key.
func (c *Ceremony) changeNeeds(n *Needs) {
	n.AdminSession = c.BindsCloudKey()
	if card, serial, ok := c.rootSigner(); ok {
		n.signer(card, serial)
	} else {
		n.KeyDir = OwnKeyDir
		n.ask(Secret{Kind: KeyFilePassphrase})
	}
	if c.cardMakes {
		b := c.plan.Bindings
		card := ""
		if i := slices.IndexFunc(b.Subkeys, func(s ceremony.PlanSubkey) bool { return s.Fingerprint == "" }); i >= 0 {
			card = b.Subkeys[i].Card
		}
		n.Cards = append(n.Cards, Card{Name: card, Serial: b.CardSerial})
		// the passphrase of the key file is tried on the sealed file first
		n.ask(Secret{Kind: SealedPassphrase, Card: card, Serial: b.CardSerial, Maybe: !c.onRootCard},
			Secret{Kind: CardUserPIN, Card: card, Serial: b.CardSerial})
	}
	if e := c.plan.EncryptionKey; e != nil {
		if e.Finishes != nil {
			n.ask(Secret{Kind: BackupPassphrase, Path: e.Finishes.Path})
		} else {
			n.ask(Secret{Kind: BackupPassphrase, New: true})
		}
	}
}

// rootSigner is the root card that signs a change; ok is false when the key file of the adopted key does.
func (c *Ceremony) rootSigner() (card, serial string, ok bool) {
	var s *files.RootSigner
	switch p := c.plan; {
	case p.Renews():
		if !p.SignsOnRootCard() {
			return "", "", false
		}
		// the plan of a renewal names its card by the card file alone
		card = rootCardFile(p.Wanted)
		if k, err := wanted.LoadCard(c.b.w.FS, card); err == nil {
			serial = k.SerialKey()
		}
		return card, serial, true
	case p.RevokesCard():
		s = p.CardRevocation.RootCard
	case p.NamesKeys():
		s = p.SubkeyChanges.RootCard
	case p.Binds():
		s = p.Bindings.RootCard
	case p.MakesEncryptionKey():
		s = p.EncryptionKey.RootCard
	}
	if s == nil {
		return "", "", false
	}
	return s.Card, s.Serial, true
}

// rootCardFile is the name of the one card file among the wanted files of the plan of a renewal, or "".
func rootCardFile(used []files.FileRef) string {
	for _, f := range used {
		if name, ok := strings.CutPrefix(f.Path, wanted.CardsDir+"/"); ok {
			return strings.TrimSuffix(name, ".yaml")
		}
	}
	return ""
}

func (n *Needs) setup(s *files.CardSetup) {
	n.Signs = false
	n.Cards = []Card{{Name: s.Card, Serial: s.Serial}}
	n.sealed(s.Card, s.Serial, s.Finishes)
	n.ask(Secret{Kind: AdminPIN, Card: s.Card, Serial: s.Serial})
}

func (n *Needs) rootCard(a *files.CardAdoptionPlan) {
	n.Signs = false
	n.Cards = []Card{{Name: a.Card, Serial: a.Serial, Root: true}}
	n.sealed(a.Card, a.Serial, a.Finishes)
	n.ask(Secret{Kind: PUK, Card: a.Card, Serial: a.Serial}, Secret{Kind: ManagementKey, Card: a.Card, Serial: a.Serial})
}

// sealed adds the passphrase of the sealed file of a card: of the file that a stopped run left, or of a new one.
func (n *Needs) sealed(card, serial string, finishes *files.FileRef) {
	s := Secret{Kind: SealedPassphrase, Card: card, Serial: serial, New: finishes == nil}
	if finishes != nil {
		s.Path = finishes.Path
	}
	n.ask(s)
}

func (n *Needs) load(l *files.CardLoad) {
	n.Signs = false
	n.Cards = []Card{{Name: l.Card, Serial: l.Serial}}
	n.ask(Secret{Kind: BackupPassphrase, Path: l.Key.Sealed.Path},
		Secret{Kind: SealedPassphrase, Card: l.Card, Serial: l.Serial, Maybe: true})
	for _, old := range l.Replaces {
		n.ask(Secret{Kind: BackupPassphrase, Path: old.Sealed.Path, Maybe: true})
	}
}

func (n *Needs) mainKeys(b *files.MainKeyBirthPlan) {
	n.EndNotices = true
	for _, k := range b.Keys {
		n.signer(k.Card, k.Serial)
		n.ask(Secret{Kind: SealedPassphrase, Card: k.Card, Serial: k.Serial, Path: k.SealedFile.Path})
	}
	if k := b.Certifier; k != nil {
		n.signer(k.Card, k.Serial)
	}
	if b.Adopted != nil {
		n.KeyDir = OwnKeyDir
		n.ask(Secret{Kind: KeyFilePassphrase})
	}
}

func (n *Needs) company(b *files.CompanyBirthPlan) {
	recovery := false
	for _, k := range b.Keys {
		n.companyKey(k)
		recovery = recovery || k.Slots.BackupRecovery != ""
	}
	if recovery {
		n.RecoveryFile = b.TakesSoftwarePair()
		n.ask(Secret{Kind: RecoveryPassphrase, New: !n.RecoveryFile})
	}
}

// companyKey adds the card on which a root key of a company is born, and what opens and closes the secrets of that card.
func (n *Needs) companyKey(k files.CompanyKeyPlan) {
	n.EndNotices = true
	n.signer(k.Card, k.Serial)
	secrets := Secret{Kind: HandOverPassphrase, Card: k.Card, Serial: k.Serial}
	switch {
	case k.Sealed != nil:
		secrets = Secret{Kind: SealedPassphrase, Card: k.Card, Serial: k.Serial, Path: k.Sealed.Path}
	case k.Answer != nil:
		secrets.Path = k.Answer.Path
	}
	n.ask(secrets, Secret{Kind: SealedPassphrase, Card: k.Card, Serial: k.Serial, New: true})
}

// companyAdd are the needs of the adding of a root key to a company's root: the cards of the keys that sign the new root
// list, in the order of their labels, and then the new card. The pair in software of the company is neither made nor read.
func (n *Needs) companyAdd(a *files.CompanyAddPlan) {
	for _, s := range a.Signers {
		n.signer(s.Card, s.CardSerial)
	}
	n.companyKey(a.Key)
}
