package prompt

import (
	"context"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what the birth of a company's root on two root cards asks, besides the PIN ([Source.BirthPIN]) and the delete of the keys of a
// stopped birth ([Source.BirthDelete]).

const (
	companyHandOverQuestion = "The hand-over passphrase of the answer for the root card %s, serial %s (it is not shown).\n" +
		"It was chosen in the bundle that adopted the card, when that bundle answered. The file is %s: "
	companyHandOverAgain = "That passphrase did not open the file. "
	companySealedNew     = "A new passphrase for the sealed file of the root card %s in this bundle (it is not shown).\n" +
		"It must not be a hand-over passphrase. At least %d characters: "
	companySealedAgain = "The same passphrase again (it is not shown): "
	companySoftware    = "A new passphrase for the file of the backup recovery pair in software (it is not shown).\n" +
		"The file goes to the folder of --revocation-dir. Write this passphrase on paper, never in the password manager that holds the file.\n" +
		"It must differ from every other passphrase of this run. At least %d characters: "
	companySwapHeld    = "Take out the root card %s, serial %s, and put in the root card %s, serial %s.\n"
	companySwapNone    = "Put in the root card %s, serial %s.\n"
	companySwapDone    = "Press Enter when it is done: "
	companyYesQuestion = "These are the new keys:\n%s" +
		"Nothing has been signed yet. Type yes to sign with these keys; anything else stops the ceremony (it is not shown): "
	companyYesKey = "  key %s, on the root card %s, serial %s, slot %s: %s\n    %s\n"
)

// CompanyKey is one new key of a company's birth as the question for the yes shows it. Kind says what the key is, and ID the digest of its public
// key, with the OpenPGP fingerprint when it has one.
type CompanyKey struct{ Label, Card, Serial, Slot, Kind, ID string }

// CompanyHandOverPassphrase asks for the hand-over passphrase of the answer at path, once. again is true after one that did not open it.
func (s *Source) CompanyHandOverPassphrase(ctx context.Context, card, serial, path string, again bool) ([]byte, error) {
	question := fmt.Sprintf(companyHandOverQuestion, card, serial, path)
	if again {
		question = companyHandOverAgain + question
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.entry(h, software.Import, question) })
}

// CompanyNewPassphrase asks twice for the passphrase of the new sealed file of a root card.
func (s *Source) CompanyNewPassphrase(ctx context.Context, card string) ([]byte, error) {
	return s.sealedTwice(ctx, fmt.Sprintf(companySealedNew, card, software.MinPassphraseChars), companySealedAgain)
}

// CompanySoftwarePassphrase asks twice for the passphrase of the file of the backup recovery pair in software.
func (s *Source) CompanySoftwarePassphrase(ctx context.Context) ([]byte, error) {
	return s.sealedTwice(ctx, fmt.Sprintf(companySoftware, software.MinPassphraseChars), companySealedAgain)
}

// The questions of a pair in software that is made or checked alone, with no bundle.
const (
	pairNew = "A new passphrase for the file of the backup recovery pair in software (it is not shown).\n" +
		"The file goes to the folder of --out. Write this passphrase on paper, never in the password manager that holds the file.\n" +
		"At least %d characters: "
	pairOld = "The passphrase of the file of the backup recovery pair in software (it is not shown): "
)

// PairNewPassphrase asks twice for the passphrase of the file of a pair in software that is made alone.
func (s *Source) PairNewPassphrase(ctx context.Context) ([]byte, error) {
	return s.sealedTwice(ctx, fmt.Sprintf(pairNew, software.MinPassphraseChars), companySealedAgain)
}

// PairPassphrase asks once for the passphrase of the file of a pair in software.
func (s *Source) PairPassphrase(ctx context.Context) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.entry(h, software.KeyFile, pairOld) })
}

// CompanySwap says which card to take out and which to put in, and returns after Enter. held is empty when no card of the birth was found. What
// is typed before Enter is not looked at.
func (s *Source) CompanySwap(ctx context.Context, card, serial, held, heldSerial string) error {
	question := fmt.Sprintf(companySwapNone, card, serial)
	if held != "" {
		question = fmt.Sprintf(companySwapHeld, held, heldSerial, card, serial)
	}
	line, err := s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, question+companySwapDone) })
	clear(line)
	return err
}

// CompanyYes shows the new keys of a company's birth, asks for the word yes and returns the line as typed. The question holds the digests,
// because standard error may go to a file.
func (s *Source) CompanyYes(ctx context.Context, keys []CompanyKey) ([]byte, error) {
	var list strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&list, companyYesKey, k.Label, k.Card, k.Serial, k.Slot, k.Kind, k.ID)
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, fmt.Sprintf(companyYesQuestion, list.String())) })
}
