package prompt

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what the birth of two new main keys on two root cards asks. A person does this once in years, so each question names the card or
// the key file, says what the answer is for, and says that it is not shown.

const (
	birthKeyQuestion = "The passphrase of the key file %s, your main key of today (it is not shown).\n" +
		"It is used to certify both new keys: "
	birthStandbyKeyQuestion = "The passphrase of the key file %s, your adopted main key (it is not shown).\n" +
		"It is used to certify the new standby key: "
	storedRevocationQuestion = "The passphrase of the stored revocation of key %s (it is not shown).\n" +
		"It is the passphrase that you chose for the key directory when you brought this key along: "
	birthStandbyYesQuestion = "This is the new standby key:\n%s" +
		"Nothing has been signed yet.\n" +
		"To sign with this key, type yes in small letters and press Enter. You have one try.\n" +
		"Any other answer stops the run, and this key is not used.\n" +
		"Type yes (it is not shown): "
	birthSealedQuestion = "The passphrase of the sealed file of the root card %s, serial %s (it is not shown).\n" +
		"The file %s holds the management key of the card, which makes the new key on it: "
	birthSealedAgain = "That passphrase did not open the file. "
	birthPINQuestion = "The PIN of the root card %s, serial %s (it is not shown).\n" +
		"The PIN of each root card of this birth is asked and checked before any key is made. This one is then used for the signatures of this card.\n" +
		"A PIN that the card does not take ends the run and is not asked again. It spends one of three tries: "
	birthYesQuestion = "These are the two new keys:\n%s" +
		"Nothing has been signed yet.\n" +
		"To sign with these keys, type yes in small letters and press Enter. You have one try.\n" +
		"Any other answer stops the run, and these keys are not used.\n" +
		"Type yes (it is not shown): "
	birthYesKey = "  key %s, on the root card %s, serial %s: %s\n"

	birthCardsTooMany = "%d cards are connected. Leave the root cards %s, and take out every other card.\n" +
		"A YubiKey can type characters when it is touched. They would go into a question that has one try, such as the one for a PIN.\n"
	birthCardsOut     = "Take out the card %s: it takes no part in this birth.\n"
	birthCardsUnknown = "Take out the card that is %s: it takes no part in this birth.\n"
	birthCardsUnread  = "Not every USB port could be read. %s.\n"

	birthDeleteQuestion = "To be deleted, the keys of a stopped birth:\n%s" +
		"The delete cannot be undone. %s Anything else stops and no card is changed (it is not shown): "
	birthDeleteWord  = "Type the word delete to go on."
	birthDeleteChars = "To go on, type the word delete. Then, for each key above that the stopped birth did not write down, in the order shown,\n" +
		"type the first 8 characters of its public key SHA-256: its first two groups, written together. Put one space between the words."
	birthDeleteKey        = "  key %s, on the root card %s, serial %s, slot %s, public key SHA-256:\n%s"
	birthDeleteUnrecorded = "    The stopped birth history/%s did not write this key down.\n" +
		"    ritueel cannot tell this key from a finished key of another bundle, or of a newer copy of this bundle.\n" +
		"    If any birth ended well on this card since that stopped ceremony, stop here.\n"
)

// BirthKey is one new key as the question for the yes shows it.
type BirthKey struct{ Label, Card, Serial, Fingerprint string }

// BirthOldKey is one key of a stopped birth as the question for its delete shows it. Label is the one it had in that birth. Recorded is false when
// that birth did not write the key down. Ceremony is the name of that birth.
type BirthOldKey struct {
	Label, Card, Serial, Slot, PublicKeySHA256 string
	Recorded                                   bool
	Ceremony                                   string
}

// digestGroups is a digest in groups of four characters, eight groups a line, so that a person can compare it with another.
func digestGroups(digest string) string {
	var out strings.Builder
	for i := 0; i < len(digest); i += 4 {
		if i%32 == 0 {
			out.WriteString("   ")
		}
		out.WriteString(" " + digest[i:min(i+4, len(digest))])
		if i%32 == 28 || i+4 >= len(digest) {
			out.WriteString("\n")
		}
	}
	return out.String()
}

// BirthKeyPassphrase asks for the passphrase of the key file of the adopted key, whose label is label, once. p is what the key store asks for.
func (s *Source) BirthKeyPassphrase(ctx context.Context, p software.Purpose, label string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, p.Role, fmt.Sprintf(birthKeyQuestion, label))
	})
}

// StoredRevocationPassphrase asks for the passphrase of the stored revocation of the adopted key, whose label is label, once. An adoption seals the
// key file and the revocations with one passphrase. p is what the key store asks for.
func (s *Source) StoredRevocationPassphrase(ctx context.Context, p software.Purpose, label string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, p.Role, fmt.Sprintf(storedRevocationQuestion, label))
	})
}

// BirthStandbyKeyPassphrase is [Source.BirthKeyPassphrase] for the birth of one new standby.
func (s *Source) BirthStandbyKeyPassphrase(ctx context.Context, p software.Purpose, label string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, p.Role, fmt.Sprintf(birthStandbyKeyQuestion, label))
	})
}

// BirthSealedPassphrase asks for the passphrase of the sealed file of one of the two root cards, once. again is true after one that did not open
// the file.
func (s *Source) BirthSealedPassphrase(ctx context.Context, card, serial, path string, again bool) ([]byte, error) {
	question := fmt.Sprintf(birthSealedQuestion, card, serial, path)
	if again {
		question = birthSealedAgain + question
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.entry(h, software.Import, question) })
}

// BirthPIN asks for the PIN of one of the two root cards, once. The line is not judged here. The caller clears it.
func (s *Source) BirthPIN(ctx context.Context, card, serial string) ([]byte, error) {
	line, err := s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, fmt.Sprintf(birthPINQuestion, card, serial)) })
	if errors.Is(err, ErrNotTerminal) {
		return nil, ErrPINNotTerminal
	}
	return line, err
}

// BirthCard is a root card as the question for the change of the cards names it.
type BirthCard struct{ Card, Serial string }

// BirthCardChange is what the person changes before a birth goes on. With Connected above zero that many cards are connected and all but All go.
// Else the cards of Missing are put in, the cards of TakeOut are taken out, and with Unknown one more, whose name is not known. Unread says which
// ports could not be read.
type BirthCardChange struct {
	// All are the root cards of the birth: two, or three for a new pair.
	All       []BirthCard
	Missing   []BirthCard
	TakeOut   []string
	Unknown   bool
	Unread    string
	Connected int
}

// BirthCards asks for a change of the connected cards and returns when the person presses Enter. What is typed before it is not read.
func (s *Source) BirthCards(ctx context.Context, c BirthCardChange) error {
	var question strings.Builder
	var names []string
	for _, b := range c.All {
		names = append(names, b.Card)
	}
	last := max(len(names)-1, 0)
	if c.Connected > 0 {
		fmt.Fprintf(&question, birthCardsTooMany, c.Connected, strings.Join(names[:last], ", ")+" and "+strings.Join(names[last:], ""))
	}
	for _, name := range c.TakeOut {
		fmt.Fprintf(&question, birthCardsOut, name)
	}
	if c.Unknown {
		not, between := "neither ", " nor "
		if len(names) > 2 {
			not, between = "none of ", ", "
		}
		fmt.Fprintf(&question, birthCardsUnknown, not+strings.Join(names, between))
	}
	for _, m := range c.Missing {
		fmt.Fprintf(&question, companySwapNone, m.Card, m.Serial)
	}
	if c.Unread != "" {
		fmt.Fprintf(&question, birthCardsUnread, c.Unread)
	}
	line, err := s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, question.String()+companySwapDone) })
	clear(line)
	return err
}

// BirthYes shows the fingerprints of the new keys, asks for the word yes and returns the line as typed. The question holds the fingerprints,
// because standard error may go to a file.
func (s *Source) BirthYes(ctx context.Context, keys []BirthKey) ([]byte, error) {
	var list strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&list, birthYesKey, k.Label, k.Card, k.Serial, k.Fingerprint)
	}
	question := birthYesQuestion
	if len(keys) == 1 {
		question = birthStandbyYesQuestion
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, fmt.Sprintf(question, list.String())) })
}

// BirthDelete shows the keys of a stopped birth that are to be deleted, says how to confirm and returns the line as typed, which it does not
// judge. The question names each key, because standard error may go to a file.
func (s *Source) BirthDelete(ctx context.Context, keys []BirthOldKey) ([]byte, error) {
	var list strings.Builder
	how := birthDeleteWord
	for _, k := range keys {
		fmt.Fprintf(&list, birthDeleteKey, k.Label, k.Card, k.Serial, k.Slot, digestGroups(k.PublicKeySHA256))
		if !k.Recorded {
			fmt.Fprintf(&list, birthDeleteUnrecorded, k.Ceremony)
			how = birthDeleteChars
		}
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, fmt.Sprintf(birthDeleteQuestion, list.String(), how)) })
}
