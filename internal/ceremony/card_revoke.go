package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file judges the revocation of the subkeys of one lost day-to-day card: which card, which subkeys and which
// main key revokes them. It writes nothing and signs nothing. The ceremony around it (plan, attempt, journal, record)
// signs, in card_revoke_plan.go.

// Reason codes of the revocation of a card (exit code 3).
const (
	// ReasonNoSuchCard is a card that no ceremony of the history wrote.
	ReasonNoSuchCard = "no-such-card"
	// ReasonCardName is a name that stood, or stands now, for more than one card.
	ReasonCardName = "card-name-of-two-cards"
	// ReasonRootCardRevoke is a root card: its keys are not revoked this way.
	ReasonRootCardRevoke = "root-card"
	// ReasonNothingToRevoke is a card with no live subkey under a main key that may revoke it.
	ReasonNothingToRevoke = "nothing-to-revoke"
)

// CardRevocation is a revocation of the subkeys of one card that was judged and is not signed.
type CardRevocation struct {
	// Serial is the serial of the lost card, and Reason why its subkeys are revoked.
	Serial string
	Reason openpgp.Reason
	// At is the time of the signatures.
	At time.Time
	// Subkeys are all that the revocation names.
	Subkeys []personalstate.CardSubkey
	// By is the main key that bound them and revokes them. The published key, and during the overlap the one that a new pair
	// replaces, signs on its root card, By.CardSerial in the row By.Row; the adopted key signs with its key file.
	By personalstate.MainKey

	// name and signerCard are the names of the lost card and of the root card, "" for a card without one.
	name, signerCard string

	key     *openpgp.ForeignKey
	present MainSetIn
	state   *personalstate.State
	// named is what the plan says of keys that the person named one by one, nil for a lost card (end_keys.go).
	named *judgedKeys
}

// UnderAdopted reports whether the adopted key revokes: an old card during the overlap.
func (c *CardRevocation) UnderAdopted() bool { return c.By.Role == personalstate.RoleAdopted }

// changesDayKeys reports whether the main key may still change its day-to-day keys: the published key, and a key whose place
// another took and that is not ended, which is the adopted key or the key of before a new pair (record 0035).
func changesDayKeys(k *personalstate.MainKey) bool {
	return k.Role == personalstate.RolePublished || k.Role == personalstate.RoleAdopted || k.Role == personalstate.RoleReplaced
}

// SignsNothing reports whether keys are only added, so that no root card and no key file is needed.
func (c *CardRevocation) SignsNothing() bool { return len(c.Subkeys) == 0 }

// reasonOf is the reason for the subkey at the place i.
func (c *CardRevocation) reasonOf(i int) openpgp.Reason {
	if c.named != nil {
		return reasonOfWord(c.named.Ended[i].Reason)
	}
	return c.Reason
}

// revocableState is the state of the keys of a bundle in which a main key may revoke subkeys: its history holds, no
// attempt is open, and it is of a person with several main keys. what names the command in a refusal.
func revocableState(ctx context.Context, fsys fsx.FS, what, whatDoes string) (*personalstate.State, error) {
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	switch {
	case len(insp.Unfinished) > 0:
		return nil, refused(ReasonAttemptOpen, "a ceremony attempt is open in history/%s: settle it first with ritueel close and the name of that folder", jsonset.EscapeExact(insp.Unfinished[0]))
	case insp.Report == nil || !insp.Report.Clean() || insp.State == nil:
		return nil, refused(ReasonHistory, "the history of the bundle does not hold; run ritueel check history and read what it says")
	}
	st, err := personalstate.ReadFrom(fsys, insp)
	var se *personalstate.Error
	switch {
	case errors.Is(err, personalstate.ErrNotPersonal):
		return nil, refused(ReasonNotPersonal, "%s is for a personal bundle only", what)
	case errors.As(err, &se) && !se.ReadFault:
		return nil, refused(ReasonKeyState, "the keys of the bundle cannot be judged: %s; ritueel status says more", jsonset.Escape(se.Reason))
	case err != nil:
		return nil, err
	case !st.SeveralKeys():
		return nil, refused(ReasonNoBornKey, "the bundle holds no key that was born on a card, and %s is built only for a bundle that does", whatDoes)
	}
	return st, nil
}

// readSigner reads the certificate of the main key that revokes, holds the time to it, and takes the present trust set.
func (c *CardRevocation) readSigner(fsys fsx.FS) error {
	held, err := openpgp.ParseHeldDigest(digestHex(c.By.OwnCertificate))
	if err != nil {
		return fmt.Errorf("the certificate of key %s has no digest: %w", c.By.Label, err)
	}
	if c.key, err = openpgp.ReadForeignCertificate(c.By.OwnCertificate, held); err != nil {
		return fmt.Errorf("the certificate of key %s cannot be read again: %w", c.By.Label, err)
	}
	if newest := c.key.SigningBasis().Newest; !c.At.After(newest) {
		return refused(ReasonTimeBeforeKey, "the time %s is not after the newest signature of key %s (%s): check the clock of this machine", timeText(c.At), c.By.Label, timeText(newest))
	}
	present, err := presentSet(fsys, c.state)
	if err != nil {
		return err
	}
	c.present = *present
	return nil
}

// JudgeCardRevocation judges the revocation of the card that is named by the name of its card file or by its serial,
// at the time at. The serial that a name stands for comes from the card file of today and from those that the
// ceremonies kept; a name of two cards is refused.
func JudgeCardRevocation(ctx context.Context, fsys fsx.FS, card string, reason openpgp.Reason, at time.Time) (*CardRevocation, error) {
	if reason != openpgp.Compromised && reason != openpgp.Superseded {
		return nil, refused(ReasonRevocationReason, "the subkeys of a card are revoked as compromised or superseded")
	}
	st, err := revocableState(ctx, fsys, "revoke of a card", "the revocation of a card")
	if err != nil {
		return nil, err
	}
	serial, err := lostSerial(fsys, st, card)
	if err != nil {
		return nil, err
	}
	out := &CardRevocation{Serial: serial, Reason: reason, At: at.UTC().Truncate(time.Second), state: st, name: cardWordsName(fsys, serial, card)}
	out.Subkeys, err = st.CardSubkeys(fsys, serial, out.At)
	switch {
	case errors.Is(err, personalstate.ErrNoSuchCard):
		return nil, noSuchCard(card)
	case errors.Is(err, personalstate.ErrRootCard):
		return nil, refused(ReasonRootCardRevoke, "%s is a root card: a lost root card is revoked by its key, with ritueel revoke KEY", lostCard(out.name))
	case errors.Is(err, personalstate.ErrNothingToRevoke):
		return nil, nothingToRevoke(st, out.name)
	case err != nil:
		return nil, err
	}
	under := out.Subkeys[0].Under
	if slices.ContainsFunc(out.Subkeys, func(s personalstate.CardSubkey) bool { return s.Under != under }) {
		return nil, refused(ReasonNothingToRevoke, "%s holds live subkeys of more than one main key, which no ceremony writes: run ritueel status and read what it says", lostCard(out.name))
	}
	i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Fingerprint == under })
	if i < 0 {
		return nil, fmt.Errorf("the main key of the subkeys is not a key of the bundle")
	}
	out.By = st.MainKeys[i]
	out.signerCard = cardWordsName(fsys, out.By.CardSerial, "")
	// An adopted key that ended or is revoked has no live subkey, so it never gets here.
	if !changesDayKeys(&out.By) {
		return nil, refused(ReasonNothingToRevoke, "key %s bound the subkeys and is neither the published key, nor the adopted one, nor one that a new pair of main keys replaces", out.By.Label)
	}
	if err := out.readSigner(fsys); err != nil {
		return nil, err
	}
	return out, nil
}

// lostSerial is the serial of the card that the person names.
func lostSerial(fsys fsx.FS, st *personalstate.State, card string) (string, error) {
	serials, err := st.CardSerialsOfName(fsys, card)
	if err != nil {
		return "", err
	}
	if wanted.ValidName(card) == nil {
		data, err := fsx.ReadFile(fsys, wanted.CardsDir+"/"+card+".yaml")
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return "", err
		default:
			c, err := wanted.ParseCard(card, data)
			if err != nil {
				return "", fmt.Errorf("a wanted file is refused: %w", err)
			}
			if !slices.Contains(serials, c.SerialKey()) {
				serials = append(serials, c.SerialKey())
			}
		}
	}
	// The argument may be a serial itself; it counts when the history knows it.
	if key := wanted.SerialKey(card); key != "" && !slices.Contains(serials, key) {
		_, err := st.CardSubkeys(fsys, key, time.Time{})
		switch {
		case errors.Is(err, personalstate.ErrNoSuchCard):
		case err == nil, errors.Is(err, personalstate.ErrRootCard), errors.Is(err, personalstate.ErrNothingToRevoke):
			serials = append(serials, key)
		default:
			return "", err
		}
	}
	switch len(serials) {
	case 0:
		return "", noSuchCard(card)
	case 1:
		return serials[0], nil
	}
	return "", refused(ReasonCardName, "%s stands for more than one card: name the lost card by its serial, which `ritueel cards --output json` shows", jsonset.EscapeExact(card))
}

func noSuchCard(card string) error {
	named := "a card " + jsonset.EscapeExact(card)
	if wanted.SerialKey(card) != "" {
		named = "the card that you named"
	}
	return refused(ReasonNoSuchCard, "no ceremony of the history wrote %s: give the name of its card file or its serial", named)
}

// cardWordsName is the name by which words say the card with the serial, or "" when it has none. arg is what the person
// named the card by.
func cardWordsName(fsys fsx.FS, serial, arg string) string {
	if name, err := rootCardName(fsys, serial); err == nil {
		return jsonset.EscapeExact(name)
	}
	if key := wanted.SerialKey(arg); key == "" && wanted.ValidName(arg) == nil {
		return jsonset.EscapeExact(arg)
	}
	return ""
}

// lostCard says the card that the person named, which has no name when it was given by its serial number.
func lostCard(name string) string {
	if name == "" {
		return "the card that you named"
	}
	return theCard(name)
}

// theCard says a card by its name in a sentence.
func theCard(name string) string {
	if name == "" {
		return "a card without a name"
	}
	return "the card " + name
}

// nothingToRevoke refuses a card with no live subkey, and after a takeover says what is due.
func nothingToRevoke(st *personalstate.State, card string) error {
	after := ""
	if i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Revoked && len(k.Delegations) > 0 }); i >= 0 {
		after = fmt.Sprintf("; subkeys under the revoked key %s have nothing left to revoke: what is due is new subkeys under the published key, on a new card with new delegations, and ritueel apply", st.MainKeys[i].Label)
	}
	return refused(ReasonNothingToRevoke, "no subkey of %s is left to revoke: each is revoked, ended, or under a revoked key%s", lostCard(card), after)
}

// Words are the lines that a person reads before the confirmation.
func (c *CardRevocation) Words() []string {
	signer := fmt.Sprintf("key %s signs on its root card", c.By.Label)
	if c.signerCard != "" {
		signer = fmt.Sprintf("key %s signs on the root card %s", c.By.Label, c.signerCard)
	}
	if c.UnderAdopted() {
		signer = fmt.Sprintf("the adopted key %s signs with its key file", c.By.Label)
	}
	out := []string{
		fmt.Sprintf("revoke the subkeys of %s, as %s; %s", lostCard(c.name), c.Reason.Text, signer),
	}
	for _, s := range c.Subkeys {
		out = append(out, fmt.Sprintf("  %s, delegation %s: subkey %s", s.Capability, jsonset.EscapeExact(s.Delegation), s.Fingerprint))
	}
	out = append(out,
		"once the new certificate is published, these subkeys stop being valid. The main keys and the subkeys of other cards stay.",
		"the encryption subkey is not revoked: whoever has the card and its user PIN can read the mail encrypted so far. Raise encryption_generation to make a new one.")
	if c.Reason == openpgp.Superseded {
		out = append(out, "for a card that is lost or stolen, use compromised: superseded leaves signatures made before the revocation believed.")
	}
	return out
}
