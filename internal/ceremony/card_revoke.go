package ceremony

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file judges the revocation of the subkeys of one lost day-to-day card and signs it: which card, which subkeys,
// which main key revokes them, and the next trust set. It writes nothing. The ceremony around it (plan, attempt,
// journal, record) is not built, and no command calls it.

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
	// By is the main key that bound them and revokes them. The published key signs on its root card, By.CardSerial in
	// the row By.Row; the adopted key signs with its key file.
	By personalstate.MainKey

	key     *openpgp.ForeignKey
	present MainSetIn
	state   *personalstate.State
}

// UnderAdopted reports whether the adopted key revokes: an old card during the overlap.
func (c *CardRevocation) UnderAdopted() bool { return c.By.Role == personalstate.RoleAdopted }

// JudgeCardRevocation judges the revocation of the card that is named by the name of its card file or by its serial,
// at the time at. The serial that a name stands for comes from the card file of today and from those that the
// ceremonies kept; a name of two cards is refused.
func JudgeCardRevocation(ctx context.Context, fsys fsx.FS, card string, reason openpgp.Reason, at time.Time) (*CardRevocation, error) {
	if !wanted.CardBornKeys() {
		return nil, errors.New("the revocation of a card is not built in this program")
	}
	if reason != openpgp.Compromised && reason != openpgp.Superseded {
		return nil, refused(ReasonRevocationReason, "the subkeys of a card are revoked as compromised or superseded")
	}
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
		return nil, refused(ReasonNotPersonal, "revoke of a card is for a personal bundle only")
	case errors.As(err, &se) && !se.ReadFault:
		return nil, refused(ReasonKeyState, "the keys of the bundle cannot be judged: %s; ritueel status says more", jsonset.Escape(se.Reason))
	case err != nil:
		return nil, err
	case !st.SeveralKeys():
		return nil, refused(ReasonNoBornKey, "the bundle holds no key that was born on a card, and the revocation of a card is built only for a bundle that does")
	}
	serial, err := lostSerial(fsys, st, card)
	if err != nil {
		return nil, err
	}
	out := &CardRevocation{Serial: serial, Reason: reason, At: at.UTC().Truncate(time.Second), state: st}
	out.Subkeys, err = st.CardSubkeys(fsys, serial, out.At)
	switch {
	case errors.Is(err, personalstate.ErrNoSuchCard):
		return nil, noSuchCard(card)
	case errors.Is(err, personalstate.ErrRootCard):
		return nil, refused(ReasonRootCardRevoke, "the card with serial %s is a root card: a lost root card is revoked by its key, with ritueel revoke KEY", serial)
	case errors.Is(err, personalstate.ErrNothingToRevoke):
		return nil, nothingToRevoke(st, serial)
	case err != nil:
		return nil, err
	}
	under := out.Subkeys[0].Under
	if slices.ContainsFunc(out.Subkeys, func(s personalstate.CardSubkey) bool { return s.Under != under }) {
		return nil, refused(ReasonNothingToRevoke, "the card with serial %s holds live subkeys of more than one main key, which no ceremony writes: run ritueel status and read what it says", serial)
	}
	i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Fingerprint == under })
	if i < 0 {
		return nil, fmt.Errorf("the main key of the subkeys is not a key of the bundle")
	}
	out.By = st.MainKeys[i]
	// An adopted key that ended or is revoked has no live subkey, so it never gets here.
	if !out.UnderAdopted() && out.By.Role != personalstate.RolePublished {
		return nil, refused(ReasonNothingToRevoke, "key %s bound the subkeys and is neither the published key nor the adopted one", out.By.Label)
	}
	held, err := openpgp.ParseHeldDigest(digestHex(out.By.OwnCertificate))
	if err != nil {
		return nil, fmt.Errorf("the certificate of key %s has no digest: %w", out.By.Label, err)
	}
	if out.key, err = openpgp.ReadForeignCertificate(out.By.OwnCertificate, held); err != nil {
		return nil, fmt.Errorf("the certificate of key %s cannot be read again: %w", out.By.Label, err)
	}
	if newest := out.key.SigningBasis().Newest; !out.At.After(newest) {
		return nil, refused(ReasonTimeBeforeKey, "the time %s is not after the newest signature of key %s (%s): check the clock of this machine", timeText(out.At), out.By.Label, timeText(newest))
	}
	present, err := presentSet(fsys, st)
	if err != nil {
		return nil, err
	}
	out.present = *present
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
	return "", refused(ReasonCardName, "%s stands for more than one card, the serials %s: name the lost card by its serial", jsonset.EscapeExact(card), strings.Join(serials, ", "))
}

func noSuchCard(card string) error {
	return refused(ReasonNoSuchCard, "no ceremony of the history wrote a card %s: give the name of its card file or its serial", jsonset.EscapeExact(card))
}

// nothingToRevoke refuses a card with no live subkey, and after a takeover says what is due.
func nothingToRevoke(st *personalstate.State, serial string) error {
	after := ""
	if i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Revoked && len(k.Delegations) > 0 }); i >= 0 {
		after = fmt.Sprintf("; subkeys under the revoked key %s have nothing left to revoke: what is due is new subkeys under the published key, on a new card with new delegations, and ritueel apply", st.MainKeys[i].Label)
	}
	return refused(ReasonNothingToRevoke, "no subkey of the card with serial %s is left to revoke: each is revoked, ended, or under a revoked key%s", serial, after)
}

// Words are the lines that a person reads before the confirmation.
func (c *CardRevocation) Words() []string {
	signer := fmt.Sprintf("key %s signs on its root card, serial %s", c.By.Label, c.By.CardSerial)
	if c.UnderAdopted() {
		signer = fmt.Sprintf("the adopted key %s signs with its key file", c.By.Label)
	}
	out := []string{
		fmt.Sprintf("revoke the subkeys of the card with serial %s, as %s; %s", c.Serial, c.Reason.Text, signer),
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

// Sign signs one revocation for each subkey with the key of [CardRevocation.By], and makes the next trust set from
// them. before is called ahead of each signature, for the words of a touch; its error stops the run. Nothing is
// written.
func (c *CardRevocation) Sign(ctx context.Context, rnd io.Reader, signer crypto.Signer, before func(personalstate.CardSubkey) error) (*MainSet, error) {
	issuer, err := openpgp.NewAdoptedIssuer(c.key, signer)
	if err != nil {
		return nil, fmt.Errorf("the signer is not the key %s: %w", c.By.Label, err)
	}
	revocations := make([]*openpgp.SubkeyRevocation, 0, len(c.Subkeys))
	for _, s := range c.Subkeys {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		plan, err := openpgp.PlanSubkeyRevocation(c.key, c.At, s.Fingerprint, c.Reason)
		if err != nil {
			return nil, fmt.Errorf("the revocation of the subkey %s is not planned: %w", s.Fingerprint, err)
		}
		if before != nil {
			if err := before(s); err != nil {
				return nil, err
			}
		}
		r, err := openpgp.RevokeAdoptedSubkey(rnd, issuer, plan)
		if err != nil {
			return nil, fmt.Errorf("the revocation of the subkey %s is not signed: %w", s.Fingerprint, err)
		}
		revocations = append(revocations, r)
	}
	in := c.present
	in.Change = MainKeyChange{Key: c.By.Fingerprint, Revocations: revocations}
	return NextMainSet(in)
}
