package ceremony

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
)

// This file is the delete of the keys that a stopped birth may have left on the two cards, before the new keys are
// born. Both cards are looked at and the person confirms before the first delete. A key that a completed ceremony
// names is never deleted, whatever a closing record says. Each delete gets a line of the journal of births.

// slotTarget is one slot of a root card that a birth makes a key in: the label, card and serial number of the new key,
// and the key that a closed birth of this bundle may have left there, nil when none lists the slot.
type slotTarget struct {
	Label, Card, Serial, Slot string
	HalfBorn                  *files.HalfBornKey
}

func targetOf(k files.MainKeyPlan) slotTarget {
	return slotTarget{Label: k.Label, Card: k.Card, Serial: k.Serial, Slot: k.Slot, HalfBorn: k.HalfBorn}
}

// MainKeyHalfBorn is a key of a stopped birth that is about to be deleted, as the person sees it.
type MainKeyHalfBorn struct {
	// Label is the label that the key had in the stopped birth, and Card, Serial and Slot where it is.
	Label, Card, Serial, Slot string
	// PublicKeySHA256 is the digest of the public key that the slot holds.
	PublicKeySHA256 string
	// Recorded is false when the stopped birth did not read the key. The attestation of the card says only that the
	// key was made in this slot, so a finished key of another bundle, or of a newer copy of this one, looks the same.
	Recorded bool
	// Ceremony is the stopped birth, and Since the time of it.
	Ceremony, Since string
}

// deleteWord is what confirms a delete when every key was recorded, and how every answer starts.
const deleteWord = "delete"

// deleteShown is how many characters of a digest a person types for a key that was not recorded.
const deleteShown = 8

// DeleteAnswer is what a person types to delete the keys: the word delete, then, for each key that was not recorded,
// in the order shown, one space and the first 8 characters of its public key SHA-256. Any other line is a no.
func DeleteAnswer(keys []MainKeyHalfBorn) string {
	answer := deleteWord
	for _, k := range keys {
		if !k.Recorded {
			answer += " " + k.PublicKeySHA256[:min(deleteShown, len(k.PublicKeySHA256))]
		}
	}
	return answer
}

// sinceOf is the time that the name of a ceremony begins with, and the name itself when it does not read.
func sinceOf(ceremony string) string {
	stamp, _, _ := strings.Cut(ceremony, "-")
	t, err := time.Parse("20060102T150405Z", stamp)
	if err != nil {
		return "the ceremony history/" + jsonset.EscapeExact(ceremony)
	}
	return timeText(t)
}

// halfBornRun is what the run of a birth holds of the keys to delete.
type halfBornRun struct {
	// named are the public keys that completed ceremonies name, never nil after the judgement, and digests theirs.
	named   [][]byte
	digests map[string]bool
	// doomed is the public key to delete on each card, nil when there is none, and ask what the person is shown.
	doomed [2][]byte
	ask    [2]*MainKeyHalfBorn
}

// judgeHalfBorn reads what of the bundle the delete must know, and holds the folders of the birth to be free.
func (s *mainRun) judgeHalfBorn(fsys fsx.FS, st *history.State, facts *personalstate.Facts) error {
	if err := checkBirthFolders(fsys, facts, s.birth); err != nil {
		return err
	}
	named, digests, err := personalstate.NamedKeys(fsys, st)
	if err != nil {
		return factsError(err)
	}
	s.old.named, s.old.digests = named, digests
	return nil
}

// lookAtHalfBorn holds what the slot of one card holds to what the plan deletes there. It reads only.
func (s *mainRun) lookAtHalfBorn(card MainKeyBirthCard, i int, slot rootcard.SlotState) error {
	t := targetOf(s.birth.Keys[i])
	s.old.doomed[i], s.old.ask[i] = nil, nil
	doomed, shown, err := s.lookAtSlot(card, t, slot, s.old.named, s.old.digests)
	if err != nil {
		return err
	}
	if t.HalfBorn != nil && doomed == nil {
		s.skipped++
	}
	s.old.doomed[i], s.old.ask[i] = doomed, shown
	return nil
}

// lookAtSlot returns the public key to delete in the slot of the target and what the person is shown of it, both nil
// when there is nothing to delete. named and digests are the keys that completed ceremonies of the bundle name.
func (r *run) lookAtSlot(card MainKeyBirthCard, t slotTarget, slot rootcard.SlotState, named [][]byte, digests map[string]bool) ([]byte, *MainKeyHalfBorn, error) {
	h := t.HalfBorn
	if h == nil {
		return nil, nil, nil
	}
	name, at := jsonset.EscapeExact(t.Card), jsonset.EscapeExact(t.Slot)
	if slot.Key == rootcard.No {
		r.console.Err("slot %s of the root card %s holds no key: there is nothing to delete there", at, name)
		return nil, nil, nil
	}
	refuse := func(why string) ([]byte, *MainKeyHalfBorn, error) {
		return nil, nil, refused(ReasonSlotOccupied, "slot %s of the root card %s holds %s; nothing is deleted on either card and no card was changed", at, name, why)
	}
	digest := digestHex(slot.SPKI)
	switch {
	case len(slot.SPKI) == 0:
		return refuse("a key whose public key the card does not give")
	case digests[digest] || slices.ContainsFunc(named, func(k []byte) bool { return bytes.Equal(k, slot.SPKI) }):
		return refuse("a key that a completed ceremony of this bundle names")
	case h.PublicKeySHA256 != "" && h.PublicKeySHA256 != digest:
		return refuse("another key than the one that the stopped birth made")
	}
	if err := guardCard(func() error { return card.CheckAttestation(r.ctx, slot.SPKI) }); err != nil {
		return refuse("a key whose attestation does not show that it was made in this slot of this card, with PIN always and touch always (" + causeText(err) + "); " +
			"ritueel does not delete it, because the card does not show that it was made there: look at the slot with the maker's tool, " +
			"and remove the key by hand only when you know what it is, or name another root card in the root file")
	}
	return slices.Clone(slot.SPKI), &MainKeyHalfBorn{Label: h.Label, Card: t.Card, Serial: t.Serial, Slot: t.Slot, PublicKeySHA256: digest,
		Recorded: h.PublicKeySHA256 != "", Ceremony: h.Ceremony, Since: sinceOf(h.Ceremony)}, nil
}

// confirmDeletes shows each key that is to be deleted and asks for the word delete, once for all of them.
func (s *mainRun) confirmDeletes() error {
	var keys []MainKeyHalfBorn
	for _, k := range s.old.ask {
		if k != nil {
			keys = append(keys, *k)
		}
	}
	return s.confirmSlotDeletes(keys, s.in.MainKeys.Prompts)
}

// deletePrompt asks for the word that deletes the keys, as [MainKeyPrompts.Deletes] does.
type deletePrompt interface {
	Deletes(ctx context.Context, keys []MainKeyHalfBorn) ([]byte, error)
}

// confirmSlotDeletes shows the keys and holds what the person types to [DeleteAnswer]. With no key it asks nothing.
func (r *run) confirmSlotDeletes(keys []MainKeyHalfBorn, prompt deletePrompt) error {
	if len(keys) == 0 {
		return nil
	}
	esc := jsonset.EscapeExact
	if len(keys) == 1 {
		r.console.Err("before anything new is made, this key of a stopped birth is deleted:")
	} else {
		r.console.Err("before the new keys, these keys of a stopped birth are deleted:")
	}
	for _, k := range keys {
		known := "as the stopped birth recorded it"
		if !k.Recorded {
			known = "which the stopped birth history/" + esc(k.Ceremony) + " did not record"
		}
		r.console.Err("  the key %s on the card %s, serial %s, slot %s, public key SHA-256 %s, %s: its key is lost for good",
			esc(k.Label), esc(k.Card), esc(k.Serial), esc(k.Slot), k.PublicKeySHA256, known)
	}
	want := DeleteAnswer(keys)
	if err := r.checkConsole(); err != nil {
		return err
	}
	var typed []byte
	if err := guardPrompt(func() (e error) { typed, e = prompt.Deletes(r.ctx, keys); return e }); err != nil {
		return r.answered("the confirmation of the delete", err)
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if string(typed) != want {
		asked := "the word delete"
		if want != deleteWord {
			asked += " and the characters that were asked for"
		}
		return ownf("the delete was not confirmed with %s; %s", asked, mainRunNothing)
	}
	return nil
}

// deletedWords says, at a stop, what was deleted.
func (s *mainRun) deletedWords() string {
	const byHand = "do not delete anything by hand, on a card or in a folder"
	if s.made == nil || !s.made.DeleteAsked {
		return "nothing was retried, and ritueel deleted nothing: " + byHand
	}
	var words []string
	for _, k := range s.made.Deleted {
		words = append(words, fmt.Sprintf("the key in slot %s of the card %s, public key SHA-256 %s, is deleted",
			jsonset.EscapeExact(k.Slot), jsonset.EscapeExact(k.Card), digestHex(k.SPKI)))
	}
	if k := s.made.DeleteUnknown; k != nil {
		words = append(words, fmt.Sprintf("the key in slot %s of the card %s may be deleted", jsonset.EscapeExact(k.Slot), jsonset.EscapeExact(k.Card)))
	}
	words = append(words, "nothing was retried; ritueel deleted, or asked a card to delete, only keys of a stopped birth that you confirmed: "+byHand)
	return strings.Join(words, "; ")
}

// deletedSummary says, after a birth that ended well, which keys of stopped births are gone and which are not.
func (s *mainRun) deletedSummary() {
	for _, k := range s.made.Deleted {
		s.console.Err("the key of a stopped birth in slot %s of the card %s is deleted: its revocation files, when you hold any, are of no use and may be thrown away",
			jsonset.EscapeExact(k.Slot), jsonset.EscapeExact(k.Card))
	}
	for _, line := range leftBehindWords(s.birth) {
		s.console.Err("%s", line)
	}
}

// deleteHalfBorn deletes, on both cards, the keys that the run confirmed, after both management keys were proven and
// before the first new key.
func (m *mainMaker) deleteHalfBorn(ctx context.Context) error {
	d := slotDeleter{env: m.in.Env, trace: m.in.Trace, about: m.in.About, touch: m.in.Touch, made: m.made, tell: m.in.tell}
	for i, k := range m.keys {
		c := m.in.Cards[i]
		if err := d.deleteSlot(ctx, targetOf(k.plan), c.Birth, c.Doomed, c.Named, c.ManagementKey); err != nil {
			return err
		}
	}
	return nil
}

// slotDeleter is what the delete of a key of a stopped birth needs of a run, and what it notes of it.
type slotDeleter struct {
	env   Env
	trace Trace
	about func(MainKeyAct) error
	touch func(MainKeyTouch)
	made  *MainKeyMade
	tell  *lineTeller
}

// deleteSlot deletes the confirmed public key doomed in the slot of the target. A slot that was found empty, of a key
// that was recorded, gets its line too, so that a later close knows that the key is gone.
func (d slotDeleter) deleteSlot(ctx context.Context, p slotTarget, card MainKeyBirthCard, doomed []byte, named [][]byte, managementKey []byte) error {
	if p.HalfBorn == nil {
		return nil
	}
	d.tell.begin(LineDeleteHalfBorn, p.Card)
	if doomed == nil {
		if digest := p.HalfBorn.PublicKeySHA256; digest != "" {
			if err := d.deletedLine(p, digest); err != nil {
				return err
			}
		}
		d.tell.done()
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.about(MainKeyAct{Label: p.Label}); err != nil {
		return err
	}
	d.touch(MainKeyTouch{Card: p.Card, Serial: p.Serial, Label: p.Label, Step: files.StepDeleteHalfBorn})
	d.made.DeleteAsked = true
	d.made.Unknown = "the delete of the key in the slot " + p.Slot + " of the card " + p.Card
	d.made.DeleteUnknown = &MainKeyBorn{Label: p.HalfBorn.Label, Card: p.Card, Serial: p.Serial, Slot: p.Slot, SPKI: doomed}
	out, err := card.DeleteHalfBorn(ctx, p.Slot, doomed, named, managementKey)
	if err == nil || out != rootcard.Unknown {
		d.made.Unknown, d.made.DeleteUnknown = "", nil
	}
	if err != nil && out != rootcard.Changed {
		return err
	}
	d.tell.touched()
	d.made.Deleted = append(d.made.Deleted, MainKeyBorn{Label: p.HalfBorn.Label, Card: p.Card, Serial: p.Serial, Slot: p.Slot, SPKI: doomed})
	if lineErr := d.deletedLine(p, digestHex(doomed)); lineErr != nil {
		return lineErr
	}
	if err != nil {
		return err
	}
	state, err := card.Look(ctx)
	if err != nil {
		return err
	}
	if at := slices.IndexFunc(state.Slots, func(t rootcard.SlotState) bool { return t.Slot == p.Slot }); at < 0 || state.Slots[at].Key != rootcard.No {
		return ownf("the slot %s of the root card %s does not say that it is empty after the delete", p.Slot, p.Card)
	}
	d.tell.done()
	return nil
}

// deletedLine writes the line of the journal of births for a key that is gone from a slot. Its label is the one of
// the new key of that slot.
func (d slotDeleter) deletedLine(p slotTarget, digest string) error {
	at, err := d.env.now()
	if err != nil {
		return err
	}
	raw, err := (&files.BirthLine{At: timeText(at), Label: p.Label, Purpose: files.PurposeHalfBornDeleted, Store: files.StorePIV,
		Place: p.Serial + "/" + p.Slot, PublicKeySHA256: digest}).Canonical()
	if err == nil {
		err = d.trace.Births().Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line of the delete on the card %s was not written: %v", p.Card, err)
	}
	d.made.Births.Lines = append(d.made.Births.Lines, raw)
	return nil
}
