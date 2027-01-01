package ceremony

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file unlocks a root card whose PIN has no try left, with the PUK of its sealed file (record 0003, rule 21). It is no
// ceremony, as the check of a PIN is none: it signs nothing, makes no key, and changes nothing that a bundle asks for or
// holds (record 0005, rules 2 to 4). So it has no plan and no record, and it only reads the bundle. The command line and
// the app both run it, with the same words.
//
// A run that is cut leaves nothing behind but the card itself: it is locked as before, or it has the new PIN with all its
// tries. The next run reads which of the two it is before it asks for anything.

// The reasons of a card that is locked, or that this work is not for.
const (
	// ReasonPINLocked is a root card whose PIN has no try left. Its keys are still on it.
	ReasonPINLocked = "pin-locked"
	// ReasonPUKLocked is a root card whose PIN and PUK have no try left. Nothing unlocks it.
	ReasonPUKLocked = "puk-locked"
	// ReasonPINNotLocked is an unlock of a card whose PIN has tries left.
	ReasonPINNotLocked = "pin-not-locked"
	// ReasonCardOfOtherKeys is a root card that this bundle did not set up, so that it has no sealed file of it.
	ReasonCardOfOtherKeys = "card-of-other-keys"
	// ReasonCardKeysDiffer is a root card with other keys than the records of the bundle say.
	ReasonCardKeysDiffer = "card-keys-differ"
)

// The lines of an unlock.
const (
	// LineUnlockPIN is the card that gets the new PIN and checks it once.
	LineUnlockPIN LineCode = "unlock-pin"
	// LineReadKeys is the look at the keys of the card after it.
	LineReadKeys LineCode = "read-keys"
)

// unlockTries is the least number of tries of the PUK (record 0003, rule 23).
const unlockTries = 3

// maxPINEntries is how often a person is asked for the new PIN.
const maxPINEntries = 3

// PINUnlockCard is a root card that is open for the unlock of its PIN and for no other work: a [rootcard.Card].
type PINUnlockCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	UnblockPIN(ctx context.Context, puk, pin []byte) (rootcard.Outcome, error)
	Close() error
}

// PINUnlockIn is what [UnlockRootPIN] works with. What the three questions return is wiped here.
type PINUnlockIn struct {
	// FS is the bundle whose ceremony set up the card. It is only read.
	FS fsx.FS
	// Card and Serial are the name and the serial number of the root card, from its card file, and Row a row of the bundle.
	Card, Serial string
	Row          int
	// Open opens the card with the serial number. nil is the driver on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (PINUnlockCard, error)
	// Passphrase asks for the passphrase of the sealed file at the path. words are what the person reads first, and are
	// empty when again is true, after one that did not open the file.
	Passphrase func(ctx context.Context, words []string, path string, again bool) ([]byte, error)
	// NewPIN asks for the new PIN, typed twice. why is empty, or says in one sentence what was wrong with the entry before.
	// Two entries that differ are a [prompt.ErrMismatch].
	NewPIN func(ctx context.Context, why string) ([]byte, error)
	// Confirm asks for the yes: the person types the name of the card, and Confirm returns what they typed.
	Confirm func(ctx context.Context, card string) ([]byte, error)
	// Events hears what the run does after the yes. nil is nobody.
	Events func(Event)
}

// PINUnlocked is what an unlock did.
type PINUnlocked struct {
	// Outcome is what is known of the PIN: changed, unchanged or unknown.
	Outcome rootcard.Outcome
	// Keys is the number of keys on the card, the same before and after.
	Keys int
}

func defaultPINUnlockCard(ctx context.Context, serial uint32, row int) (PINUnlockCard, error) {
	c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Job: rootcard.JobUnblockPIN})
	if err != nil {
		return nil, err // not c: a nil *Card in an interface is not nil
	}
	return c, nil
}

const (
	unlockNothing = "nothing was sent to the card"
	unlockLost    = "Then the card counts as lost: use your other root card, and follow the guide for a lost root card"
)

// pinLockedWords say what a locked root card still has and what to do. name is the name of the card as it is shown.
func pinLockedWords(name string) string {
	return "the root card " + name + " is locked: its PIN was wrong too often, and it takes no PIN now. Its keys are still on it. " +
		"Unlock it with a new PIN: ritueel cards unlock " + name + ". Do not reset the card: a reset erases its keys"
}

// pinLocked is the refusal of a ceremony that meets a locked root card. nothing says what the run left untouched.
func pinLocked(name, nothing string) error {
	return &BackendError{Reasons: []string{ReasonPINLocked}, Msg: pinLockedWords(name) + "; " + nothing}
}

// PINUnlockWords are what a person reads before they type anything, one sentence each. card is the name of the card as it
// is shown, and path the sealed file.
func PINUnlockWords(card, path string) []string {
	return []string{
		fmt.Sprintf("%s is locked. Its PIN was wrong too often, and the card takes no PIN now.", card),
		fmt.Sprintf("What is unchanged: your keys are still on %s. Nothing was signed.", card),
		fmt.Sprintf("ritueel keeps the secret that unlocks this card in the locked file %s.", path),
		"You type the passphrase of that file and choose a new PIN. The keys stay.",
	}
}

// UnlockRootPIN gives a root card whose PIN has no try left a new PIN, once, with the PUK of its sealed file, and never
// shows the PUK. In this order: it reads the bundle, opens the card, holds the card to its serial number, its tries and
// the keys that the records name, asks the three questions, sends the PUK once, has the card check the new PIN once, and
// reads the keys again.
//
// A refusal is a [*RefusedError] or a [*BackendError], a yes that is not the name of the card is [ErrNotConfirmed], and
// the cause of a question that did not end well stays reachable. The Outcome is true beside an error too.
func UnlockRootPIN(ctx context.Context, in PINUnlockIn) (PINUnlocked, error) {
	out := PINUnlocked{Outcome: rootcard.Unchanged}
	name := jsonset.EscapeExact(in.Card)
	serial, err := openpgpapp.ParseSerial(in.Serial)
	if err != nil {
		return out, ownErr(err, "the serial number of the card %s is not one of a card; %s", name, unlockNothing)
	}
	// The run lends its way to read a sealed file and to ask for a passphrase. It has no plan and writes nothing.
	r := &run{ctx: ctx, console: NewConsole(io.Discard, io.Discard), in: RunIn{Writer: &fsx.Writer{FS: in.FS}}}
	known, err := unlockFacts(ctx, in.FS, in.Card, in.Serial)
	if err != nil {
		return out, err
	}
	data, err := r.readSealed(known.Current.File.Path, known.Current.File.SHA256)
	if err != nil {
		return out, err
	}

	open := in.Open
	if open == nil {
		open = defaultPINUnlockCard
	}
	var card PINUnlockCard
	if err := guardCard(func() (e error) { card, e = open(ctx, uint32(serial), in.Row); return e }); err != nil {
		return out, rootCardOpenError(name, in.Serial, err, unlockNothing)
	}
	if isNilValue(card) {
		return out, ownf("the root card %s was not opened; %s", name, unlockNothing)
	}
	defer func() { _ = guardCard(card.Close) }()
	var before rootcard.State
	if err := guardCard(func() (e error) { before, e = card.Look(ctx); return e }); err != nil {
		return out, rootCardOpenError(name, in.Serial, err, unlockNothing)
	}
	if before.Serial != uint32(serial) {
		return out, rootCardOpenError(name, in.Serial, rootcard.ErrWrongCard, unlockNothing)
	}
	if err := unlockAllowed(name, before); err != nil {
		return out, err
	}
	if err := holdsKnownKeys(name, before, known.Keys); err != nil {
		return out, err
	}
	// A slot that does not say, or whose certificate cannot be read, counts: the words never say "no key" of it.
	for _, s := range before.AllSlots() {
		if s.Key != rootcard.No || s.Certificate == rootcard.OtherCertificate {
			out.Keys++
		}
	}

	puk, err := r.sealedPUK(*known.Current, in.Serial, data, in.Passphrase, PINUnlockWords(name, jsonset.EscapeExact(known.Current.File.Path)))
	defer clear(puk)
	if err != nil {
		return out, err
	}
	pin, err := r.newRootPIN(name, in.NewPIN)
	defer clear(pin)
	if err != nil {
		return out, err
	}
	var typed []byte
	err = guardPrompt(func() (e error) { typed, e = in.Confirm(ctx, in.Card); return e })
	defer clear(typed)
	if err := r.answered("the name of the card", err); err != nil {
		return out, err
	}
	if string(typed) != in.Card {
		return out, fmt.Errorf("%w: what was typed is not the name of the card, and %s", ErrNotConfirmed, unlockNothing)
	}

	tell := startTelling(in.Events, []Line{{Code: LineUnlockPIN, Card: in.Card}, {Code: LineReadKeys, Card: in.Card}})
	tell.begin(LineUnlockPIN, in.Card)
	out.Outcome = rootcard.Unknown // what a panic of the driver leaves
	err = guardCard(func() (e error) { out.Outcome, e = card.UnblockPIN(ctx, puk, pin); return e })
	clear(puk)
	clear(pin)
	if err != nil {
		tell.stopped()
		return out, unlockRefusal(name, in.Serial, out.Outcome, err)
	}
	tell.done()

	tell.begin(LineReadKeys, in.Card)
	var after rootcard.State
	err = guardCard(func() (e error) { after, e = card.Look(ctx); return e })
	switch {
	case err != nil:
		tell.stopped()
		return out, ownErr(err, "the root card %s is unlocked and took the new PIN, but its keys could not be read again: "+
			"put the card in and look at it once more with ritueel cards check-pin %s", name, name)
	case after.Serial != before.Serial || !reflect.DeepEqual(after.AllSlots(), before.AllSlots()):
		tell.stopped()
		return out, ownf("the root card %s took the new PIN, but its keys do not read the same as before: "+
			"do not use this card, and compare it with your records first", name)
	}
	tell.done()
	return out, nil
}

// SetUpRootCard says whether the bundle can unlock the root card: nil when a completed ceremony of it sealed the secrets
// of the card and the sealed file is there. A bundle that did not set up the card is a [*RefusedError] with the reason
// [ReasonCardOfOtherKeys]. It opens no file and no card.
func SetUpRootCard(ctx context.Context, fsys fsx.FS, card, serial string) error {
	_, err := unlockFacts(ctx, fsys, card, serial)
	return err
}

// unlockFacts reads what the bundle says of the card: its sealed file, which is there to be opened, and its keys.
func unlockFacts(ctx context.Context, fsys fsx.FS, card, serial string) (personalstate.KnownRootCard, error) {
	none := personalstate.KnownRootCard{}
	name := jsonset.EscapeExact(card)
	seen, err := history.Inspect(ctx, fsys)
	if err == nil && seen != nil && seen.Report != nil {
		for _, f := range seen.Report.Failing() {
			of, _, ok := files.ParseSealedCardPath(f.Path)
			if !ok || of != card {
				continue
			}
			switch f.Code {
			case history.FileMissing:
				return none, refused(ReasonSealedMissing, "the locked file of the root card %s, %s, is not in this folder: take it back from your backup or an earlier commit. "+
					"Only that file has the secret that unlocks the card", name, f.Path)
			case history.FileDigest:
				return none, refused(ReasonSealedWrong, "the locked file of the root card %s, %s, is not the one that ritueel wrote: take it back from your backup or an earlier commit", name, f.Path)
			}
		}
	}
	insp, err := judgeInspection(seen, err)
	if err != nil {
		return none, err
	}
	// While a set-up of this card is open, the card may have either PUK.
	const finish = "the set-up of the root card %s was stopped and is not finished, so it is not known which secret unlocks the card. " +
		"Finish the set-up first (ritueel status says how), and then unlock the card"
	for _, folder := range insp.State.Unfinished {
		f, err := readCloseFacts(fsys, folder)
		if err != nil {
			return none, err
		}
		if a := f.plan.CardAdoption; a != nil && a.Serial == serial {
			return none, refused(ReasonUnfinishedCeremony, finish, name)
		}
	}
	known, err := personalstate.ReadKnownRootCard(fsys, insp.State, serial)
	switch {
	case err != nil:
		return none, factsError(err)
	case len(known.Stopped) > 0:
		return none, refused(ReasonUnfinishedCeremony, finish, name)
	case known.Current == nil:
		return none, refused(ReasonCardOfOtherKeys, "ritueel did not set up the root card %s in this folder, so the secret that unlocks it is not here. "+
			"If you set it up with other keys, name their folder with --dir", name)
	}
	return known, nil
}

// unlockAllowed judges the tries of the card. The PIN must have none left, and the PUK [unlockTries].
func unlockAllowed(name string, st rootcard.State) error {
	pin, puk := st.PIN.TriesLeft, st.PUK.TriesLeft
	switch {
	case pin == 1:
		return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: "one try left. Stop and look up the PIN of " + name + " before you type again. The card is not locked, and its keys are still on it. " +
			"If you find the PIN, use it once with the tool of the maker of the card (ykman), which gives the tries back. " +
			"If you cannot find it, one more wrong PIN locks the card, and ritueel cards unlock " + name + " can then set a new one; " + unlockNothing}
	case pin > 1:
		return refused(ReasonPINNotLocked, "the root card %s is not locked: its PIN has %d tries left, so there is nothing to unlock. "+
			"Look up the PIN, and check it with ritueel cards check-pin %s; %s", name, pin, name, unlockNothing)
	case pin < 0:
		return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: "the root card " + name + " does not say how many tries of its PIN are left, so ritueel does not unlock it; " + unlockNothing}
	case puk == 0:
		return pukLocked(name)
	case puk < unlockTries:
		return pukTriesLow(name, puk)
	}
	return nil
}

func pukLocked(name string) error {
	return &BackendError{Reasons: []string{ReasonPUKLocked}, Msg: "the root card " + name + " is locked, and the secret that unlocks it (its PUK) is blocked too, so nothing can unlock it. " +
		unlockLost + "; " + unlockNothing}
}

func pukTriesLow(name string, left int) error {
	has := fmt.Sprintf("has %s left for the secret that unlocks it (its PUK)", plural(int64(left), "try", "tries"))
	if left < 0 {
		has = "does not say how many tries are left for the secret that unlocks it (its PUK)"
	}
	return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: "the root card " + name + " " + has + fmt.Sprintf(", and ritueel needs %d. ", unlockTries) +
		"Its keys are still on it. Someone sent it a wrong PUK before: find out why first. The page on cards says how to unlock it by hand; " + unlockNothing}
}

// holdsKnownKeys holds the card to the keys that the completed ceremonies of the bundle made on it. Another slot may hold
// anything: a key of another bundle, or of a birth that was stopped.
func holdsKnownKeys(name string, st rootcard.State, keys map[string]string) error {
	for slot, want := range keys {
		at := slices.IndexFunc(st.Slots, func(s rootcard.SlotState) bool { return s.Slot == slot })
		if at >= 0 && st.Slots[at].Key == rootcard.Yes {
			if sum := sha256.Sum256(st.Slots[at].SPKI); hex.EncodeToString(sum[:]) == want {
				continue
			}
		}
		return refused(ReasonCardKeysDiffer, "the card with the serial number of %s does not have the key in slot %s that your records name, so it is not the card that ritueel set up, or it was reset; %s",
			name, slot, unlockNothing)
	}
	return nil
}

// sealedPUK opens the sealed file of the card, whose bytes are data, and returns its PUK, which the caller wipes.
func (r *run) sealedPUK(sealed personalstate.SealedRootCard, serial string, data []byte,
	ask func(ctx context.Context, words []string, path string, again bool) ([]byte, error), words []string,
) ([]byte, error) {
	var puk []byte
	path := jsonset.EscapeExact(sealed.File.Path)
	from := sealedPassphraseSource{ask: func(ctx context.Context, _ string, again bool) ([]byte, error) {
		if again {
			return ask(ctx, nil, path, true)
		}
		return ask(ctx, words, path, false)
	}}
	err := r.askSealed(sealed.File.Path, from, func(pass []byte) (bool, error) {
		why := "is not of the form of the locked file of a root card"
		content, err := software.OpenPIVCardSecrets(pass, data, func(c *software.CardSecrets) error {
			switch {
			case c.Card != sealed.Card || c.Serial != serial:
				why = "holds the secrets of another card"
			case c.Ceremony != sealed.Ceremony, sealed.Generation != 0 && int64(c.Generation) != sealed.Generation:
				why = "is from another set-up of this card, and the card may have a newer secret"
			default:
				return nil
			}
			return errors.New("another content")
		})
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case err != nil:
			return false, refused(ReasonSealedWrong, "the locked file %s %s. Take the right file back from your backup or an earlier commit; %s", path, why, unlockNothing)
		}
		defer content.Wipe()
		value, ok := content.Secret(software.ApplicationPIV, software.SecretPUK)
		if !ok {
			return false, refused(ReasonSealedWrong, "the locked file %s has no secret that unlocks the card; %s", path, unlockNothing)
		}
		puk = slices.Clone(value)
		return false, nil
	})
	if err != nil {
		clear(puk)
		return nil, err
	}
	return puk, nil
}

// newRootPIN asks for the new PIN until one fits, [maxPINEntries] times at most. An entry spends no try of the card.
func (r *run) newRootPIN(name string, ask func(ctx context.Context, why string) ([]byte, error)) ([]byte, error) {
	why := ""
	for range maxPINEntries {
		var pin []byte
		err := guardPrompt(func() (e error) { pin, e = ask(r.ctx, why); return e })
		switch {
		case err != nil && r.ctx.Err() == nil && classifyEntry(err) == entryMismatch:
			clear(pin)
			why = "The two entries were not the same."
			continue
		case err != nil || r.ctx.Err() != nil:
			clear(pin)
			return nil, r.answered("the new PIN", err)
		}
		switch err := rootcard.PINFits(pin); {
		case err == nil:
			return pin, nil
		case errors.Is(err, rootcard.ErrPINLength):
			why = "The PIN of a root card has 6 to 8 characters."
		case errors.Is(err, rootcard.ErrFactoryPIN):
			why = "That is the PIN that every new card has. Choose another one."
		default:
			why = "The PIN of a root card has only digits, signs, spaces and letters without accents."
		}
		clear(pin)
	}
	return nil, &BackendError{Msg: "no new PIN was chosen for the root card " + name + ", so it is still locked. Run the command again; " + unlockNothing}
}

// unlockRefusal is the error of an unlock that did not end well.
func unlockRefusal(name, serial string, out rootcard.Outcome, err error) error {
	backend := func(reasons []string, msg string) error { return &BackendError{Reasons: reasons, Msg: msg} }
	left := -1
	var refusal *rootcard.Error
	if errors.As(err, &refusal) {
		left = refusal.TriesLeft
	}
	switch {
	case out == rootcard.Changed:
		return ownErr(err, "the root card %s is unlocked and has the new PIN, but the check of that PIN did not end well. "+
			"Put the card in and check the PIN once: ritueel cards check-pin %s", name, name)
	case out != rootcard.Unchanged:
		return ownErr(err, "the root card %s did not answer after it was sent the new PIN. It is locked as before, or it has the new PIN; its keys are still on it. "+
			"Put the card in and run the same command again: it reads which of the two it is before it asks for anything", name)
	case errors.Is(err, rootcard.ErrPINRule):
		return backend(nil, "the root card "+name+" refused the new PIN under a rule of its own, such as one against simple PINs. It is still locked. Run the command again and choose another PIN")
	case rootcard.WrongSecret(err):
		has := "It does not say how many tries of its PUK are left. "
		if left >= 0 {
			has = fmt.Sprintf("Tries of its PUK left: %d. ", left)
		}
		return backend([]string{ReasonWrongPIN}, "the root card "+name+" did not take the secret of its locked file (the PUK), so it is still locked. "+has+
			"The PUK was changed with another tool, or the card was set up again with other keys. ritueel did not send it again. "+
			"Look for the newer file or your note of the PUK. If there is none, the card cannot be unlocked. "+unlockLost)
	case errors.Is(err, rootcard.ErrPUKBlocked):
		return pukLocked(name)
	case errors.Is(err, rootcard.ErrTriesLow):
		return pukTriesLow(name, left)
	case errors.Is(err, rootcard.ErrPINNotBlocked):
		return refused(ReasonPINNotLocked, "the root card %s is not locked any more: its PIN has tries left; %s", name, unlockNothing)
	}
	return rootCardOpenError(name, serial, err, "the card is still locked")
}
