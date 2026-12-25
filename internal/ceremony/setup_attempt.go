package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// This file is the run of a set-up from its attempt to the card: the attempt and the two empty journals, the new sealed file, which is written, read back
// and opened BEFORE the card is changed, and the change of the Admin PIN. A file under sealed/ is never replaced or removed.

// The steps of a set-up, which a [*StoppedError] names beside those of every run.
const (
	// StepSeal is the sealing of the new Admin PIN and the write of the sealed file.
	StepSeal = "seal"
	// StepReadBack is the read of the sealed file from the disk and its opening.
	StepReadBack = "read-back"
	// StepSetPIN is the change of the Admin PIN of the card.
	StepSetPIN = "set-pin"
)

// sealedFileMode is the mode of a sealed file. It is not checked on read.
const sealedFileMode = 0o600

// What a run knows of a file that it writes.
const (
	notWritten = iota
	writeTried // the write was tried, and the file may or may not stand
	written
)

// What is known of the Admin PIN of the card.
type cardPIN uint8

const (
	// cardAsBefore: this run did not change the card.
	cardAsBefore cardPIN = iota
	// cardEither: a change was sent and not confirmed, or confirmed and not checked.
	cardEither
	// cardHasNew: the card has the PIN of the sealed file.
	cardHasNew
	// cardRefusedBoth: the card refused the PIN of the sealed file and the old one.
	cardRefusedBoth
)

// What a finishing that failed did to the tries of the Admin PIN.
type spentTry uint8

const (
	noTrySpent  spentTry = iota
	tryMaybe             // a try may be spent
	trySpent             // the card refused the PIN of the sealed file
	tooFewTries          // fewer tries were left than finishing needs, and no PIN was sent
)

// wayToTries says how a card gets the tries of its Admin PIN back. ritueel does neither.
const wayToTries = "while at least one try is left, the right Admin PIN used once with another tool (gpg or ykman) gives them back; " +
	"if none is left or nobody knows the PIN, only a reset of the card's OpenPGP application helps, and ritueel does neither of the two; " +
	"if you reset it, " + resetWarning

// resetWarning is said wherever a reset of a card's OpenPGP application is named: what the reset destroys, and what the next apply needs after it. A
// reset gives the card the factory PINs, and the history still says that it is set up.
const resetWarning = "it erases every OpenPGP key of the card, the signing and authentication keys too; " +
	"after it, raise admin_pin_generation in the card file before the next apply, or that apply sends the sealed PIN and spends a try"

// setupProgress is what the run of a set-up knows it wrote, for the words of a stop.
type setupProgress struct {
	attempt    int // notWritten, writeTried or written
	file       int // the new sealed file, the same three
	transcript bool
	record     int
	card       cardPIN
	left       int // the tries of the Admin PIN after the card refused both, -1 when not known
	spent      spentTry
	misnamed   bool // the bytes of the new sealed file do not fit its name
	overtaken  bool // the last look before the change found that the bundle is not as this run left it
}

// attemptAndSet is the run from the attempt on: the attempt, the look at the history, the sealed file, the change of the card and the record.
func (s *setupRun) attemptAndSet() (*Done, error) {
	w := &s.wroteSetup
	if s.s.Finishes == nil {
		// made before the attempt, so that a source of randomness that fails leaves no attempt
		pin, err := software.GenerateAdminPIN(s.in.Env.Rand)
		if err != nil {
			return nil, s.stopSetup(StepAttempt, err)
		}
		s.pin = apdu.NewSecret(pin)
		clear(pin)
	}
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stopSetup(StepAttempt, err)
	}
	if err := s.ctx.Err(); err != nil {
		return nil, s.stopSetup(StepAttempt, err)
	}
	s.started = timeText(now)
	if _, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started}); err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and did not change the card, and the attempt of the other run was not changed; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			}
		}
		w.attempt = writeTried
		return nil, s.stopSetup(StepAttempt, err)
	}
	w.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		w.overtaken = errors.Is(err, errBundleChanged)
		return nil, s.stopSetup(StepLookAgain, err)
	}
	if s.s.Finishes == nil {
		if step, err := s.sealNew(); err != nil {
			return nil, s.stopSetup(step, err)
		}
		if err := s.setNewPIN(); err != nil {
			return nil, s.stopSetup(StepSetPIN, err)
		}
	} else if err := s.finishPIN(); err != nil {
		return nil, s.stopSetup(StepSetPIN, err)
	}
	return s.recordSetup()
}

// errBundleChanged marks a look at the bundle that found it other than this run left it. A read that failed is not marked: it does not say that.
var errBundleChanged = errors.New("ceremony: the bundle is not as this run left it")

// lookAgainSetup is [run.lookAgain] for a plan with no root and no trust set, a set-up or a load: no other attempt is open and the history did not move.
func (s *run) lookAgainSetup() error { return s.lookAgainSetupIn(s.ctx) }

// lookBeforeRecord is the same look just before the record is written, after the card was changed: a cancelled run is not looked at any more, and the
// record of what the card holds must not follow a close of the attempt.
func (s *run) lookBeforeRecord() error { return s.lookAgainSetupIn(context.WithoutCancel(s.ctx)) }

func (s *run) lookAgainSetupIn(ctx context.Context) error {
	insp, err := history.Inspect(ctx, s.in.Writer.FS)
	if err != nil {
		return err
	}
	for _, n := range insp.Unfinished {
		if n != s.plan.Name {
			return ownErr(errBundleChanged, "another attempt is open in history/%s", jsonset.EscapeExact(n))
		}
	}
	switch {
	case !insp.Report.Clean() || insp.State == nil:
		return ownErr(errBundleChanged, "the history of the bundle does not hold now: run ritueel check history and read what it says")
	case insp.State.End != s.plan.Plan.LastRecordSHA256:
		return ownErr(errBundleChanged, "the history moved since the plan was made: its end is not the record that the plan names")
	}
	return nil
}

// secrets is the content of the new sealed file. The caller wipes it.
func (s *setupRun) secrets() *software.CardSecrets {
	var value []byte
	s.pin.Use(func(b []byte) { value = append([]byte(nil), b...) })
	return &software.CardSecrets{
		Card:       s.s.Card,
		Serial:     s.s.Serial,
		Generation: int(s.s.Generation),
		Ceremony:   s.plan.Name,
		Secrets:    []software.CardSecret{software.NewCardSecret(software.ApplicationOpenPGP, software.SecretAdminPIN, value)},
	}
}

// sealNew seals the new PIN, writes the file under its name, and then reads it back from the disk, opens it with the passphrase and compares what it holds
// with what was sealed. It returns the step that failed.
func (s *setupRun) sealNew() (step string, err error) {
	if err := s.ctx.Err(); err != nil {
		return StepSeal, err
	}
	content := s.secrets()
	defer content.Wipe()
	data, err := software.SealCardSecrets(s.passphrase, content)
	if err != nil {
		return StepSeal, err
	}
	path, err := software.CardSecretsPath(s.s.Card, data)
	if err != nil {
		return StepSeal, err
	}
	for _, dir := range []string{"sealed", files.SealedCardsDir} {
		if err := s.ensureDir(dir); err != nil {
			return StepSeal, err
		}
	}
	s.path, s.wroteSetup.file = path, writeTried
	if err := s.in.Writer.WriteFile(path, data, sealedFileMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			s.wroteSetup.file = notWritten
			return StepSeal, ownErr(err, "a file of the name %s stands already, and it was not changed", jsonset.EscapeExact(path))
		}
		return StepSeal, err
	}
	s.wroteSetup.file = written
	back, err := fsx.ReadFile(s.in.Writer.FS, path)
	if err != nil {
		return StepReadBack, err
	}
	if files.Digest(back) != files.Digest(data) {
		s.wroteSetup.misnamed = true
		return StepReadBack, ownf("the file on the disk is not the file that was sealed")
	}
	opened, err := software.OpenCardSecrets(s.passphrase, back, software.SecretsOfCard(s.s.Card, s.s.Serial, int(s.s.Generation)))
	if err != nil {
		return StepReadBack, err
	}
	defer opened.Wipe()
	if !software.SameCardSecrets(content, opened) {
		return StepReadBack, ownf("the file holds other content than what was sealed")
	}
	clear(s.passphrase)
	s.console.Err("the new Admin PIN is sealed in %s; the file was read back and opened", jsonset.EscapeExact(path))
	return "", nil
}

// beforeTheChange is the last look before the card is changed: the run was not cancelled, the console still takes lines, and no other command settled the
// attempt or moved the history meanwhile. A close of the attempt of a live run is seen here, before the card has a PIN that the history does not know.
func (s *setupRun) beforeTheChange() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.lookAgainSetup(); err != nil {
		s.wroteSetup.overtaken = errors.Is(err, errBundleChanged)
		return err
	}
	return nil
}

// setNewPIN changes the Admin PIN of the card from the current one, which the card took before, to the new one.
func (s *setupRun) setNewPIN() error {
	if err := s.beforeTheChange(); err != nil {
		return err
	}
	w := &s.wroteSetup
	w.card = cardEither
	err := guardCard(func() error { return s.card.Change(s.current, s.pin, daycard.MinTries) })
	var panicked *adoptFault
	switch {
	case err == nil:
		w.card = cardHasNew
		s.console.Err("the card has the new Admin PIN, and took it")
	case errors.As(err, &panicked), errors.Is(err, daycard.ErrChangeUnknown), errors.Is(err, daycard.ErrNewPINUnchecked):
	default:
		w.card = cardAsBefore
	}
	return err
}

// finishPIN ends the stopped set-up on the card: the PIN of the sealed file is tried, and the old one only when the card refuses it.
func (s *setupRun) finishPIN() error {
	if err := s.beforeTheChange(); err != nil {
		return err
	}
	w := &s.wroteSetup
	w.card = cardEither
	var found daycard.Found
	err := guardCard(func() (e error) { found, e = s.card.Finish(s.pin, s.current); return e })
	var panicked *adoptFault
	var wrong *daycard.WrongPINError
	switch {
	case err == nil:
		w.card = cardHasNew
		if found == daycard.FoundCandidate {
			s.console.Err("the card had the Admin PIN of the sealed file already, and nothing was changed")
		} else {
			s.console.Err("the card had the old Admin PIN, and has the one of the sealed file now")
		}
	case errors.As(err, &panicked), errors.Is(err, daycard.ErrChangeUnknown), errors.Is(err, daycard.ErrNewPINUnchecked):
	case errors.Is(err, daycard.ErrNeitherPIN) && errors.As(err, &wrong):
		w.card, w.left = cardRefusedBoth, wrong.Left
	default:
		w.card = cardAsBefore
	}
	switch {
	case err == nil, errors.Is(err, daycard.ErrNewPINUnchecked): // the card took the PIN or the change, which gives the tries back
	case errors.As(err, &panicked), errors.Is(err, daycard.ErrChangeUnknown), errors.Is(err, daycard.ErrCandidateUnanswered):
		w.spent = tryMaybe
	case errors.Is(err, daycard.ErrCandidateRefused):
		w.spent = trySpent
	case errors.Is(err, daycard.ErrTriesLow):
		w.spent = tooFewTries
	}
	return err
}

// stopSetup is the stop of a step of a set-up: the step and what failed, what stands in the bundle, what the card may have, and how to go on.
func (s *setupRun) stopSetup(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	w := &s.wroteSetup
	s.probeSetup(w)
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s: %s; %s; %s; %s; nothing was retried, and ritueel deleted nothing",
		jsonset.EscapeExact(s.plan.Name), step, causeText(err), s.setupStands(w), s.cardStands(w), s.setupGoOn(step, w))
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: w.attempt != notWritten && w.record != written, Msg: jsonset.Escape(msg), err: err}
}

// probeSetup looks at the disk for what a failed write leaves open. What cannot be read stays not known.
func (s *setupRun) probeSetup(w *setupProgress) {
	fsys := s.in.Writer.FS
	look := func(state *int, path string) {
		if *state != writeTried {
			return
		}
		switch _, err := fsx.ReadFile(fsys, path); {
		case err == nil:
			*state = written
		case errors.Is(err, fs.ErrNotExist):
			*state = notWritten
		}
	}
	dir := historyDir + "/" + s.plan.Name + "/"
	look(&w.attempt, dir+files.AttemptFile)
	look(&w.file, s.path)
	look(&w.record, dir+files.RecordFile)
}

// setupStands says what stands in the bundle after a stop.
func (s *setupRun) setupStands(w *setupProgress) string {
	name, path := "history/"+jsonset.EscapeExact(s.plan.Name), jsonset.EscapeExact(s.path)
	finished := s.s.Finishes != nil
	var words []string
	switch {
	case w.record == written:
		return name + " holds the whole ceremony, and its record closes the attempt; the sealed file " + path + " stands"
	case w.attempt == notWritten:
		words = append(words, "the plan folder "+name+" may hold some or all of its files, and no attempt was written")
	case w.attempt == writeTried:
		words = append(words, "the plan folder "+name+" stands, and attempt.json may or may not stand in it")
	default:
		words = append(words, name+" holds an attempt that is open, and no record")
	}
	switch {
	case finished:
		words = append(words, "the sealed file "+path+" of the stopped set-up stands, and this run wrote no sealed file")
	case w.file == notWritten:
		words = append(words, "no sealed file was written")
	case w.file == writeTried:
		words = append(words, "the sealed file "+path+" may or may not stand")
	default:
		words = append(words, "the sealed file "+path+" stands")
	}
	if w.transcript {
		words = append(words, "transcript.txt may stand")
	}
	if w.record == writeTried {
		words = append(words, "record.json may or may not stand")
	}
	return strings.Join(words, ", ")
}

// cardStands says what the Admin PIN of the card may be after a stop.
func (s *setupRun) cardStands(w *setupProgress) string {
	path := jsonset.EscapeExact(s.path)
	var tries string
	switch w.spent {
	case tryMaybe:
		tries = "; a try of its Admin PIN may be spent"
	case trySpent:
		tries = "; a try of its Admin PIN is spent, and another may be"
	}
	switch w.card {
	case cardEither:
		return "the card may have either PIN: the one that it had before, or the new one, which is in " + path + tries
	case cardHasNew:
		return "the card has the new Admin PIN, which is in " + path
	case cardRefusedBoth:
		left := "two tries of its Admin PIN are spent"
		if w.left >= 0 {
			left = fmt.Sprintf("it has tries of its Admin PIN left: %d", w.left)
		}
		return "the card refused the PIN of " + path + " and the one that was given, so it has neither and was not changed; " + left +
			", and finishing needs " + fmt.Sprint(daycard.FinishTries)
	}
	if s.s.Finishes != nil {
		return "this run did not change the card: it has the PIN of " + path + " or the one that it had before the stopped set-up" + tries
	}
	return "the card was not changed and has the Admin PIN that it had before"
}

// setupGoOn says how to go on after a stop: an open attempt is closed with ritueel close, and apply then finishes the set-up.
func (s *setupRun) setupGoOn(step string, w *setupProgress) string {
	name, path := jsonset.EscapeExact(s.plan.Name), jsonset.EscapeExact(s.path)
	const again = "run ritueel apply again"
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\", and then " + again
	switch {
	case w.overtaken && w.card == cardHasNew:
		return "another command changed the bundle while the card was changed: the card has the Admin PIN of " + path + ", so keep that file and its passphrase; " +
			"run ritueel check history and read what it says; then run ritueel status, close the attempt of this run if it is still open, and " + again
	case w.overtaken:
		late := ""
		if s.s.Finishes == nil {
			late = "; if it says that no record lists " + path + ", delete that file: no card has the PIN in it"
		}
		return "another command may have changed the bundle during this run: run ritueel check history and read what it says" + late +
			"; then run ritueel status, close the attempt of this run if it is still open, and " + again
	case w.misnamed:
		return "the bytes of " + path + " do not fit its name, so close cannot list it: delete that file, then " + closing +
			", which makes a new set-up; the card does not have the PIN of the file"
	case step == StepReadBack:
		// the card was not changed, so no card has the PIN of this file
		return "the card does not have the PIN of " + path + ", so you may delete that file before you close; " + closing +
			": without the file it makes a new set-up; with the file it finishes it, and if it does not open, raise admin_pin_generation in the card file"
	case w.spent != noTrySpent:
		closing += fmt.Sprintf(", which finishes this set-up with the same PIN if the card has %d tries of its Admin PIN: keep the passphrase of %s; "+
			"if fewer are left, %s", daycard.FinishTries, path, wayToTries)
	case s.s.Finishes != nil || w.file == written:
		closing += ", which finishes this set-up with the same PIN: keep the passphrase of " + path
	case w.file == writeTried:
		closing += ", which finishes this set-up if the file stands, and makes a new one if it does not"
	default:
		closing += ", which makes a new set-up"
	}
	switch {
	case w.record == written:
		return "the ceremony has its record: run ritueel check history and read what it says before this bundle is used; commit the bundle and back it up"
	case w.record == writeTried:
		return "if record.json stands, it closes the attempt, and ritueel check history says so; if not, " + closing
	case w.attempt == writeTried:
		return "if attempt.json stands, " + closing + "; if not, " + again
	case w.attempt == notWritten:
		return "no attempt was opened, so nothing needs closing; " + again
	}
	return closing
}
