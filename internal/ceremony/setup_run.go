package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the run of the set-up of a card up to the attempt: the preflight, the card, the confirmation, what the person is asked and the plan folder
// of a direct apply. No key directory, key store, trust set or root has a part in it. The order (docs/reference/cards.md, "Setting up the Admin PIN"):
//
//  1. the plan and, for a set-up that finishes one, the sealed file; then the state of the bundle;
//  2. the card is opened and held to the serial, the firmware and the tries, with reads only;
//  3. the plan is shown and confirmed;
//  4. the person is asked for the passphrases and the Admin PIN, and the card checks a first set-up's PIN;
//  5. the plan folder of a direct apply is written, and the state of the bundle is judged again.

// setupRun is one run of a set-up: what it reads, what it holds before the attempt and what it knows it wrote after it.
type setupRun struct {
	*run
	s     *files.CardSetup
	card  *daycard.Setup
	facts *personalstate.Facts

	// finishing is the sealed file of the stopped set-up, and writer the ceremony that wrote it.
	finishing []byte
	writer    string

	// path is the sealed file of the ceremony: the new one once its bytes are made, or the one that is finished.
	path string
	// passphrase opens the new sealed file. pin is the new Admin PIN, or that of the file that is finished. old is the current one, as current holds it.
	passphrase []byte
	pin, old   apdu.Secret
	current    daycard.CurrentPIN

	wroteSetup setupProgress
}

// release wipes every secret of the run and closes the card. It is safe on a run that holds only some of them.
func (s *setupRun) release() {
	clear(s.passphrase)
	s.pin.Wipe()
	s.old.Wipe()
	if s.card != nil {
		_ = s.card.Done()
	}
}

// runSetup is apply of the plan of a set-up. Every fault from the attempt on is a [*StoppedError], and so is one of a direct apply after its plan folder
// is written, unless it is a refusal of the state of the bundle.
func (r *run) runSetup() (*Done, error) {
	if r.ctx == nil {
		return nil, errors.New("ceremony: there is no context")
	}
	if r.in.Writer == nil || r.in.Writer.FS == nil {
		return nil, errors.New("ceremony: there is no bundle folder to run in")
	}
	if r.in.Saved && planCardSetups {
		if err := checkSetupStale(r.ctx, r.in.Writer.FS, r.in.Env, r.in.Plan); err != nil {
			return nil, err
		}
	}
	if !planCardSetups || isNilValue(r.in.Setup.Prompts) || isNilValue(r.in.OpenCard) {
		return nil, fmt.Errorf("%w: the set-up of a card is planned and cannot run yet; nothing was written", ErrNotBuilt)
	}
	s := &setupRun{run: r}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndSet()
}

// prepare is the run up to the attempt.
func (s *setupRun) prepare() error {
	if err := s.beginSetup(); err != nil {
		return err
	}
	if err := s.readFinished(); err != nil {
		return err
	}
	if err := s.judgeSetup(); err != nil {
		return err
	}
	if s.in.Saved {
		if err := checkVersion(s.in.Env, s.plan); err != nil {
			return err
		}
	}
	if err := checkClock(s.in.Env, s.plan); err != nil {
		return err
	}
	settings, err := s.setupCopies()
	if err != nil {
		return err
	}
	if err := s.openSetupCard(settings); err != nil {
		return err
	}
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of a set-up hold no accepted limit
	if err := s.confirm(); err != nil {
		return err
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.confirmed = timeText(now)
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.askAndCheck(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := checkClock(s.in.Env, s.plan); err != nil {
		return err
	}
	return s.writeSetupFolder()
}

// beginSetup judges the input that needs no file.
func (s *setupRun) beginSetup() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.in.Env.Out == nil || !consoleMade(s.in.Env.Out) {
		return errors.New("ceremony: there is no console, and a person must read the plan before it is confirmed")
	}
	s.console = s.in.Env.Out
	if s.in.Plan == nil || len(s.in.Plan.JSON) == 0 {
		return errors.New("ceremony: there is no plan to run")
	}
	own, err := ReadPlanOut(s.in.Plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	if own.SHA256 != s.in.Plan.SHA256 {
		return errors.New("ceremony: the digest of the plan is not the digest of its bytes, and nothing was written")
	}
	if !own.SetsUp() || own.Plan == nil {
		return ownf("the plan is not the plan of the set-up of a card; nothing was written")
	}
	s.plan, s.s = own, own.CardSetup
	return nil
}

// readFinished reads the file that the plan finishes, before the history is judged, so that a lost file is named as what it is.
func (s *setupRun) readFinished() error {
	f := s.s.Finishes
	if f == nil {
		return nil
	}
	data, err := s.readSealed(f.Path, f.SHA256)
	if err != nil {
		return err
	}
	s.finishing, s.path = data, f.Path
	return nil
}

// judgeSetup judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now ([ReasonPlanStale]) and the
// folder of a saved plan was not used. It keeps the facts of the history. It writes nothing. The preflight runs it, and the run runs it again just before
// the attempt.
func (s *setupRun) judgeSetup() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	st := insp.State
	if err := refuseWhileOpenPersonal(fsys, st); err != nil {
		return err
	}
	if err := checkSetupStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	facts, err := personalstate.ReadFacts(fsys, st)
	if err != nil {
		return factsError(err)
	}
	s.facts, s.recordsBefore = facts, st.Records
	if f := s.s.Finishes; f != nil {
		i := slices.IndexFunc(facts.SealedOf(s.s.Card, s.s.Serial).Candidates, func(c *personalstate.SealedCard) bool {
			return c.Path == f.Path && c.SHA256 == f.SHA256
		})
		if i < 0 {
			return refused(ReasonPlanStale, "no stopped set-up of this card left the file that the plan finishes")
		}
		s.writer = facts.SealedOf(s.s.Card, s.s.Serial).Candidates[i].Ceremony
	}
	return nil
}

// setupCopies takes the copies of the wanted files, holds them to the plan and returns the settings.
func (s *run) setupCopies() (*wanted.Settings, error) {
	folder, err := NewFolder(s.in.Writer, s.plan.Name)
	if err != nil {
		return nil, err
	}
	s.folder = folder
	if s.in.Saved {
		if s.copies, err = folder.Adopt(s.plan.JSON); err != nil {
			return nil, fmt.Errorf("the plan folder is not the folder that the plan describes, and nothing was written: %w", err)
		}
	} else {
		s.copies = slices.Clone(s.in.Wanted)
	}
	var first []byte
	for i, w := range s.plan.Wanted {
		at := slices.IndexFunc(s.copies, func(c wanted.File) bool { return c.Path == w.Path })
		if at < 0 || files.Digest(s.copies[at].Data) != w.SHA256 {
			return nil, fmt.Errorf("the plan lists %s and the copy of it is missing or has another digest, and nothing was written", jsonset.EscapeExact(w.Path))
		}
		if i == 0 {
			first = s.copies[at].Data
		}
	}
	settings, err := wanted.ParseSettings(s.plan.Wanted[0].Path, first)
	if err != nil {
		return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
	}
	return settings, nil
}

// floor is the number of tries of the Admin PIN that this run needs.
func (s *setupRun) floor() int {
	if s.s.Finishes != nil {
		return daycard.FinishTries
	}
	return daycard.MinTries
}

// openSetupCard opens the card of the plan and holds it to the serial, the firmware and the tries. It sends reads only, and no PIN.
func (s *setupRun) openSetupCard(settings *wanted.Settings) error {
	serial, err := openpgpapp.ParseSerial(s.s.Serial)
	if err != nil {
		return ownErr(err, "the serial number of the card of the plan is not one of a card; nothing was written")
	}
	var sess daycard.Session
	if err := guardCard(func() (e error) { sess, e = s.in.OpenCard(s.ctx, serial); return e }); err != nil {
		return cardError(err)
	}
	if isNilValue(sess) {
		return ownf("the card was not opened; nothing was written")
	}
	s.card = daycard.NewSetup(sess)
	var state daycard.SetupState
	if err := guardCard(func() (e error) { state, e = s.card.Check(serial); return e }); err != nil {
		return cardError(err)
	}
	if olderThan(state.Firmware, settings.Policy.MinFirmware) {
		return refused(ReasonFirmwareOld, "the firmware of the card is older than the policy of the bundle asks for")
	}
	if state.Tries.Admin < s.floor() {
		return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: fmt.Sprintf(
			"the card has %d of the tries of its Admin PIN left, and this run needs %d; no PIN was sent and nothing was written; %s; see docs/reference/cards.md, \"Setting up the Admin PIN\"",
			state.Tries.Admin, s.floor(), wayToTries)}
	}
	return nil
}

// guardPrompt calls fn and turns a panic of the caller's function into a fault in plain words.
func guardPrompt(fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = &adoptFault{msg: "the question to the person failed in an unexpected way (it panicked); nothing was written"}
		}
	}()
	return fn()
}

// newPassphrase asks for the passphrase of the new sealed file. One that the two entries or the rules refuse is asked for again, three times in all.
func (s *setupRun) newPassphrase() (err error) {
	s.passphrase, err = s.newSealedPassphrase(s.in.Setup.Prompts.NewPassphrase, "so nothing was written and no PIN was sent")
	return err
}

// newSealedPassphrase is [setupRun.newPassphrase] for any run that seals a file of a card. nothing ends the words of the refusal after three tries.
func (r *run) newSealedPassphrase(ask func(context.Context) ([]byte, error), nothing string) ([]byte, error) {
	return r.newPassphrase("the passphrase of the sealed file", "the sealed file", ask, nothing)
}

// newPassphrase is [run.newSealedPassphrase] for the file that file names; what names the passphrase itself.
func (r *run) newPassphrase(what, file string, ask func(context.Context) ([]byte, error), nothing string) ([]byte, error) {
	pass, said, err := tryNewPassphrase(r.ctx, ask, func(line string) { r.console.Err("%s", line) })
	switch {
	case said != "":
		return nil, ownf("%s; no passphrase was taken for %s, %s", said, file, nothing)
	case pass != nil:
		return pass, err
	}
	return nil, r.answered(what, err)
}

// tryNewPassphrase asks for a new passphrase, and again after entries that differ or that a rule refuses, three times
// in all; left says each such line with the tries that are left. It returns the passphrase, with the error of the
// context; or, after the last try, the words of its refusal in said; or the error that ends the asking.
func tryNewPassphrase(ctx context.Context, ask func(context.Context) ([]byte, error), left func(line string)) (pass []byte, said string, err error) {
	for i := 1; ; i++ {
		var pass []byte
		err := guardPrompt(func() (e error) { pass, e = ask(ctx); return e })
		if err == nil {
			err = software.CheckPassphrase(pass)
		}
		var said string
		switch {
		case err == nil:
			return pass, "", ctx.Err()
		case ctx.Err() == nil && classifyEntry(err) == entryMismatch:
			said = "the two entries are not the same"
		case ctx.Err() == nil && classifyEntry(err) == entryRule:
			said = "that passphrase is not accepted: " + ruleWords(err)
		default:
			clear(pass)
			return nil, "", err
		}
		clear(pass)
		if i >= maxPassphraseTries {
			return nil, said, nil
		}
		left(fmt.Sprintf("%s; %s left", said, plural(int64(maxPassphraseTries-i), "try", "tries")))
	}
}

// openSealed asks for the passphrase of a sealed file that exists and returns its Admin PIN ([run.openSealedPIN]).
func (s *setupRun) openSealed(path string, data []byte, check func(*software.CardSecrets) error) (apdu.Secret, error) {
	return s.openSealedPIN(path, data, check, sealedPassphraseSource{ask: s.in.Setup.Prompts.SealedPassphrase})
}

// openFinished opens the file that is finished. Its content is of this card and generation, and of the ceremony that wrote the file.
func (s *setupRun) openFinished() (err error) {
	ofCard := software.SecretsOfCard(s.s.Card, s.s.Serial, int(s.s.Generation))
	s.pin, err = s.openSealed(s.path, s.finishing, func(c *software.CardSecrets) error {
		if c.Ceremony != s.writer {
			return ownf("the file holds the secrets of another ceremony")
		}
		return ofCard(c)
	})
	return err
}

// askOld asks which Admin PIN the card has, or had before the stopped set-up, and takes it as current and old.
func (s *setupRun) askOld() error {
	const what = "the Admin PIN of the card"
	before := s.s.Finishes != nil
	answer := AdminPINTyped
	sealed := s.facts.SealedOf(s.s.Card, s.s.Serial).Current
	if sealed != nil {
		if err := guardPrompt(func() (e error) { answer, e = s.in.Setup.Prompts.WhichAdminPIN(s.ctx, before); return e }); err != nil {
			return s.answered(what, err)
		}
		if err := s.ctx.Err(); err != nil {
			return err
		}
	}
	switch answer {
	case AdminPINFactory:
		s.current = daycard.EmptyAnswer()
	case AdminPINSealed:
		if sealed == nil {
			return ownf("there is no sealed file of an earlier set-up; nothing was written")
		}
		data, err := s.readSealed(sealed.Path, sealed.SHA256)
		if err != nil {
			return err
		}
		if s.old, err = s.openSealed(sealed.Path, data, software.SecretsOfCard(s.s.Card, s.s.Serial, int(sealed.Generation))); err != nil {
			return err
		}
		s.current = daycard.KnownPIN(s.old)
	case AdminPINTyped:
		var pin apdu.Secret
		var empty bool
		if err := guardPrompt(func() (e error) { pin, empty, e = s.in.Setup.Prompts.CurrentAdminPIN(s.ctx, before); return e }); err != nil {
			pin.Wipe()
			return s.answered(what, err)
		}
		s.old = pin
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if empty {
			s.current = daycard.EmptyAnswer()
		} else {
			s.current = daycard.KnownPIN(pin)
		}
	default:
		return ownf("there is no answer which Admin PIN the card has; nothing was written")
	}
	return nil
}

// askAndCheck is what the person is asked. A set-up that finishes one opens its file, takes the old PIN and judges both without the card. Any other takes
// the passphrase of the new file and the current PIN, which the card checks now: a wrong one is found before anything is written.
func (s *setupRun) askAndCheck() error {
	if s.s.Finishes != nil {
		if err := s.openFinished(); err != nil {
			return err
		}
		if err := s.askOld(); err != nil {
			return err
		}
		if err := guardCard(func() error { return s.card.CheckFinish(s.pin, s.current) }); err != nil {
			return setupPINError(err)
		}
		return nil
	}
	if err := s.newPassphrase(); err != nil {
		return err
	}
	if err := s.askOld(); err != nil {
		return err
	}
	if err := guardCard(func() error { return s.card.CheckOld(s.current, s.floor()) }); err != nil {
		return setupPINError(err)
	}
	s.console.Err("the card took the current Admin PIN")
	return nil
}

// setupPINError is the error of the current Admin PIN before the attempt.
func setupPINError(err error) error {
	const nothing = "; nothing was sealed, no attempt was written and nothing was written"
	back := func(reason, msg string) error {
		return &BackendError{Reasons: []string{reason}, Msg: msg}
	}
	var wrong *daycard.WrongPINError
	switch {
	case errors.As(err, &wrong):
		left := "one try of it is spent"
		if wrong.Left >= 0 {
			left = fmt.Sprintf("tries of it left: %d", wrong.Left)
		}
		return back(ReasonWrongPIN, "the card refused the Admin PIN, and "+left+"; it was not sent again"+nothing)
	case errors.Is(err, daycard.ErrFactoryPIN):
		return back(ReasonPINDefault, "a typed 12345678 is refused: press Enter alone if the card has the factory PIN; no PIN was sent"+nothing)
	case errors.Is(err, openpgpapp.ErrPINLength):
		return ownErr(err, "an Admin PIN has 8 to 127 characters; no PIN was sent%s", nothing)
	case errors.Is(err, daycard.ErrSamePIN):
		return ownErr(err, "the current Admin PIN that was given is the PIN that the run would set; no PIN was sent%s", nothing)
	}
	return cardError(err)
}

// wroteOnlyThePlan ends a refusal of a direct apply after its plan folder was written.
func (s *run) wroteOnlyThePlan(msg string) string {
	return strings.TrimSuffix(msg, "; nothing was written") + "; this run wrote the plan folder history/" + jsonset.EscapeExact(s.plan.Name) +
		" before it found this, and wrote no attempt and did not change the card"
}

// writeSetupFolder writes the plan folder of a direct apply, and then judges the state of the bundle a second time.
func (s *setupRun) writeSetupFolder() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if !s.in.Saved {
		if err := s.folder.WritePlan(s.plan.JSON, s.copies); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("a plan was made in the same second, and the folder history/%s exists already; run apply again a second later; nothing was written: %w", jsonset.EscapeExact(s.plan.Name), err)
			}
			return s.stopSetup(StepWritePlan, err)
		}
	}
	err := s.judgeSetup()
	if err == nil || s.in.Saved {
		return err
	}
	var refusal *RefusedError
	if errors.As(err, &refusal) {
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: s.wroteOnlyThePlan(refusal.Msg)}
	}
	return s.stopSetup(StepAttempt, err)
}
