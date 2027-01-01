package ceremony

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
)

// This file is the run of an adoption of a root card from its attempt to the card: the attempt and the two empty journals, the new sealed file,
// which is written, read back and opened BEFORE the card is changed, the PUK, the management key, its check with a touch and the switch of OTP. A
// line of the console says each step before and after it. Nothing is retried. A file under sealed/ is never replaced or removed.

// The steps of an adoption of a root card, beside those of every run.
const (
	StepSetPUK             = "set-puk"
	StepSetManagementKey   = "set-management-key"
	StepProveManagementKey = "check-management-key"
	StepOTPOff             = "otp-off"
)

// The wait for a card that restarts after OTP was switched off.
const (
	restartTries = 10
	restartWait  = time.Second
)

// secretState is what a run knows of one secret of the card.
type secretState uint8

const (
	// secretKept: this run did not change it.
	secretKept secretState = iota
	// secretEither: the card may have the one of before or the new one.
	secretEither
	// secretNew: the card has the new one.
	secretNew
	// secretNeither: the card refused the new one and the one that was given.
	secretNeither
)

// otpState is what a run knows of the one-time password application.
type otpState uint8

const (
	otpKept otpState = iota
	otpEither
	otpOff
)

// rootCardProgress is what the run of an adoption knows it wrote and did, for the words of a stop.
type rootCardProgress struct {
	attempt, file int // notWritten, writeTried or written
	transcript    bool
	record        int
	puk, key      secretState
	otp           otpState
	trySpent      bool // a try of the PUK may be spent
	ownPUK        bool // the card refused the new PUK and says that it does not have the factory one
	misnamed      bool
	overtaken     bool
}

// attemptAndAdopt is the run from the attempt on.
func (s *rootCardRun) attemptAndAdopt() (*Done, error) {
	w := &s.wroteAdoption
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stopRootCard(StepAttempt, err)
	}
	if err := s.ctx.Err(); err != nil {
		return nil, s.stopRootCard(StepAttempt, err)
	}
	s.started = timeText(now)
	if _, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started}); err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and did not change the card; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			}
		}
		w.attempt = writeTried
		return nil, s.stopRootCard(StepAttempt, err)
	}
	w.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		w.overtaken = errors.Is(err, errBundleChanged)
		return nil, s.stopRootCard(StepLookAgain, err)
	}
	var step string
	if s.a.Finishes == nil {
		if step, err = s.sealRootCard(); err == nil {
			step, err = s.setRootCard()
		}
	} else {
		w.puk, w.key = secretEither, secretEither // the stopped run may have changed them
		step, err = s.finishRootCard()
	}
	if err != nil {
		return nil, s.stopRootCard(step, err)
	}
	s.closeCard()
	if err := s.switchOTPOff(); err != nil {
		return nil, s.stopRootCard(StepOTPOff, err)
	}
	return s.recordRootCard()
}

// draw makes the new secrets of a first adoption.
func (s *rootCardRun) draw() error {
	puk, err := software.GeneratePUK(s.in.Env.Rand)
	if err != nil {
		return err
	}
	s.puk = puk
	text, err := software.GenerateManagementKey(s.in.Env.Rand)
	if err != nil {
		return err
	}
	defer clear(text)
	s.key = make([]byte, software.ManagementKeyLength)
	_, err = hex.Decode(s.key, text)
	return err
}

// secretsContent is the content of the new sealed file. The caller wipes it.
func (s *rootCardRun) secretsContent() *software.CardSecrets {
	key := make([]byte, hex.EncodedLen(len(s.key)))
	hex.Encode(key, s.key)
	return &software.CardSecrets{
		Card:       s.a.Card,
		Serial:     s.a.Serial,
		Generation: int(s.a.Generation),
		Ceremony:   s.plan.Name,
		Secrets: []software.CardSecret{
			software.NewCardSecret(software.ApplicationPIV, software.SecretPUK, append([]byte(nil), s.puk...)),
			software.NewCardSecret(software.ApplicationPIV, software.SecretManagementKey, key),
		},
	}
}

// sealRootCard seals the new secrets, writes the file under its name, reads it back from the disk, opens it with the passphrase and compares what
// it holds with what was sealed. It returns the step that failed.
func (s *rootCardRun) sealRootCard() (step string, err error) {
	s.tell.begin(LineSealCardSecrets, s.a.Card)
	if err := s.ctx.Err(); err != nil {
		return StepSeal, err
	}
	content := s.secretsContent()
	defer content.Wipe()
	var w sealedWrite
	step, err = s.sealCardFile(s.passphrase, content, &w)
	if w.path != "" {
		s.path, s.wroteAdoption.file, s.wroteAdoption.misnamed = w.path, w.file, w.misnamed
	}
	if err != nil {
		return step, err
	}
	clear(s.passphrase)
	s.console.Err("the new PUK and management key are sealed in %s; the file was read back and opened", jsonset.EscapeExact(w.path))
	s.tell.done()
	return "", nil
}

// sealedWrite is what a run knows of one sealed file that it writes.
type sealedWrite struct {
	path, digest string // empty until the file is written under its name
	file         int    // notWritten, writeTried or written
	misnamed     bool   // the disk holds other bytes than what was sealed
}

// sealCardFile seals the content of a root card under pass, writes it under its name, never over a file, reads it back, opens it and compares it.
// w is told what is known of the file as it goes. It returns the step that failed.
func (r *run) sealCardFile(pass []byte, content *software.CardSecrets, w *sealedWrite) (step string, err error) {
	if err := r.ctx.Err(); err != nil {
		return StepSeal, err
	}
	data, err := software.SealCardSecrets(pass, content)
	if err != nil {
		return StepSeal, err
	}
	path, err := software.CardSecretsPath(content.Card, data)
	if err != nil {
		return StepSeal, err
	}
	for _, dir := range []string{"sealed", files.SealedCardsDir} {
		if err := r.ensureDir(dir); err != nil {
			return StepSeal, err
		}
	}
	w.path, w.digest, w.file = path, files.Digest(data), writeTried
	if err := r.in.Writer.WriteFile(path, data, sealedFileMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			w.file = notWritten
			return StepSeal, ownErr(err, "a file of the name %s stands already, and it was not changed", jsonset.EscapeExact(path))
		}
		return StepSeal, err
	}
	w.file = written
	back, err := fsx.ReadFile(r.in.Writer.FS, path)
	if err != nil {
		return StepReadBack, err
	}
	if files.Digest(back) != w.digest {
		w.misnamed = true
		return StepReadBack, ownf("the file on the disk is not the file that was sealed")
	}
	opened, err := software.OpenPIVCardSecrets(pass, back, software.SecretsOfCard(content.Card, content.Serial, content.Generation))
	if err != nil {
		return StepReadBack, err
	}
	defer opened.Wipe()
	if !software.SameCardSecrets(content, opened) {
		return StepReadBack, ownf("the file holds other content than what was sealed")
	}
	return "", nil
}

// beforeTheCard is the last look before the card is changed: the run was not cancelled, the console still takes lines, and no other command
// settled the attempt or moved the history meanwhile.
func (s *rootCardRun) beforeTheCard() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.lookAgainSetup(); err != nil {
		s.wroteAdoption.overtaken = errors.Is(err, errBundleChanged)
		return err
	}
	return nil
}

// cardStep says before, does do, which is one call of the card, and returns what it made of the secret. A panic leaves it unknown.
func (s *rootCardRun) cardStep(state *secretState, before string, do func() (rootcard.Outcome, error)) error {
	s.console.Err("%s", before)
	if err := s.checkConsole(); err != nil {
		return err
	}
	was := *state
	*state = secretEither
	var out rootcard.Outcome
	err := guardCard(func() (e error) { out, e = do(); return e })
	var panicked *adoptFault
	var refusal *rootcard.Error
	if errors.As(err, &refusal) && refusal.TryMayBeSpent {
		s.wroteAdoption.trySpent = true
	}
	switch {
	case errors.As(err, &panicked):
	case out == rootcard.Changed:
		*state = secretNew
	case out == rootcard.Unchanged:
		*state = was
	}
	return err
}

// proveKey checks the new management key on the card, with a touch.
func (s *rootCardRun) proveKey() error {
	s.tell.begin(LineCheckManagementKey, s.a.Card)
	s.console.Err("next: touch the card now, when it blinks, to check the new management key")
	if err := s.checkConsole(); err != nil {
		return err
	}
	s.tell.waits()
	if err := guardCard(func() error { return s.card.ProveManagementKey(s.ctx, s.key) }); err != nil {
		return err
	}
	s.tell.touched()
	s.console.Err("done: the card proved the new management key")
	s.tell.done()
	return nil
}

// changeKey changes the management key from current to the new one and checks it.
func (s *rootCardRun) changeKey(current []byte) (string, error) {
	w := &s.wroteAdoption
	s.tell.begin(LineSetManagementKey, s.a.Card)
	err := s.cardStep(&w.key, "next: the card gets the new management key, which needs a touch for each later use; if it blinks now, touch it",
		func() (rootcard.Outcome, error) {
			s.tell.mayWait()
			return s.card.ChangeManagementKey(s.ctx, current, s.key)
		})
	if err != nil {
		return StepSetManagementKey, err
	}
	s.tell.touched()
	s.console.Err("done: the card took the new management key")
	s.tell.done()
	if err := s.proveKey(); err != nil {
		return StepProveManagementKey, err
	}
	return "", nil
}

// setRootCard is the change of the card in a first adoption: the PUK, then the management key.
func (s *rootCardRun) setRootCard() (string, error) {
	s.tell.begin(LineSetPUK, s.a.Card)
	if err := s.beforeTheCard(); err != nil {
		return StepSetPUK, err
	}
	w := &s.wroteAdoption
	err := s.cardStep(&w.puk, "next: the card gets the new PUK", func() (rootcard.Outcome, error) {
		return s.card.ChangePUK(s.ctx, s.oldPUK, s.puk)
	})
	if err != nil {
		return StepSetPUK, err
	}
	s.console.Err("done: the card has the new PUK")
	s.tell.done()
	return s.changeKey(s.oldKey)
}

// finishRootCard ends the stopped adoption on the card: the new PUK before the old one, then the new management key before the old one, once each.
func (s *rootCardRun) finishRootCard() (string, error) {
	s.tell.begin(LineSetPUK, s.a.Card)
	// The card is opened anew: an open card sends no value twice.
	s.closeCard()
	if err := s.openCard(); err != nil {
		return StepSetPUK, err
	}
	if err := s.beforeTheCard(); err != nil {
		return StepSetPUK, err
	}
	w := &s.wroteAdoption
	// A card that says that its PUK is not the factory one has the new PUK or one of its own. The factory value is not sent to it.
	proofOnly := s.state.PUK.Factory == rootcard.No && subtle.ConstantTimeCompare(s.oldPUK, factoryPUK) == 1
	before := "next: the card is asked whether it has the new PUK; if it has the old one, it gets the new one"
	if proofOnly {
		before = "next: the card is asked whether it has the new PUK; the factory PUK is not sent, because the card says that it does not have it"
	}
	s.console.Err("%s", before)
	if err := s.checkConsole(); err != nil {
		return StepSetPUK, err
	}
	var found rootcard.Found
	var out rootcard.Outcome
	err := guardCard(func() (e error) {
		if !proofOnly {
			found, out, e = s.card.ResumePUK(s.ctx, s.puk, s.oldPUK)
			return e
		}
		// a proof changes nothing
		out = rootcard.Unchanged
		var proof rootcard.PUKState
		switch proof, e = s.card.ProvePUK(s.ctx, s.puk); proof {
		case rootcard.PUKProven:
			found = rootcard.FoundNew
		case rootcard.PUKRefused:
			w.ownPUK = true
		}
		return e
	})
	var refusal *rootcard.Error
	if errors.As(err, &refusal) && refusal.TryMayBeSpent {
		w.trySpent = true
	}
	switch {
	case err == nil && found == rootcard.FoundNew:
		w.puk = secretNew
		s.console.Err("done: the card had the new PUK already")
	case err == nil && found == rootcard.FoundCurrent:
		w.puk = secretNew
		s.console.Err("done: the card had the old PUK, and has the new one now")
	case w.ownPUK:
		w.puk = secretKept
		return StepSetPUK, err
	case found == rootcard.FoundNeither:
		w.puk = secretNeither
		return StepSetPUK, err
	case err != nil:
		if out == rootcard.Unchanged {
			w.puk = secretEither
		}
		return StepSetPUK, err
	default:
		return StepSetPUK, ownf("the card did not say which PUK it has")
	}
	s.tell.done()
	s.tell.begin(LineSetManagementKey, s.a.Card)
	s.console.Err("next: the card is asked which management key it has; touch it when it blinks")
	if err := s.checkConsole(); err != nil {
		return StepSetManagementKey, err
	}
	s.tell.mayWait()
	if err := guardCard(func() (e error) { found, e = s.card.FindManagementKey(s.ctx, s.key, s.oldKey); return e }); err != nil {
		if errors.Is(err, rootcard.ErrNeither) {
			w.key = secretNeither
		}
		return StepSetManagementKey, err
	}
	s.tell.touched()
	switch found {
	case rootcard.FoundNew:
		w.key = secretNew
		s.console.Err("done: the card had the new management key already, and proved it")
		s.tell.done()
		// the search proved the new key, so its check asks for no touch of its own
		s.tell.begin(LineCheckManagementKey, s.a.Card)
		s.tell.done()
		return "", nil
	case rootcard.FoundFactory:
		return s.changeKey(factoryManagementKey)
	case rootcard.FoundCurrent:
		// The search sent the new key, and an open card sends no value twice: the check after the change needs a card that is opened anew.
		s.closeCard()
		if err := s.openCard(); err != nil {
			w.key = secretKept // the search just found it
			return StepSetManagementKey, ownErr(err, "the card could not be opened again to change the management key")
		}
		return s.changeKey(s.oldKey)
	}
	return StepSetManagementKey, ownf("the card did not say which management key it has")
}

// switchOTPOff switches the one-time password application off and reads the card again. A card that has it off already is left as it is.
func (s *rootCardRun) switchOTPOff() error {
	w := &s.wroteAdoption
	s.tell.begin(LineOTPOff, s.a.Card)
	if err := s.ctx.Err(); err != nil {
		return err
	}
	var before mgmtapp.Info
	var outcome mgmtapp.Outcome
	switched := false
	err := guardCard(func() error {
		sess, err := s.in.RootCard.Management(s.ctx, s.serial)
		if err != nil {
			return err
		}
		if isNilValue(sess) {
			return ownf("the card was not opened")
		}
		defer func() { _ = sess.Close() }()
		if before = sess.Opened(); !otpOn(before) {
			return nil
		}
		s.console.Err("next: the one-time password application (OTP) is switched off; the card restarts")
		if err := s.checkConsole(); err != nil {
			return err
		}
		switched, w.otp = true, otpEither
		outcome, err = sess.SwitchOTPOff()
		if outcome == mgmtapp.Unchanged {
			w.otp = otpKept
		}
		if err == nil && outcome == mgmtapp.Unchanged {
			err = ownf("the card did not take the switch of OTP")
		}
		return err
	})
	switch {
	case err != nil:
		return err
	case !switched:
		w.otp = otpOff
		s.console.Err("done: OTP is off already")
		s.tell.done()
		return nil
	}
	after, err := s.readRestarted()
	if err != nil {
		return ownErr(err, "the card could not be read after the switch of OTP, so it is not known whether OTP is off")
	}
	if err := mgmtapp.CheckOTPOff(before, after); err != nil {
		return ownErr(err, "the card does not show OTP off and every other application as before")
	}
	w.otp = otpOff
	s.console.Err("done: OTP is off, and every other application is as before")
	s.tell.done()
	return nil
}

// readRestarted reads the card that restarts: it is looked for a few times, a moment apart. Only reads are sent.
func (s *rootCardRun) readRestarted() (info mgmtapp.Info, err error) {
	wait := s.in.RootCard.Wait
	if wait == nil {
		wait = func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		}
	}
	for range restartTries {
		if err := wait(s.ctx, restartWait); err != nil {
			return info, err
		}
		if info, err = s.managementInfo(s.ctx); err == nil {
			return info, nil
		}
	}
	return info, err
}

// stopRootCard is the stop of a step of an adoption: the step and what failed, what stands in the bundle, what the card may have, and how to go on.
func (s *rootCardRun) stopRootCard(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	w := &s.wroteAdoption
	s.probeRootCard(w)
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s: %s; %s; %s; %s; nothing was retried, and ritueel deleted nothing",
		jsonset.EscapeExact(s.plan.Name), step, causeText(err), s.rootCardStands(w), s.cardHas(w), s.rootCardGoOn(step, w, err))
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: w.attempt != notWritten && w.record != written, Msg: jsonset.Escape(msg), err: err}
}

// probeRootCard looks at the disk for what a failed write leaves open.
func (s *rootCardRun) probeRootCard(w *rootCardProgress) {
	look := func(state *int, path string) {
		if *state != writeTried {
			return
		}
		switch _, err := fsx.ReadFile(s.in.Writer.FS, path); {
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

// rootCardStands says what stands in the bundle after a stop.
func (s *rootCardRun) rootCardStands(w *rootCardProgress) string {
	name, path := "history/"+jsonset.EscapeExact(s.plan.Name), jsonset.EscapeExact(s.path)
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
	case s.a.Finishes != nil:
		words = append(words, "the sealed file "+path+" of the stopped adoption stands, and this run wrote no sealed file")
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

// cardHas says what the card may have after a stop.
func (s *rootCardRun) cardHas(w *rootCardProgress) string {
	if s.a.Finishes == nil && w.puk == secretKept && w.key == secretKept {
		return "the card was not changed: it has the PUK and the management key that it had before" + triesWords(w)
	}
	one := func(state secretState, name string) string {
		switch state {
		case secretKept:
			return "the card has the " + name + " that it had before"
		case secretNew:
			return "the card has the new " + name
		case secretNeither:
			return "the card refused both the new " + name + " and the one that was given"
		}
		return "it is not known whether the card has the new " + name + " or the one that it had before"
	}
	otp := "OTP was not switched"
	switch w.otp {
	case otpEither:
		otp = "it is not known whether OTP is off"
	case otpOff:
		otp = "OTP is off"
	}
	if w.ownPUK {
		return "the card has neither the new PUK nor the factory one, so it has another PUK, " +
			one(w.key, "management key") + ", " + otp + "; one try of its PUK was spent"
	}
	return one(w.puk, "PUK") + ", " + one(w.key, "management key") + ", " + otp + triesWords(w)
}

func triesWords(w *rootCardProgress) string {
	if w.trySpent {
		return "; a try of its PUK may be spent"
	}
	return ""
}

// rootCardGoOn says how to go on after a stop.
func (s *rootCardRun) rootCardGoOn(step string, w *rootCardProgress, err error) string {
	name, path := jsonset.EscapeExact(s.plan.Name), jsonset.EscapeExact(s.path)
	const again = "run ritueel apply again"
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\", and then " + again
	switch {
	case w.record == written:
		return "the ceremony has its record: run ritueel check history and read what it says; " + keepBundleWords
	case w.record == writeTried:
		return "if record.json stands, it closes the attempt, and ritueel check history says so; if not, " + closing
	case w.attempt == writeTried:
		return "if attempt.json stands, " + closing + "; if not, " + again
	case w.attempt == notWritten:
		return "no attempt was opened, so nothing needs closing; " + again
	case w.overtaken:
		keep := "keep the sealed file and its passphrase, "
		if s.a.Finishes == nil && w.file == notWritten {
			keep = ""
		}
		return "another command may have changed the bundle during this run: " + keep + "run ritueel check history and ritueel status, close the " +
			"attempt of this run if it is still open, and " + again
	case w.misnamed:
		return "the bytes of " + path + " do not fit its name, so close cannot list it: delete that file, then " + closing +
			"; the card does not have the secrets of the file"
	case step == StepReadBack:
		return "the card does not have the secrets of " + path + ", so you may delete that file before you close; then " + closing
	case w.puk == secretNeither:
		return "send nothing more to this card, because a wrong PUK may block the PUK for good, and keep " + path + " and its passphrase; ritueel never resets a card; if you know what the card " +
			"has, use the right PUK once with the maker's tool (ykman), which gives the tries back, then " + closing
	}
	finish := closing + ", which finishes this adoption with the same secrets: keep " + path + " and its passphrase"
	if w.file == writeTried {
		finish = closing + ", which finishes this adoption if the file stands, and makes new secrets if it does not"
	}
	if s.a.Finishes == nil && w.file == notWritten {
		return closing + ", which makes a new adoption"
	}
	switch {
	case w.key == secretNeither || step == StepSetManagementKey && errors.Is(err, rootcard.ErrWrongKey):
		return "leave the PUK of the card as it is; check the management key that you typed, which is the one that the card had before this adoption; " +
			"then " + finish + "; a management key has no count of tries, so you may run this as often as you need"
	case w.puk == secretEither:
		return "send no PUK to this card with another tool: ritueel does not know which PUK it has, and a wrong one costs a try; " + finish +
			"; that run asks for the PUK that the card had before the stopped adoption, and tries the new one first; if it says that the card has " +
			"too few tries left, do what it says"
	case w.ownPUK:
		return "with the maker's tool, change the PUK that the card has to itself (ykman --device " + jsonset.EscapeExact(s.a.Serial) +
			" piv access change-puk), which gives the tries back; if the " +
			"card refuses it, stop: one try is left, and a wrong PUK then blocks the PUK for good: send one more only if you are certain that the " +
			"card has it; then " + finish + ", and type that PUK, not Enter"
	case w.puk == secretKept && w.trySpent:
		return "the card still has the PUK that it had: use it once with the maker's tool (ykman), for example to set the same or another PUK, which " +
			"gives the tries back; then " + finish + ", and type the PUK that the card has then"
	}
	return finish
}
