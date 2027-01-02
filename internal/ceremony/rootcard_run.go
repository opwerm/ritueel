package ceremony

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the run of the adoption of a root card up to the attempt: the preflight, which only reads, the confirmation and what the person is
// asked. rootcard_attempt.go is the run from the attempt on.

// RootCard is the card of an adoption, as *rootcard.Card opened for [rootcard.JobAdopt] is.
type RootCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	ChangePUK(ctx context.Context, current, next []byte) (rootcard.Outcome, error)
	ResumePUK(ctx context.Context, next, current []byte) (rootcard.Found, rootcard.Outcome, error)
	ProvePUK(ctx context.Context, puk []byte) (rootcard.PUKState, error)
	ChangeManagementKey(ctx context.Context, current, next []byte) (rootcard.Outcome, error)
	ProveManagementKey(ctx context.Context, key []byte) error
	FindManagementKey(ctx context.Context, next, current []byte) (rootcard.Found, error)
	Close() error
}

// ManagementSession is the management application of the card, as *mgmtapp.Session is.
type ManagementSession interface {
	Opened() mgmtapp.Info
	SwitchOTPOff() (mgmtapp.Outcome, error)
	Close() error
}

// RootCardPrompts is what the run of an adoption of a root card asks a person at a terminal. Each call asks once. The run wipes every secret
// that it gets, and after an error a call returns none. before is true when the run finishes a stopped adoption.
type RootCardPrompts interface {
	// NewPassphrase asks for the passphrase of the new sealed file, typed twice.
	NewPassphrase(ctx context.Context) ([]byte, error)
	// SealedPassphrase asks for the passphrase of the sealed file at the path. again is true after one that did not open it.
	SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// CurrentPUK asks for the PUK that the card has. An empty line, which is the factory value, is an empty slice.
	CurrentPUK(ctx context.Context, before bool) ([]byte, error)
	// CurrentManagementKey asks for the management key that the card has, as 48 hex digits. An empty line is the factory key.
	CurrentManagementKey(ctx context.Context, before bool) ([]byte, error)
}

// RootCardIn is what the run of an adoption of a root card takes from outside the bundle.
type RootCardIn struct {
	// Prompts is required.
	Prompts RootCardPrompts
	// Open opens the card for an adoption; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (RootCard, error)
	// Management opens the management application of the card. It is required.
	Management func(ctx context.Context, serial openpgpapp.Serial) (ManagementSession, error)
	// Wait waits while the card restarts; nil waits for the time.
	Wait func(ctx context.Context, d time.Duration) error
}

// The factory values of the PIV application.
var (
	factoryPUK           = []byte("12345678")
	factoryManagementKey = []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
)

// rootCardNothing ends the words of a refusal before the attempt. [refused] says itself that nothing was written.
const (
	rootCardNothing = "nothing was changed on the card and nothing was written"
	rootCardKept    = "the card was not changed"
)

// rootCardRun is one run of an adoption: what it reads, what it holds before the attempt and what it knows it did after it.
type rootCardRun struct {
	*run
	a      *files.CardAdoptionPlan
	serial openpgpapp.Serial
	serNum uint32
	card   RootCard
	state  rootcard.State

	// finishing is the sealed file of the stopped adoption, and sealedBy the ceremony that wrote it, as the history says.
	finishing []byte
	sealedBy  string
	path      string
	// passphrase opens the new sealed file. puk and key are the new secrets, or those of the file that is finished. oldPUK and oldKey are what the
	// card has, or had before the stopped run.
	passphrase       []byte
	puk, key         []byte
	oldPUK, oldKey   []byte
	wroteAdoption    rootCardProgress
	rootCardSettings *wanted.Settings
}

// release wipes every secret of the run and closes the card. It is safe on a run that holds only some of them.
func (s *rootCardRun) release() {
	for _, b := range [][]byte{s.passphrase, s.puk, s.key, s.oldPUK, s.oldKey} {
		clear(b)
	}
	s.closeCard()
}

func (s *rootCardRun) closeCard() {
	if s.card != nil {
		_ = guardCard(s.card.Close)
		s.card = nil
	}
}

// runRootCard is apply of the plan of an adoption of a root card. Every fault from the attempt on is a [*StoppedError].
func (r *run) runRootCard() (*Done, error) {
	in := r.in.RootCard
	if isNilValue(in.Prompts) || in.Management == nil {
		return nil, fmt.Errorf("%w: the run of the adoption of a root card; apply --plan-only makes its plan, and nothing was written", ErrNotBuilt)
	}
	s := &rootCardRun{run: r}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndAdopt()
}

// prepare is the run up to the attempt: everything that can refuse without a change, the confirmation and the questions.
func (s *rootCardRun) prepare() error {
	if err := s.beginRootCard(); err != nil {
		return err
	}
	if f := s.a.Finishes; f != nil {
		data, err := s.readSealed(f.Path, f.SHA256)
		if err != nil {
			return err
		}
		s.finishing, s.path = data, f.Path
	}
	if err := s.judgeRootCard(); err != nil {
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
	s.rootCardSettings = settings
	if err := s.checkCard(); err != nil {
		return err
	}
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of an adoption hold no accepted limit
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
	if err := s.ask(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := checkClock(s.in.Env, s.plan); err != nil {
		return err
	}
	return s.writeRootCardFolder()
}

// beginRootCard judges the input that needs no file.
func (s *rootCardRun) beginRootCard() error {
	switch {
	case s.ctx == nil:
		return errors.New("ceremony: there is no context")
	case s.ctx.Err() != nil:
		return s.ctx.Err()
	case s.in.Writer == nil || s.in.Writer.FS == nil:
		return errors.New("ceremony: there is no bundle folder to run in")
	case s.in.Env.Out == nil || !consoleMade(s.in.Env.Out):
		return errors.New("ceremony: there is no console, and a person must read the plan before it is confirmed")
	}
	s.console = s.in.Env.Out
	own, err := ReadPlanOut(s.in.Plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	if own.SHA256 != s.in.Plan.SHA256 || !own.AdoptsCard() || own.Plan == nil {
		return ownf("the plan is not the plan of the adoption of a root card, or its digest is not the digest of its bytes; nothing was written")
	}
	s.plan, s.a = own, own.CardAdoption
	if s.serial, err = openpgpapp.ParseSerial(s.a.Serial); err != nil {
		return ownErr(err, "the serial number of the card of the plan is not one of a card; nothing was written")
	}
	n, err := strconv.ParseUint(s.a.Serial, 10, 32)
	if err != nil {
		return ownErr(err, "the serial number of the card of the plan is not one of a card; nothing was written")
	}
	s.serNum = uint32(n)
	return nil
}

// judgeRootCard judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now and the folder of
// a saved plan was not used. It writes nothing. The preflight runs it, and the run runs it again just before the attempt.
func (s *rootCardRun) judgeRootCard() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	st := insp.State
	// a company's bundle adopts a card of its certificate root; a file that cannot be read is judged as before
	refuseOpen := refuseWhileOpenPersonal
	if settings, err := wanted.LoadSettings(fsys); err == nil && !settings.Personal {
		refuseOpen = refuseWhileOpenBundle
	}
	if err := refuseOpen(fsys, st); err != nil {
		return err
	}
	if err := checkRootCardStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	if f := s.a.Finishes; f != nil {
		sealed, err := personalstate.ReadRootCards(fsys, st)
		if err != nil {
			return factsError(err)
		}
		stopped := sealed[s.a.Serial].Stopped
		i := slices.IndexFunc(stopped, func(x *personalstate.SealedRootCard) bool { return x.File == *f })
		if i < 0 {
			return refused(ReasonPlanStale, "no stopped adoption of this card left the file that the plan finishes")
		}
		s.sealedBy = stopped[i].Ceremony
	}
	s.recordsBefore = st.Records
	return nil
}

// otpOn reports whether the one-time password application is enabled over a transport.
func otpOn(i mgmtapp.Info) bool {
	return i.USB.Enabled&mgmtapp.AppOTP != 0 || i.HasNFC && i.NFC.Enabled&mgmtapp.AppOTP != 0
}

// managementInfo opens the management application, reads what the card says and closes it again. Nothing is written.
func (s *rootCardRun) managementInfo(ctx context.Context) (mgmtapp.Info, error) {
	return managementInfoOf(ctx, s.in.RootCard.Management, s.serial)
}

// managementInfoOf reads what the management application of the card of the serial number says, through open, and closes it again.
func managementInfoOf(ctx context.Context, open func(context.Context, openpgpapp.Serial) (ManagementSession, error),
	serial openpgpapp.Serial) (info mgmtapp.Info, err error) {
	err = guardCard(func() error {
		sess, err := open(ctx, serial)
		if err != nil {
			return err
		}
		if isNilValue(sess) {
			return ownf("the card was not opened")
		}
		info = sess.Opened()
		return sess.Close()
	})
	return info, err
}

// defaultRootCard opens the card on the USB devices of the machine. A test binary reaches none: the driver refuses it.
func defaultRootCard(ctx context.Context, serial uint32, row int) (RootCard, error) {
	c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Job: rootcard.JobAdopt})
	if err != nil {
		return nil, err // not c: a nil *Card in a RootCard is not a nil RootCard
	}
	return c, nil
}

// BeforeRootCard gives the way to open a root card for an adoption, with look right before each opening. A nil open is the driver
// of the machine. An error of look keeps the card closed, and is returned as it is.
func BeforeRootCard(open func(ctx context.Context, serial uint32, row int) (RootCard, error), look func(ctx context.Context, serial uint32) error) func(ctx context.Context, serial uint32, row int) (RootCard, error) {
	if open == nil {
		open = defaultRootCard
	}
	return func(ctx context.Context, serial uint32, row int) (RootCard, error) {
		if err := look(ctx, serial); err != nil {
			return nil, err
		}
		return open(ctx, serial, row)
	}
}

// openRootError is the error of a card of an adoption that could not be opened or read.
func (s *rootCardRun) openRootError(err error) error {
	name := jsonset.EscapeExact(s.a.Card)
	switch {
	case errors.Is(err, rootcard.ErrNoCard), errors.Is(err, rootcard.ErrWrongCard):
		return refused(ReasonCardUnknown, "the root card %s, serial %s, was not found: plug it in and run apply again; %s",
			name, jsonset.EscapeExact(s.a.Serial), rootCardKept)
	case errors.Is(err, rootcard.ErrFirmware):
		return refused(ReasonFirmwareOld, "the firmware of the root card %s is older than %s; %s%s", name, files.RootCardFirmware, rootCardKept, anotherCard)
	case errors.Is(err, rootcard.ErrFactory):
		return &BackendError{Reasons: []string{ReasonPINDefault},
			Msg: "the root card " + name + " has the factory PIN: set your own PIN with ykman first; " + rootCardNothing}
	}
	return cardError(fmt.Errorf("the root card %s could not be opened; another program may hold it, such as scdaemon (gpgconf --kill scdaemon): %w", name, err))
}

// openCard opens the card of the plan for an adoption. It sends no secret.
func (s *rootCardRun) openCard() error {
	open := s.in.RootCard.Open
	if open == nil {
		open = defaultRootCard
	}
	if err := guardCard(func() (e error) { s.card, e = open(s.ctx, s.serNum, int(s.a.Row)); return e }); err != nil {
		s.card = nil
		return s.openRootError(err)
	}
	if isNilValue(s.card) {
		s.card = nil
		return ownf("the card was not opened; %s", rootCardNothing)
	}
	return nil
}

// checkCard is everything of the card that can refuse without a change. It reads only and sends no secret. The card stays open.
func (s *rootCardRun) checkCard() error {
	s.console.Err("this apply needs the root card %s, serial %s, plugged in; it stays in until the run says that it is done",
		jsonset.EscapeExact(s.a.Card), jsonset.EscapeExact(s.a.Serial))
	info, err := s.managementInfo(s.ctx)
	switch {
	case errors.Is(err, openpgpapp.ErrWrongSerial):
		return s.openRootError(rootcard.ErrWrongCard)
	case err != nil:
		return cardError(fmt.Errorf("the root card %s, serial %s, could not be read: plug it in and run apply again; it needs firmware %s or newer; %s: %w",
			jsonset.EscapeExact(s.a.Card), jsonset.EscapeExact(s.a.Serial), files.RootCardFirmware, rootCardKept, err))
	}
	if otpOn(info) && (info.Locked || info.ResetBlocked != 0) {
		return &BackendError{Msg: "the card does not let its one-time password application (OTP) be switched off, because it is locked or must be reset; " + rootCardNothing}
	}
	if err := s.openCard(); err != nil {
		return err
	}
	if err := guardCard(func() (e error) { s.state, e = s.card.Look(s.ctx); return e }); err != nil {
		return s.openRootError(err)
	}
	st := s.state
	var v openpgpapp.Firmware
	if _, err := fmt.Sscanf(st.Firmware, "%d.%d.%d", &v.Major, &v.Minor, &v.Patch); err != nil || olderThan(v, s.rootCardSettings.Policy.MinFirmware) {
		return refused(ReasonFirmwareOld, "the firmware of the root card is older than the policy of the bundle asks for; %s", rootCardKept)
	}
	if st.PUK.TriesLeft < files.RootCardPUKTries {
		return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: s.pukTriesLow(st.PUK.TriesLeft)}
	}
	// A card that is taken holds nothing, in any of its 24 slots. A run that finishes a stopped adoption asks only for the
	// slots of its row: the card can have the new PUK or management key already, and must not be left half done.
	if s.a.Finishes == nil {
		if err := RootCardEmpty(st); err != nil {
			return refuseNotEmpty(jsonset.EscapeExact(s.a.Card), err)
		}
	}
	for _, name := range s.a.Needs.EmptySlots {
		i := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == name })
		if i < 0 || st.Slots[i].Key != rootcard.No || st.Slots[i].Certificate != rootcard.NoCertificate {
			return refused(ReasonSlotOccupied, "slot %s of the root card is not empty, or the card does not say that it is; %s",
				jsonset.EscapeExact(name), rootCardKept)
		}
	}
	return nil
}

// pukTriesLow is the refusal of a card with fewer than three tries of its PUK, of which left are left. A run that finishes a stopped adoption does not
// say which PUK the card has: it may be the new one or the one of before.
func (s *rootCardRun) pukTriesLow(left int) string {
	start := fmt.Sprintf("the root card does not have %d tries of its PUK left, so ritueel sends none; ", files.RootCardPUKTries)
	if s.a.Finishes == nil && left <= 0 {
		return start + "the card does not say that a try is left: send no PUK to it; " + rootCardNothing
	}
	if s.a.Finishes == nil {
		return start + "the card still has the PUK that it had: use it once with the maker's tool (ykman), for example to set the same or another PUK, " +
			"which gives the tries back; then run apply again and type the PUK that the card has then; " + rootCardNothing
	}
	path := jsonset.EscapeExact(s.path)
	start += "after a stopped adoption the card may have the new PUK, which " + path + " holds, or the one that it had before, and ritueel does not know which; "
	switch {
	case left >= 2:
		return start + "with the maker's tool, change the PUK to itself (ykman --device " + jsonset.EscapeExact(s.a.Serial) +
			" piv access change-puk), which gives the tries back: first with the PUK " +
			"of before; if the card refuses that, one try is left, and a wrong PUK then blocks the PUK for good: send one more only if you are " +
			"certain that the card has it; `age -d " + path + "` shows the new one, the value of puk, after its passphrase: it shows the new PUK and " +
			"management key on your screen, so do not send them to a file or a log; then run apply again; " + rootCardNothing
	case left == 1:
		return start + "only one try is left, and a wrong PUK blocks the PUK for good: send one, with ykman --device " +
			jsonset.EscapeExact(s.a.Serial) + " piv access change-puk, only if you are " +
			"certain that the card has it; `age -d " + path + "` shows the new one; " + rootCardNothing
	}
	return start + "the card does not say that a try is left: send no PUK to it, and keep " + path + " and its passphrase; " + rootCardNothing
}

// ask is the questions of the run: the passphrase of the sealed file, then the PUK and the management key of the card. No value goes to the card
// here.
func (s *rootCardRun) ask() error {
	before := s.a.Finishes != nil
	if before {
		if err := s.openFinished(); err != nil {
			return err
		}
	} else {
		pass, err := s.newSealedPassphrase(s.in.RootCard.Prompts.NewPassphrase, "so nothing was written and nothing was sent to the card")
		if err != nil {
			return err
		}
		s.passphrase = pass
		// drawn before the questions, so that a typed value can be held to them; a source of randomness that fails leaves no attempt
		if err := s.draw(); err != nil {
			return err
		}
	}
	var err error
	if s.oldPUK, err = s.askPresent("PUK", before, s.in.RootCard.Prompts.CurrentPUK, factoryPUK, s.state.PUK.Factory, s.puk, parsePUK); err != nil {
		return err
	}
	s.oldKey, err = s.askPresent("management key", before, s.in.RootCard.Prompts.CurrentManagementKey, factoryManagementKey,
		s.state.ManagementKeyFactory, s.key, parseManagementKey)
	return err
}

// parsePUK reads a typed PUK: 6 to 8 printable ASCII characters. It returns a copy.
func parsePUK(typed []byte) ([]byte, string) {
	if len(typed) < 6 || len(typed) > 8 || slices.ContainsFunc(typed, func(b byte) bool { return b < 0x20 || b > 0x7E }) {
		return nil, "a PUK has 6 to 8 characters"
	}
	return slices.Clone(typed), ""
}

// parseManagementKey reads a typed management key: 48 hex digits.
func parseManagementKey(typed []byte) ([]byte, string) {
	key := make([]byte, software.ManagementKeyLength)
	if len(typed) != hex.EncodedLen(len(key)) {
		return nil, "a management key is typed as 48 hex digits"
	}
	if _, err := hex.Decode(key, typed); err != nil {
		clear(key)
		return nil, "a management key is typed as 48 hex digits"
	}
	return key, ""
}

// askPresent asks what the card has of one secret, and returns it, the factory value for an empty line. A value of the wrong form is asked for
// again, three times in all. A value that cannot be right by what the card says of itself, or that equals the new one, is refused: nothing was sent.
// next is the new secret: drawn just before for a new adoption, or read from the file that is finished.
func (s *rootCardRun) askPresent(name string, before bool, ask func(context.Context, bool) ([]byte, error), factory []byte,
	isFactory rootcard.Answer, next []byte, parse func([]byte) ([]byte, string)) ([]byte, error) {
	what := "the " + name + " of the card"
	for i := 1; ; i++ {
		var typed []byte
		if err := guardPrompt(func() (e error) { typed, e = ask(s.ctx, before); return e }); err != nil {
			clear(typed)
			return nil, s.answered(what, err)
		}
		if err := s.ctx.Err(); err != nil {
			clear(typed)
			return nil, err
		}
		var value []byte
		said := ""
		if len(typed) == 0 {
			value = slices.Clone(factory)
		} else {
			value, said = parse(typed)
		}
		clear(typed)
		if said == "" {
			isDefault := subtle.ConstantTimeCompare(value, factory) == 1
			switch {
			case next != nil && subtle.ConstantTimeCompare(value, next) == 1:
				said = "that is the new value, which the sealed file holds"
			case isFactory == rootcard.Yes && !isDefault:
				said = "the card says that it has the factory value: press Enter alone"
			case !before && isFactory == rootcard.No && isDefault:
				said = "the card says that it does not have the factory value: type the one that it has"
			default:
				return value, nil
			}
			clear(value)
			return nil, ownf("the %s was not taken: %s; it was not sent; %s", name, said, rootCardNothing)
		}
		if i >= maxPassphraseTries {
			return nil, ownf("the %s was not taken: %s; it was not sent; %s", name, said, rootCardNothing)
		}
		s.console.Err("%s; nothing was sent to the card; %s left", said, plural(int64(maxPassphraseTries-i), "try", "tries"))
	}
}

// openFinished opens the file that is finished, with its own passphrase, and takes its secrets as the new ones.
func (s *rootCardRun) openFinished() error {
	name := jsonset.EscapeExact(s.path)
	check := software.SecretsOfCard(s.a.Card, s.a.Serial, int(s.a.Generation))
	from := sealedPassphraseSource{ask: s.in.RootCard.Prompts.SealedPassphrase}
	return s.askSealed(s.path, from, func(pass []byte) (bool, error) {
		content, err := software.OpenPIVCardSecrets(pass, s.finishing, check)
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case err != nil:
			return false, refused(ReasonSealedWrong, "the file %s does not open as the sealed file of this root card, of this generation", name)
		}
		defer content.Wipe()
		if content.Ceremony != s.sealedBy {
			return false, refused(ReasonSealedWrong, "the file %s is of another ceremony than the stopped one that the history names, so it is not finished with it; look for the right file in a "+
				"copy of the bundle, or write a higher admin_pin_generation in want/cards/%s.yaml to give the file up: you then need the PUK and the management "+
				"key that the card has now", name, jsonset.EscapeExact(s.a.Card))
		}
		return false, s.take(content)
	})
}

// take copies the secrets of a content into the run.
func (s *rootCardRun) take(content *software.CardSecrets) error {
	puk, ok := content.Secret(software.ApplicationPIV, software.SecretPUK)
	key, err := content.ManagementKey()
	if !ok || err != nil {
		clear(key)
		return refused(ReasonSealedWrong, "the sealed file holds no PUK and management key")
	}
	s.puk, s.key = slices.Clone(puk), key
	return nil
}

// writeRootCardFolder writes the plan folder of a direct apply, and then judges the state of the bundle a second time.
func (s *rootCardRun) writeRootCardFolder() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if !s.in.Saved {
		if err := s.folder.WritePlan(s.plan.JSON, s.copies); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("a plan was made in the same second, and the folder history/%s exists already; run apply again a second later; nothing was written: %w", jsonset.EscapeExact(s.plan.Name), err)
			}
			return s.stopRootCard(StepWritePlan, err)
		}
	}
	err := s.judgeRootCard()
	if err == nil || s.in.Saved {
		return err
	}
	var refusal *RefusedError
	if errors.As(err, &refusal) {
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: s.wroteOnlyThePlan(refusal.Msg)}
	}
	return s.stopRootCard(StepAttempt, err)
}
