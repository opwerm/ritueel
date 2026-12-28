package ceremony

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the run of the load of an encryption key up to the attempt: the preflight, the files, the card, the confirmation and the passphrases.
// No key directory, key store or main key has a part in it. The order:
//
//  1. the plan is made again from the bundle and must be the same, byte for byte;
//  2. the backup and the sealed file of the card are read and held to their digests;
//  3. the card is opened and checked, with reads only; when it holds one of the older keys of the plan, the backup of that key, and of no other, is read;
//  4. the plan is shown, with what the card holds, and confirmed;
//  5. the files are opened with their passphrases; no private key stays in memory while a question is asked;
//  6. the plan folder of a direct apply is written, and the state of the bundle is judged again.
//
// The scalar, the passphrases and the Admin PIN are wiped on every path. Copies that cannot be cleared stay in memory, as in a make.

// ReasonOldBackupUnopened is a load whose older backup does not open. Nothing is sent to the card.
const ReasonOldBackupUnopened = "old-backup-unopened"

// LoadPrompts is what the run of a load asks a person at a terminal. Each call asks once; the run decides what is asked again. The run wipes every
// passphrase that it gets, and after an error a call returns none.
type LoadPrompts interface {
	// BackupPassphrase asks for the passphrase of the backup at the path. again is true after one that did not open it.
	BackupPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// SealedPassphrase asks for the passphrase of the sealed file of the card at the path, when that of the backup does not open it.
	SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
}

// LoadIn is what the run of a load takes from outside the bundle.
type LoadIn struct {
	// Prompts is required.
	Prompts LoadPrompts
}

// loadRun is one run of a load: what it reads, what it holds before the attempt and what it knows it wrote after it.
type loadRun struct {
	*run
	l      *files.CardLoad
	facts  *personalstate.Facts
	key    *personalstate.State
	loader *daycard.Loader
	sess   daycard.LoadSession
	// card is what the card is given, with the public keys of the certificate, and state what the check of the card found.
	card  daycard.LoadKey
	state daycard.LoadState
	// older is the key of the plan that the card holds and the load overwrites, nil when the card holds none of them.
	older *files.LoadKey

	// backup and old are the bytes of the backups of the loaded key and of older, old nil when older is, and sealed those of the sealed file of the card.
	backup, old, sealed []byte
	sealedPath          string

	// passphrase opens the backup, and pin is the Admin PIN of the card.
	passphrase []byte
	pin        apdu.Secret

	wrote loadProgress
}

// release wipes every secret of the run and closes the card. It is safe on a run that holds only some of them.
func (s *loadRun) release() {
	clear(s.passphrase)
	s.pin.Wipe()
	if s.loader != nil {
		_ = s.loader.Done()
	} else if s.sess != nil {
		_ = s.sess.Close()
	}
}

// runLoad is apply of the plan of a load. Every fault from the attempt on is a [*StoppedError], and so is one of a direct apply after its plan folder is
// written, unless it is a refusal of the state of the bundle.
func (r *run) runLoad() (*Done, error) {
	if r.ctx == nil {
		return nil, errors.New("ceremony: there is no context")
	}
	if r.in.Writer == nil || r.in.Writer.FS == nil {
		return nil, errors.New("ceremony: there is no bundle folder to run in")
	}
	if r.in.Saved && planEncryptionKeys {
		if err := checkLoadStale(r.ctx, r.in.Writer.FS, r.in.Env, r.in.Plan); err != nil {
			return nil, err
		}
	}
	switch {
	case !planEncryptionKeys || isNilValue(r.in.Load.Prompts) || isNilValue(r.in.OpenCard):
		return nil, fmt.Errorf("%w: the load of an encryption key is planned and cannot run yet; nothing was written", ErrNotBuilt)
	case !r.in.PassphrasesAgain:
		return nil, &UsageError{Msg: "this apply loads an encryption key, and the passphrase of its backup is typed at a terminal: leave --passphrase-fd out"}
	}
	s := &loadRun{run: r}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndLoad()
}

// prepare is the run up to the attempt.
func (s *loadRun) prepare() error {
	if err := s.beginLoad(); err != nil {
		return err
	}
	if err := s.judgeLoad(); err != nil {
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
	if err := s.planAgainLoad(); err != nil {
		return err
	}
	if err := s.readFiles(); err != nil {
		return err
	}
	if err := s.openLoadCard(settings); err != nil {
		return err
	}
	if err := s.show(); err != nil {
		return err
	}
	s.sayHolds()
	s.limitShown = false // the words of a load hold no accepted limit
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
	if err := s.openFiles(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := checkClock(s.in.Env, s.plan); err != nil {
		return err
	}
	return s.writeLoadFolder()
}

// beginLoad judges the input that needs no file.
func (s *loadRun) beginLoad() error {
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
	if !own.Loads() || own.Plan == nil {
		return ownf("the plan is not the plan of a load of an encryption key; nothing was written")
	}
	s.plan, s.l = own, own.CardLoad
	return nil
}

// judgeLoad judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now and the folder of a saved
// plan was not used. It keeps the facts of the history. It writes nothing. The preflight runs it, and the run runs it again just before the attempt.
func (s *loadRun) judgeLoad() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	st := insp.State
	if err := refuseWhileOpenPersonal(fsys, st); err != nil {
		return err
	}
	if err := checkLoadStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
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
	return nil
}

// planAgainLoad makes the plan again from the bundle at the ceremony time of the plan and by the program that it names: it must be the same bytes. It
// keeps the state of the adopted key, with the certificate of the newest trust set.
func (s *loadRun) planAgainLoad() error {
	f, err := Find(s.ctx, FindInput{FS: s.in.Writer.FS, Now: s.in.Env.Now})
	if err != nil {
		return err
	}
	if f.Renews() {
		return refused(ReasonWantedChanged, "%s", renewalFirstOfSaved)
	}
	if !f.LoadsCard() {
		return refused(ReasonWantedChanged, "the bundle no longer asks for the change that the plan describes")
	}
	if err := sameWanted(f.Wanted, s.copies); err != nil {
		return err
	}
	t, program := s.plan.Time, s.plan.Program
	again, err := MakeLoadPlan(f, Env{
		Now:  func() time.Time { return t },
		Self: func() (buildinfo.Program, error) { return program, nil },
	})
	if err != nil {
		return err
	}
	if !bytes.Equal(again.JSON, s.plan.JSON) || again.SHA256 != s.plan.SHA256 {
		return refused(ReasonPlanDiffers, "the plan is not the plan that this program makes from the bundle at the ceremony time of the plan; make the plan again")
	}
	s.key = f.Key
	return nil
}

// readBackup reads a backup that the plan names and holds it to its digest, its name and the form of a backup.
func (s *loadRun) readBackup(f files.FileRef) ([]byte, error) {
	name := jsonset.EscapeExact(f.Path)
	data, err := fsx.ReadFile(s.in.Writer.FS, f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, refused(ReasonBackupMissing, "the backup %s is not in the bundle: take it from a copy of the bundle or an earlier commit", name)
	case err != nil:
		return nil, fmt.Errorf("the backup %s cannot be read, and nothing was written: %w", name, err)
	case files.Digest(data) != f.SHA256:
		return nil, refused(ReasonBackupWrong, "the backup %s does not hold the bytes that its record lists: take it from a copy of the bundle or an earlier commit", name)
	}
	if _, err := software.CheckEncryptionKeyPath(f.Path, data); err != nil {
		return nil, refused(ReasonBackupWrong, "the name of the backup %s does not fit its bytes", name)
	}
	if err := software.CheckEncryptionKeyFile(data); err != nil {
		return nil, refused(ReasonBackupWrong, "the file %s is not of the form of a backup: take it from a copy of the bundle or an earlier commit", name)
	}
	return data, nil
}

// oldUnopened is the refusal of a load that replaces an older key whose backup does not open: the card keeps that key.
func oldUnopened(path, why string) error {
	return refused(ReasonOldBackupUnopened,
		"the old backup %s %s, and the card holds its key, which reads the old mail: nothing was sent to the card, and this card then keeps the old key; "+
			"keep this card as it is, it is what still reads the old mail; take the file from an earlier commit or a copy of the bundle, or load another card",
		jsonset.EscapeExact(path), why)
}

// readFiles reads the sealed files of the run before the card is opened.
func (s *loadRun) readFiles() error {
	var err error
	if s.backup, err = s.readBackup(s.l.Key.Sealed); err != nil {
		return err
	}
	current := s.facts.SealedOf(s.l.Card, s.l.Serial).Current
	if current == nil {
		return refused(ReasonPlanStale, "the history holds no completed set-up of the card of the plan")
	}
	if s.sealed, err = s.readSealed(current.Path, current.SHA256); err != nil {
		return err
	}
	s.sealedPath = current.Path
	return nil
}

// readOlder reads the backup of the older key that the card was found to hold. The backups of the other keys of the plan are not read.
func (s *loadRun) readOlder() error {
	if s.state.Holds != daycard.DecryptionReplaced {
		return nil
	}
	if s.state.Replaced < 0 || s.state.Replaced >= len(s.l.Replaces) {
		return ownf("the card holds a key that the plan does not name; nothing was written")
	}
	s.older = &s.l.Replaces[s.state.Replaced]
	var err error
	if s.old, err = s.readBackup(s.older.Sealed); err != nil {
		return oldUnopened(s.older.Sealed.Path, "is missing or is not the file that its record lists")
	}
	return nil
}

// sayHolds says what the card holds, before the plan is confirmed.
func (s *loadRun) sayHolds() {
	switch {
	case s.older != nil:
		s.console.Err("the card holds the older key %s, generation %d: the load overwrites it", jsonset.EscapeExact(s.older.Fingerprint), s.older.Generation)
		s.console.Err("after it the card does not open old mail of that key: that needs the backup %s in GnuPG, which must open now, "+
			"or nothing is sent to the card", jsonset.EscapeExact(s.older.Sealed.Path))
	case s.state.Holds == daycard.DecryptionWanted:
		s.console.Err("the card holds the key that is loaded already: it is not sent again")
	default:
		s.console.Err("the card holds no key in its decryption slot")
	}
}

// loadCardError is [cardError] with the refusals of a load.
func loadCardError(err error) error {
	switch {
	case errors.Is(err, openpgpapp.ErrSlotOccupied):
		return refused(ReasonSlotOccupied, "the decryption slot of the card holds a key that the history does not know it holds, and it was not replaced: "+
			"use another card; keep this card as it is, for this key may be the only one that reads your old mail; "+
			"if you reset its OpenPGP application all the same, %s", resetWarning)
	case errors.Is(err, daycard.ErrTouchFixed):
		return refused(ReasonTouchFixed, "the touch setting of the decryption slot of the card is fixed, and ritueel loads no key there")
	}
	return cardError(err)
}

// openLoadCard opens the card of the plan and checks it for the load: reads only, and no PIN.
func (s *loadRun) openLoadCard(settings *wanted.Settings) error {
	serial, err := openpgpapp.ParseSerial(s.l.Serial)
	if err != nil {
		return ownErr(err, "the serial number of the card of the plan is not one of a card; nothing was written")
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	point, created, err := heldPublic(s.key, s.l.Key, false, now)
	if err != nil {
		return err
	}
	fingerprint, err := hex.DecodeString(s.l.Key.Fingerprint)
	if err != nil || len(fingerprint) != len(s.card.Fingerprint) {
		return ownf("the fingerprint of the plan is not one of a key; nothing was written")
	}
	s.card = daycard.LoadKey{Public: point, Fingerprint: [20]byte(fingerprint), Created: created, Touch: cardTouch(s.l.Touch)}
	for _, old := range s.l.Replaces {
		public, _, err := heldPublic(s.key, old, true, now)
		if err != nil {
			return err
		}
		s.card.Replaces = append(s.card.Replaces, public)
	}
	var sess daycard.Session
	if err := guardCard(func() (e error) { sess, e = s.in.OpenCard(s.ctx, serial); return e }); err != nil {
		return loadCardError(err)
	}
	if isNilValue(sess) {
		return ownf("the card was not opened; nothing was written")
	}
	load, ok := sess.(daycard.LoadSession)
	if !ok {
		_ = sess.Close()
		return ownf("the session with the card cannot load a key; nothing was written")
	}
	s.sess, s.loader = load, daycard.NewLoader(load)
	var state daycard.LoadState
	if err := guardCard(func() (e error) { state, e = s.loader.Check(serial, s.card); return e }); err != nil {
		return loadCardError(err)
	}
	if olderThan(state.Firmware, settings.Policy.MinFirmware) {
		return refused(ReasonFirmwareOld, "the firmware of the card is older than the policy of the bundle asks for")
	}
	s.state = state
	return s.readOlder()
}

// errBackupPassphrase marks a passphrase that did not open a backup.
var errBackupPassphrase = errors.New("ceremony: the passphrase did not open the backup")

// openBackup opens a backup of the plan with the passphrase and returns its private key, which the caller wipes. The content is held to the primary,
// the subkey and the generation of the plan, and its public half to the subkey of the certificate, by the fingerprint.
func (s *loadRun) openBackup(pass, data []byte, key files.LoadKey) (apdu.Secret, error) {
	content, err := software.OpenEncryptionKey(pass, data, software.EncryptionKeyOf(s.key.Fingerprint, key.Fingerprint, int(key.Generation)))
	switch {
	case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
		return apdu.Secret{}, errBackupPassphrase
	case err != nil:
		return apdu.Secret{}, refused(ReasonBackupWrong, "the file %s does not open as the backup of this key, of this generation: "+
			"take it from a copy of the bundle or an earlier commit; if none opens, raise encryption_generation in the root file, and apply makes a new key",
			jsonset.EscapeExact(key.Sealed.Path))
	}
	defer content.Wipe()
	sub, err := openpgp.NewEncryptionSubkey(content.SecretKey.Value(), content.Created)
	if err != nil || sub.Fingerprint() != key.Fingerprint {
		return apdu.Secret{}, refused(ReasonBackupWrong, "the backup %s does not hold the key that its name says", jsonset.EscapeExact(key.Sealed.Path))
	}
	return apdu.NewSecret(bytes.Clone(content.SecretKey.Value())), nil
}

// askBackupPassphrase asks for the passphrase of a backup until it opens it, three times at most. It returns the passphrase, which the caller wipes, and
// keeps no private key. exhausted is true when three tries did not open the file.
func (s *loadRun) askBackupPassphrase(data []byte, key files.LoadKey) (pass []byte, exhausted bool, err error) {
	path := key.Sealed.Path
	for i := 1; ; i++ {
		pass, err = s.tryBackupPassphrase(data, key, i > 1)
		if err != nil || pass != nil {
			return pass, false, err
		}
		if i >= maxPassphraseTries {
			return nil, true, nil
		}
		s.console.Err("that passphrase did not open the backup %s; %s left", jsonset.EscapeExact(path), plural(int64(maxPassphraseTries-i), "try", "tries"))
	}
}

// tryBackupPassphrase is one try: the passphrase that opens the backup, or nil with no error when the one that was typed does not. What was typed and is not
// returned is wiped, also when the opening panics.
func (s *loadRun) tryBackupPassphrase(data []byte, key files.LoadKey, again bool) (pass []byte, err error) {
	var typed []byte
	defer func() {
		if pass == nil {
			clear(typed)
		}
	}()
	asked := guardPrompt(func() (e error) {
		typed, e = s.in.Load.Prompts.BackupPassphrase(s.ctx, key.Sealed.Path, again)
		return e
	})
	// An entry that the rules refuse, as an empty line, is one of the tries.
	if asked != nil && (s.ctx.Err() != nil || classifyEntry(asked) != entryRule) {
		return nil, s.answered("the passphrase of the backup", asked)
	}
	if cerr := s.ctx.Err(); cerr != nil || asked != nil {
		return nil, cerr
	}
	private, oerr := s.openBackup(typed, data, key)
	private.Wipe()
	switch {
	case oerr == nil:
		return typed, nil
	case errors.Is(oerr, errBackupPassphrase):
		return nil, nil
	}
	return nil, oerr
}

// openFiles takes the passphrases: that of the backup is asked, and tried on the old backup and on the sealed file of the card; a file that it does not
// open is asked for. Opening a file spends no try of the card. No private key is kept.
func (s *loadRun) openFiles() error {
	pass, exhausted, err := s.askBackupPassphrase(s.backup, s.l.Key)
	switch {
	case err != nil:
		return err
	case exhausted:
		return &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: "that passphrase did not open the backup " + jsonset.EscapeExact(s.l.Key.Sealed.Path) +
			", or the file is damaged or was not written by ritueel; nothing was written and nothing was sent to the card; " +
			"take the file from a copy of the bundle or an earlier commit; if the passphrase is lost, raise encryption_generation in the root file, and apply makes a new key"}
	}
	s.passphrase = pass
	if s.older != nil {
		if err := s.openOld(*s.older); err != nil {
			return err
		}
	}
	s.pin, err = s.openSealedPIN(s.sealedPath, s.sealed, software.SecretsOfCard(s.l.Card, s.l.Serial, int(s.l.Generation)), sealedPassphraseSource{
		known: func(try func(pass []byte)) { try(s.passphrase) },
		ask:   s.in.Load.Prompts.SealedPassphrase,
	})
	return err
}

// openOld opens the old backup, with the passphrase of the new one first. Every way in which it does not open is [ReasonOldBackupUnopened]; a cancelled
// run stays what it is.
func (s *loadRun) openOld(old files.LoadKey) error {
	private, err := s.openBackup(s.passphrase, s.old, old)
	private.Wipe()
	if err == nil {
		return nil
	}
	if errors.Is(err, errBackupPassphrase) {
		pass, exhausted, aerr := s.askBackupPassphrase(s.old, old)
		clear(pass)
		switch {
		case aerr == nil && !exhausted:
			return nil
		case aerr == nil:
			return oldUnopened(old.Sealed.Path, "did not open with the passphrases that were given")
		}
		err = aerr
	}
	var refusal *RefusedError
	if errors.As(err, &refusal) {
		return oldUnopened(old.Sealed.Path, "does not open as the backup of the older key")
	}
	return err
}

// writeLoadFolder writes the plan folder of a direct apply, and then judges the state of the bundle a second time.
func (s *loadRun) writeLoadFolder() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if !s.in.Saved {
		if err := s.folder.WritePlan(s.plan.JSON, s.copies); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("a plan was made in the same second, and the folder history/%s exists already; run apply again a second later; nothing was written: %w", jsonset.EscapeExact(s.plan.Name), err)
			}
			return s.stopLoad(StepWritePlan, err)
		}
	}
	err := s.judgeLoad()
	if err == nil || s.in.Saved {
		return err
	}
	var refusal *RefusedError
	if errors.As(err, &refusal) {
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: s.wroteOnlyThePlan(refusal.Msg)}
	}
	return s.stopLoad(StepAttempt, err)
}
