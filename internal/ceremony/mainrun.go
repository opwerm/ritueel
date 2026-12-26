package ceremony

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the run of the birth of the new main keys up to the attempt: the preflight, which only reads, the
// confirmation and the questions, each answer proven before the next step. mainrun_attempt.go is the run from the
// attempt on. All of it is behind the switch [wanted.CardBornKeys].

// The reasons of a refusal of the folder for the revocation files (docs/reference/revocation-material.md).
const (
	ReasonRevocationDir    = "revocation-dir"
	ReasonRevocationExists = "revocation-exists"
)

// MainKeyPrompts is what the run of a birth asks a person at a terminal. Each call asks once. The run wipes every
// secret that it gets, and after an error a call returns none. The passphrase of the key file of the adopted key comes
// from [RunIn.Passphrases].
type MainKeyPrompts interface {
	// SealedPassphrase asks for the passphrase of the sealed file at the path. again is true after one that did not
	// open it.
	SealedPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// PIN asks for the PIN of the root card.
	PIN(ctx context.Context, card, serial string) ([]byte, error)
	// Fingerprints asks, after both fingerprints were shown, for the word yes, and returns the line that was typed. shown
	// holds both new keys, so that the question can show them too.
	Fingerprints(ctx context.Context, shown []MainKeyShown) ([]byte, error)
	// Deletes asks, before the first change of a card, for [DeleteAnswer] of the keys: the keys of a stopped birth
	// that are listed are deleted then. It returns the line that was typed. It is asked only when there is such a key.
	// The run prints one line for each key and no more. So the prompt says how the answer is formed, and warns of a
	// key that was not recorded: it cannot be told from a finished key of another bundle, or of a newer copy of this
	// one, and the person stops if a birth ended well on that card after its Since. The prompt never prints the whole
	// answer.
	Deletes(ctx context.Context, keys []MainKeyHalfBorn) ([]byte, error)
}

// MainKeysIn is what the run of a birth takes from outside the bundle, beside the key directory and the passphrases
// of [RunIn].
type MainKeysIn struct {
	// Prompts is required.
	Prompts MainKeyPrompts
	// Birth and Sign open a root card for the birth and for signatures; nil is package rootcard on the USB devices of
	// the machine.
	Birth func(ctx context.Context, serial uint32, row int) (MainKeyBirthCard, error)
	Sign  func(ctx context.Context, serial uint32, row int) (MainKeySignCard, error)
	// Management opens the management application of a card. It is required.
	Management func(ctx context.Context, serial openpgpapp.Serial) (ManagementSession, error)
	// RevocationDir is the folder for the revocation files. It is required, exists, and lies outside the bundle and its
	// work tree.
	RevocationDir string
}

// mainRunNothing ends the words of a refusal before the attempt, and mainRunNothingBundle those of a refusal of the
// revocation folder, where a test file may stand.
const (
	mainRunNothing       = "no card was changed and nothing was written"
	mainRunNothingBundle = "no card was changed and nothing was written into the bundle"
)

// revocationName is the name of a revocation file.
var revocationName = regexp.MustCompile(`(?i)^[0-9a-f]{40}\.(compromised|superseded|retired|no-reason)\.asc$`)

// mainRun is one run of a birth: what it holds before the attempt and what it knows it did after it.
type mainRun struct {
	*run
	birth       *files.MainKeyBirthPlan
	facts       *personalstate.Facts
	rootCerts   *wanted.Settings
	revocations *fsx.Writer
	prep        *changePrep
	issuer      *openpgp.AdoptedIssuer
	pins, keys  [2][]byte
	cards       [2]MainKeyBirthCard
	touches     int
	// skipped is the number of touches of the plan that no card asks for: a placeholder stands already.
	skipped int
	// revPath is the folder for the revocation files, as it was judged.
	revPath string
	// after is true from the attempt on.
	after bool
	made  *MainKeyMade
	wrote mainProgress
	old   halfBornRun
}

// The calls on the folder for the revocation files that a test replaces.
var (
	openRevocations = fsx.Open
	removeProbe     = os.Remove
)

// probeSize is more than the four revocation files take together, each in a block of its own.
const probeSize = 4 * 4096

// probeRevocations writes a file of the size of the revocation files into their folder, as they are written, reads it
// back and removes it. A folder that does not take it is refused before a key exists: the revocations exist only in
// memory when they are written.
func (s *mainRun) probeRevocations() error {
	refuse := func(why string) error {
		return &BackendError{Reasons: []string{ReasonRevocationDir}, Msg: why + "; " + mainRunNothingBundle}
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return ownErr(err, "no random name for the test of the revocation folder; %s", mainRunNothingBundle)
	}
	name := "ritueel-write-probe-" + hex.EncodeToString(random)
	data := bytes.Repeat([]byte{'p'}, probeSize)
	// one that stands already is never removed: it may hold a revocation of an earlier birth
	before, listed := s.temporaries()
	if !listed {
		return refuse("the revocation folder cannot be listed")
	}
	// a writer of its own over the judged folder: a writer stops at its first failure
	w := &fsx.Writer{FS: s.revocations.FS}
	err := w.WriteFile(name, data, revocationMode)
	if err == nil {
		var back []byte
		if back, err = fsx.ReadFile(s.revocations.FS, name); err == nil && !bytes.Equal(back, data) {
			err = errors.New("the file does not read back")
		}
		if rerr := removeProbe(filepath.Join(s.revPath, name)); rerr != nil {
			return refuse("the test file " + name + " cannot be removed from the revocation folder: remove it yourself, and give a folder that lets a file be removed")
		}
	}
	if err != nil {
		why := fmt.Sprintf("the revocation folder did not take a test file of %d bytes: it may be full, read-only, of another user, or on a file system that cannot hold a file safely; "+
			"give a folder on a disk of your own, with free space", probeSize)
		// the writer leaves its temporary file, which is of the test and holds nothing
		var left []string
		now, _ := s.temporaries()
		for _, n := range now {
			if !slices.Contains(before, n) && removeProbe(filepath.Join(s.revPath, n)) != nil {
				left = append(left, n)
			}
		}
		if len(left) > 0 {
			why += "; the test left these files there, which cannot be removed and hold nothing secret: " + jsonset.EscapeExact(strings.Join(left, " "))
		}
		return refuse(why)
	}
	return nil
}

// temporaries are the names of the temporary files in the revocation folder, and false when it cannot be listed.
func (s *mainRun) temporaries() (names []string, listed bool) {
	ents, err := s.revocations.FS.ReadDir()
	if err != nil {
		return nil, false
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), fsx.TempPrefix) {
			names = append(names, e.Name())
		}
	}
	return names, true
}

// planned is a refusal of the second judgement and of what follows it before the attempt. In the direct form the plan
// folder is written then, so the refusal says so, and not that nothing was written.
func (s *mainRun) planned(err error) error {
	if err == nil || s.in.Saved {
		return err
	}
	msg := err.Error()
	for _, end := range []string{"; " + mainRunNothing, "; " + mainRunNothingBundle, "; nothing was written", ", and nothing was written"} {
		msg = strings.ReplaceAll(msg, end, "")
	}
	msg += "; this run wrote the plan folder history/" + jsonset.EscapeExact(s.plan.Name) + " before it found this, and wrote no attempt and made no key"
	var refusal *RefusedError
	var backend *BackendError
	switch {
	case errors.As(err, &refusal):
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: msg}
	case errors.As(err, &backend):
		return &BackendError{Reasons: slices.Clone(backend.Reasons), Msg: msg}
	}
	return ownErr(err, "%s", msg)
}

// release wipes every secret, closes every card and releases the opened key. It is safe on a run that holds only some
// of them.
func (s *mainRun) release() {
	for i := range s.cards {
		clear(s.pins[i])
		clear(s.keys[i])
		if c := s.cards[i]; c != nil {
			_ = guardCard(c.Close)
			s.cards[i] = nil
		}
	}
	s.prep.release()
	if s.revocations != nil {
		_ = s.revocations.Close()
	}
}

// runMainKeys is apply of the plan of a birth. Every fault from the attempt on is a [*StoppedError].
func (r *run) runMainKeys() (*Done, error) {
	s := &mainRun{run: r}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndBear()
}

// prepare is the run up to the attempt.
func (s *mainRun) prepare() error {
	if err := s.beginKind(kindMainKeys); err != nil {
		return err
	}
	s.birth = s.plan.MainKeyBirth
	if len(s.birth.Keys) != 2 {
		return fmt.Errorf("%w: %s; nothing was asked, no card was opened and nothing was written", ErrNotBuilt, files.OneKeyBirthNotBuilt)
	}
	if isNilValue(s.in.Passphrases) || s.in.MainKeys.Management == nil {
		return ownf("there is no source of passphrases or no way to read a card; nothing was written")
	}
	if err := s.judge(); err != nil {
		return err
	}
	if s.in.Saved {
		if err := checkVersion(s.in.Env, s.plan); err != nil {
			return err
		}
	}
	// the creation time of both keys and every end come from the ceremony time, so the plan has an age
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	settings, err := s.setupCopies()
	if err != nil {
		return err
	}
	s.rootCerts = settings
	if err := s.openRevocationFolder(); err != nil {
		return err
	}
	s.console.Err("this apply needs the two root cards %s and %s, both plugged in, and no other YubiKey",
		jsonset.EscapeExact(s.birth.Keys[0].Card), jsonset.EscapeExact(s.birth.Keys[1].Card))
	for i := range s.birth.Keys {
		if err := s.checkRootCard(i); err != nil {
			return err
		}
	}
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of a birth hold no accepted limit
	if err := s.confirm(); err != nil {
		return err
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.confirmed = timeText(now)
	if err := s.ask(); err != nil {
		return err
	}
	if err := s.confirmDeletes(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	if err := s.writeFolder(); err != nil {
		return err
	}
	// the state once more, immediately before the attempt
	if err := s.judge(); err != nil {
		return s.planned(err)
	}
	for i := range s.birth.Keys {
		if err := s.openForBirth(i); err != nil {
			return s.planned(err)
		}
	}
	// time has passed since the folder was tried
	return s.planned(s.probeRevocations())
}

// judge judges the state of the bundle: the history holds, no attempt is open, the key files are what the record says,
// the plan is what the bundle asks for now and the folder of a saved plan was not used.
func (s *mainRun) judge() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	if err := refuseWhileOpenPersonal(fsys, insp.State); err != nil {
		return err
	}
	if err := checkMainKeyStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
		return err
	}
	facts, err := personalstate.ReadFacts(fsys, insp.State)
	if err != nil {
		return factsError(err)
	}
	phase, st, err := bundleState(fsys, insp, facts)
	if err != nil {
		return err
	}
	if !phase.Adopted() || st == nil || st.AdoptedState().Fingerprint != s.birth.Adopted.Fingerprint || st.AdoptedState().Label != s.birth.Adopted.Label {
		return refused(ReasonPlanStale, "the plan was made for another adopted key than the one that the bundle holds")
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	s.state, s.facts, s.recordsBefore = st.AdoptedState(), facts, insp.State.Records
	return s.judgeHalfBorn(fsys, insp.State, facts)
}

// openRevocationFolder judges the folder for the revocation files and opens it, so that the files go to the folder
// that was judged. Nothing is written.
func (s *mainRun) openRevocationFolder() error {
	refuse := func(reason, why string) error {
		return &BackendError{Reasons: []string{reason}, Msg: why + "; " + mainRunNothing}
	}
	dir := s.in.MainKeys.RevocationDir
	if dir == "" {
		return &UsageError{Msg: "apply needs --revocation-dir DIR, the folder for the revocation files, which must exist outside the bundle"}
	}
	path, err := keydir.CheckStat(os.Stat, dir, s.in.BundleDir)
	if err != nil {
		var r *keydir.Refusal
		why := "the revocation folder cannot be checked"
		if errors.As(err, &r) {
			why = strings.ReplaceAll(r.Reason, "the key directory", "the revocation folder")
		}
		return refuse(ReasonRevocationDir, why)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o200 == 0 {
		return refuse(ReasonRevocationDir, "the revocation folder cannot be written")
	}
	w, err := openRevocations(path)
	if err != nil {
		return refuse(ReasonRevocationDir, "the revocation folder cannot be opened")
	}
	s.revocations, s.revPath = w, path
	ents, err := w.FS.ReadDir()
	if err != nil {
		return refuse(ReasonRevocationDir, "the revocation folder cannot be listed")
	}
	// The names of this birth hold fingerprints that no one knows yet, so any revocation file is refused.
	if slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return revocationName.MatchString(e.Name()) }) {
		return refuse(ReasonRevocationExists, "the revocation folder holds a revocation file already: give an empty folder; a revocation file is never written over")
	}
	return s.probeRevocations()
}

// serialOf is the serial number of the card of a key as the driver takes it.
func serialOf(k files.MainKeyPlan) (uint32, error) {
	n, err := strconv.ParseUint(k.Serial, 10, 32)
	if err != nil {
		return 0, ownErr(err, "the serial number of the card %s is not one of a card; %s", jsonset.EscapeExact(k.Card), mainRunNothing)
	}
	return uint32(n), nil
}

// birthCard and signCard open the root card of a key for one job.
func (s *mainRun) birthCard(ctx context.Context, i int) (c MainKeyBirthCard, err error) {
	k := s.birth.Keys[i]
	serial, err := serialOf(k)
	if err != nil {
		return nil, err
	}
	open := s.in.MainKeys.Birth
	if open == nil {
		open = func(ctx context.Context, serial uint32, row int) (MainKeyBirthCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Job: rootcard.JobBirth})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	err = guardCard(func() (e error) { c, e = open(ctx, serial, int(k.Row)); return e })
	switch {
	case err != nil:
		return nil, s.cardRefusal(k, err)
	case isNilValue(c):
		return nil, ownf("the root card was not opened; %s", mainRunNothing)
	}
	return c, nil
}

func (s *mainRun) signCard(ctx context.Context, i int) (c MainKeySignCard, err error) {
	k := s.birth.Keys[i]
	serial, err := serialOf(k)
	if err != nil {
		return nil, err
	}
	open := s.in.MainKeys.Sign
	if open == nil {
		open = func(ctx context.Context, serial uint32, row int) (MainKeySignCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Job: rootcard.JobSign})
			if err != nil {
				return nil, err
			}
			return c, nil
		}
	}
	err = guardCard(func() (e error) { c, e = open(ctx, serial, int(k.Row)); return e })
	name := jsonset.EscapeExact(k.Card)
	switch {
	case s.after && err != nil:
		// the words of a refusal before the attempt are not true any more
		return nil, ownErr(err, "the root card %s, serial %s, did not open for its signatures: %s", name, jsonset.EscapeExact(k.Serial), causeText(err))
	case s.after && isNilValue(c):
		return nil, ownf("the root card %s did not open for its signatures", name)
	case err != nil:
		return nil, s.cardRefusal(k, err)
	case isNilValue(c):
		return nil, ownf("the root card was not opened; %s", mainRunNothing)
	}
	return c, nil
}

// cardRefusal is the error of a root card that could not be opened or read before the attempt.
func (s *mainRun) cardRefusal(k files.MainKeyPlan, err error) error {
	return rootCardRefusal(jsonset.EscapeExact(k.Card), k.Serial, err, mainRunNothing)
}

// rootCardRefusal is the error of the root card of the name that could not be opened or read. nothing says what the
// run left untouched.
func rootCardRefusal(name, serial string, err error, nothing string) error {
	switch {
	case errors.Is(err, rootcard.ErrNoCard), errors.Is(err, rootcard.ErrWrongCard), errors.Is(err, openpgpapp.ErrWrongSerial):
		return refused(ReasonCardUnknown, "the root card %s, serial %s, was not found: plug it in and run apply again", name, jsonset.EscapeExact(serial))
	case errors.Is(err, rootcard.ErrFactory):
		return &BackendError{Reasons: []string{ReasonPINDefault}, Msg: "the root card " + name + " has the factory PIN, the factory PUK or the factory management key: " +
			"a card of a bundle has none, so set your own PIN with ykman and adopt the card; " + nothing}
	case errors.Is(err, rootcard.ErrTriesLow):
		return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: fmt.Sprintf("the root card %s does not have %d tries of its PIN left: "+
			"use the PIN once with the maker's tool (ykman), which gives the tries back; %s", name, files.MainKeyPINTries, nothing)}
	case errors.Is(err, rootcard.ErrFirmware):
		return refused(ReasonFirmwareOld, "the firmware of the root card %s is older than %s", name, files.RootCardFirmware)
	}
	return cardError(fmt.Errorf("the root card %s could not be opened; another program may hold it, such as scdaemon (gpgconf --kill scdaemon): %w", name, err))
}

// checkRootCard is everything of one card that can refuse without a change. It reads only, sends no secret and closes
// the card again.
func (s *mainRun) checkRootCard(i int) error {
	k := s.birth.Keys[i]
	name := jsonset.EscapeExact(k.Card)
	serial, err := openpgpapp.ParseSerial(k.Serial)
	if err != nil {
		return ownErr(err, "the serial number of the card %s is not one of a card; %s", name, mainRunNothing)
	}
	var otp bool
	err = guardCard(func() error {
		sess, err := s.in.MainKeys.Management(s.ctx, serial)
		if err != nil {
			return err
		}
		if isNilValue(sess) {
			return ownf("the card was not opened")
		}
		otp = otpOn(sess.Opened())
		return sess.Close()
	})
	if err != nil {
		return s.cardRefusal(k, err)
	}
	card, err := s.birthCard(s.ctx, i)
	if err != nil {
		return err
	}
	defer func() { _ = guardCard(card.Close) }()
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(s.ctx); return e }); err != nil {
		return s.cardRefusal(k, err)
	}
	var v openpgpapp.Firmware
	at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == k.Slot })
	switch {
	case strconv.FormatUint(uint64(st.Serial), 10) != k.Serial:
		return refused(ReasonCardUnknown, "the card that was opened for %s is not the card of the plan", name)
	case func() bool {
		_, err := fmt.Sscanf(st.Firmware, "%d.%d.%d", &v.Major, &v.Minor, &v.Patch)
		return err != nil || olderThan(v, s.rootCerts.Policy.MinFirmware)
	}():
		return refused(ReasonFirmwareOld, "the firmware of the root card %s is older than the policy of the bundle asks for", name)
	case at < 0 || st.Slots[at].Key != rootcard.No && (k.HalfBorn == nil || st.Slots[at].Key != rootcard.Yes) || st.Slots[at].Certificate == rootcard.OtherCertificate:
		return refused(ReasonSlotOccupied, "slot %s of the root card %s is not empty, or the card does not say that it is", jsonset.EscapeExact(k.Slot), name)
	case st.PIN.Factory != rootcard.No:
		return &BackendError{Reasons: []string{ReasonPINDefault}, Msg: "the root card " + name + " has the factory PIN, or does not say: set your own PIN with ykman first; " + mainRunNothing}
	case st.PIN.TriesLeft < files.MainKeyPINTries:
		return &BackendError{Reasons: []string{ReasonPINTriesLow}, Msg: fmt.Sprintf("the root card %s does not have %d tries of its PIN left, and ritueel sends a PIN only then: "+
			"use the PIN once with the maker's tool (ykman), which gives the tries back; %s", name, files.MainKeyPINTries, mainRunNothing)}
	case otp:
		return &BackendError{Msg: "the one-time password application (OTP) of the root card " + name + " is on, and the adoption of a root card switches it off; " + mainRunNothing}
	}
	if st.Slots[at].Certificate == rootcard.Placeholder {
		s.skipped++
	}
	return s.lookAtHalfBorn(card, i, st.Slots[at])
}

// ask is the questions, in order: the passphrase of the key file of the adopted key, the passphrase of the sealed
// file of each card, and the PIN of each card. Each answer is proven before the next question; no key is made.
func (s *mainRun) ask() error {
	if err := s.openAdopted(); err != nil {
		return err
	}
	for i := range s.birth.Keys {
		if err := s.openSealedKey(i); err != nil {
			return err
		}
	}
	for i := range s.birth.Keys {
		if err := s.provePIN(i); err != nil {
			return err
		}
	}
	return nil
}

// openAdopted opens the key file of the adopted key, whose key must be that of the certificate of the bundle, which is
// held to the record.
func (s *mainRun) openAdopted() error {
	if err := CheckChangeKeyDir(s.in.KeyDir, s.in.BundleDir, s.birth.Adopted.Label); err != nil {
		return plainBackend(err)
	}
	sess, err := software.NewSession(s.in.Passphrases, software.ZeroIsRemembered)
	if err != nil {
		return ownErr(err, "the session of passphrases cannot be made; nothing was written")
	}
	s.prep = &changePrep{session: sess}
	open := s.in.OpenChangeStore
	if open == nil {
		open = openChangeStore
	}
	var st ChangeStore
	if err := guardAdopt(func() (e error) { st, e = open(s.in.KeyDir, s.in.BundleDir, sess); return e }); err != nil {
		return plainBackend(err)
	}
	if isNilValue(st) {
		return ownf("the key store was not opened; nothing was written")
	}
	s.prep.store = st
	if err := s.openAdoptedKey(s.prep); err != nil {
		return err
	}
	if _, err := certificateHeld(s.state.Certificate, s.state.CertificateSHA256); err != nil {
		return err
	}
	key, err := readCertificate(s.state.Certificate)
	if err != nil {
		return ownErr(err, "the certificate of the adopted key does not read; nothing was written")
	}
	if s.issuer, err = openpgp.NewAdoptedIssuer(key, s.prep.key); err != nil {
		return ownErr(err, "the key of the key file is not the key of the certificate of the bundle; nothing was written")
	}
	return nil
}

// openSealedKey opens the sealed file of one card with its passphrase and takes the management key. The content must
// be of this card, serial number, generation and ceremony, and the file that the record lists.
func (s *mainRun) openSealedKey(i int) error {
	k := s.birth.Keys[i]
	current := s.facts.RootCards[k.Serial].Current
	if current == nil || current.File != k.SealedFile {
		return refused(ReasonPlanStale, "the sealed file of the plan is not the one of the adoption of the root card %s", jsonset.EscapeExact(k.Card))
	}
	data, err := s.readSealed(current.File.Path, current.File.SHA256)
	if err != nil {
		return err
	}
	name := jsonset.EscapeExact(current.File.Path)
	check := software.SecretsOfCard(k.Card, k.Serial, int(current.Generation))
	from := sealedPassphraseSource{ask: s.in.MainKeys.Prompts.SealedPassphrase}
	return s.askSealed(current.File.Path, from, func(pass []byte) (bool, error) {
		content, err := software.OpenPIVCardSecrets(pass, data, check)
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case err != nil:
			return false, refused(ReasonSealedWrong, "the file %s does not open as the sealed file of this root card, of this generation", name)
		}
		defer content.Wipe()
		if content.Ceremony != current.Ceremony {
			return false, refused(ReasonSealedWrong, "the file %s is of another ceremony than the adoption that the history names", name)
		}
		key, err := content.ManagementKey()
		if err != nil {
			return false, refused(ReasonSealedWrong, "the sealed file %s holds no management key", name)
		}
		s.keys[i] = key
		return false, nil
	})
}

// provePIN asks for the PIN of one card and gives it to the card once. A PIN of the wrong form is asked for again and
// is not sent. A PIN that the card did not take ends the run: the driver sends a PIN only to a card with all its
// tries, so no second try is made and the last one is never used.
func (s *mainRun) provePIN(i int) error {
	k := s.birth.Keys[i]
	name := jsonset.EscapeExact(k.Card)
	pin, err := s.askRootPIN(s.ctx, name, func() ([]byte, error) { return s.in.MainKeys.Prompts.PIN(s.ctx, k.Card, k.Serial) },
		s.console.Err, mainRunNothing)
	if err != nil {
		return err
	}
	s.pins[i] = pin
	card, err := s.signCard(s.ctx, i)
	if err != nil {
		return err
	}
	defer func() { _ = guardCard(card.Close) }()
	err = guardCard(func() error { return card.Unlock(s.ctx, s.pins[i]) })
	if err == nil {
		return nil
	}
	return rootPINRefusal(name, err, mainRunNothing)
}

// askRootPIN asks for the PIN of the root card of the name until the answer has the form of a PIN, three times at
// most. Nothing is sent to the card. The caller wipes the result.
func (r *run) askRootPIN(ctx context.Context, name string, ask func() ([]byte, error), say func(string, ...any), nothing string) ([]byte, error) {
	what := "the PIN of the root card " + name
	for n := 1; ; n++ {
		var typed []byte
		if err := guardPrompt(func() (e error) { typed, e = ask(); return e }); err != nil {
			clear(typed)
			return nil, r.answered(what, err)
		}
		if err := ctx.Err(); err != nil {
			clear(typed)
			return nil, err
		}
		if len(typed) >= 6 && len(typed) <= 8 && !slices.ContainsFunc(typed, func(b byte) bool { return b < 0x20 || b > 0x7E }) {
			pin := slices.Clone(typed)
			clear(typed)
			return pin, nil
		}
		clear(typed)
		if n >= maxPassphraseTries {
			return nil, ownf("%s was not taken: a PIN has 6 to 8 characters; it was not sent; %s", what, nothing)
		}
		say("a PIN has 6 to 8 characters; nothing was sent to the card; %s left", plural(int64(maxPassphraseTries-n), "try", "tries"))
	}
}

// rootPINRefusal is the error of a PIN that the root card of the name did not take or was not given.
func rootPINRefusal(name string, err error, nothing string) error {
	var refusal *rootcard.Error
	switch {
	case errors.Is(err, rootcard.ErrFactoryPIN):
		return &BackendError{Reasons: []string{ReasonPINDefault}, Msg: "the factory PIN was typed for " + name + ", and it is never sent; " + nothing}
	case errors.As(err, &refusal) && (refusal.TryMayBeSpent || errors.Is(err, rootcard.ErrTriesLow)):
		left := "the card does not say how many tries are left"
		if refusal.TriesLeft >= 0 {
			left = "tries of its PIN left: " + strconv.Itoa(refusal.TriesLeft)
		}
		used := "a PIN was not sent"
		if refusal.TryMayBeSpent {
			used = "one try of the PIN was used"
		}
		return &BackendError{Reasons: []string{ReasonWrongPIN}, Msg: fmt.Sprintf("the root card %s did not take the PIN, and %s; %s; ritueel sends a PIN only to a card with %d tries, "+
			"so it does not ask again: use the right PIN once with the maker's tool (ykman), which gives the tries back, then run apply again; %s",
			name, used, left, files.MainKeyPINTries, nothing)}
	}
	return cardError(fmt.Errorf("the PIN of the root card %s was not proven: %w", name, err))
}

// openForBirth opens a card for the birth. The card stays open for [MakeMainKeys].
func (s *mainRun) openForBirth(i int) error {
	card, err := s.birthCard(s.ctx, i)
	if err != nil {
		return err
	}
	s.cards[i] = card
	return nil
}
