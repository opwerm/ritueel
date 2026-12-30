package ceremony

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is what the make of an encryption key adds to the run of a change of the adopted key ([run.runChange]): the passphrase of the backup, the
// new key, its binding, and the backup, which is written, read back and opened BEFORE anything public is written. A run that finishes a stopped make
// opens its backup before the attempt and seals nothing. A file under sealed/ is never replaced or removed. No day card has a part in it. Under the
// published key a root card makes the one signature, and there is no key file.
//
// The scalar, the block for GnuPG and the passphrases are wiped on every path. Copies of them that cannot be cleared stay in memory: the one inside
// crypto/ecdh, the strings and buffers of the JSON and base64 packages through which the content of a backup passes, and what the terminal
// and the passphrase source held.

// The reasons of a run that refuses the backup of a stopped make.
const (
	ReasonBackupMissing = "backup-missing"
	ReasonBackupWrong   = "backup-wrong"
)

// checkedBackupSealed and checkedBackupOpened are the check of a make, as the transcript names it.
const (
	checkedBackupSealed = "the backup, read back from the disk and opened with its passphrase"
	checkedBackupOpened = "the backup of the stopped make, opened with its passphrase"
)

// EncryptionPrompts is what the run of a make asks a person at a terminal. Each call asks once; the run decides what is asked again. The run wipes
// every passphrase that it gets, and after an error a call returns none.
type EncryptionPrompts interface {
	// NewBackupPassphrase asks for the passphrase of a new backup, typed twice.
	NewBackupPassphrase(ctx context.Context) ([]byte, error)
	// BackupPassphrase asks for the passphrase of the backup at the path, which exists already. again is true after one that did not open it.
	BackupPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
}

// EncryptionIn is what the run of a make takes from outside the bundle, beside what a change takes.
type EncryptionIn struct {
	// Prompts is required.
	Prompts EncryptionPrompts
}

// encryptionRun is what the run of a make holds and knows that it wrote.
type encryptionRun struct {
	doc    *EncryptionMake
	extend *extensionPlan

	// passphrase opens the new backup, and scalar is the new private key. Both are empty when a stopped make is finished.
	passphrase, scalar []byte
	sub                *openpgp.EncryptionSubkey
	// finishing is the backup of the stopped make.
	finishing []byte

	// path and sha256 are the backup that the record lists: the new one once its bytes are made, or the one that is finished.
	path, sha256 string
	// file is what is known of the write of the new backup: notWritten, writeTried or written.
	file int
	// misnamed: the bytes of the new backup do not fit its name. unopened: the new backup was not read back and opened. overtaken: a look before a
	// write found that the bundle is not as this run left it.
	misnamed, unopened, overtaken bool
}

// wipe clears every secret of the run. It is safe on a nil pointer and a second time.
func (e *encryptionRun) wipe() {
	if e == nil {
		return
	}
	clear(e.passphrase)
	clear(e.scalar)
	clear(e.finishing)
}

// encryption is the make that the run is, nil for any other run and before the plan was made again.
func (r *run) encryption() *encryptionRun {
	if r.change == nil || r.change.op == nil {
		return nil
	}
	return r.change.op.enc
}

// beginMake refuses the make that cannot run, before anything is read or written: with the switch off, with nobody to ask, and with passphrases from
// a descriptor, since the passphrase of the backup is typed at a terminal.
func (r *run) beginMake() error {
	switch {
	case !planEncryptionKeys || isNilValue(r.in.Encryption.Prompts):
		return fmt.Errorf("%w: the make of an encryption key is planned and cannot run yet; nothing was written", ErrNotBuilt)
	case !r.in.PassphrasesAgain:
		return &UsageError{Msg: "this apply makes an encryption key, and the passphrase of its backup is typed twice at a terminal: leave --passphrase-fd out"}
	}
	return nil
}

// readCandidate reads the backup that the plan finishes, before the plan is shown, and holds it to its digest, its name and the form of a backup.
func (r *run) readCandidate(e *encryptionRun) error {
	f := e.doc.Finishes
	if f == nil {
		return nil
	}
	name := jsonset.EscapeExact(f.Path)
	data, err := fsx.ReadFile(r.in.Writer.FS, f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return refused(ReasonBackupMissing, "the backup %s is not in the bundle: take it from a copy of the bundle or an earlier commit", name)
	case err != nil:
		return fmt.Errorf("the backup %s cannot be read, and nothing was written: %w", name, err)
	case files.Digest(data) != f.SHA256:
		return refused(ReasonBackupWrong, "the backup %s does not hold the bytes that its record lists", name)
	}
	if _, err := software.CheckEncryptionKeyPath(f.Path, data); err != nil {
		return refused(ReasonBackupWrong, "the name of the backup %s does not fit its bytes", name)
	}
	if err := software.CheckEncryptionKeyFile(data); err != nil {
		return refused(ReasonBackupWrong, "the file %s is not of the form of a backup", name)
	}
	e.finishing, e.path, e.sha256 = data, f.Path, f.SHA256
	return nil
}

// askBackup is what a make asks beside the passphrase of the key file, before the attempt: the passphrase of a new backup, or that of the one that is
// finished, which is opened now.
func (r *run) askBackup(p *changePrep) error {
	e := p.op.enc
	if e.doc.Finishes != nil {
		return r.openCandidate(e)
	}
	return r.newBackupPassphrase(p)
}

// newBackupPassphrase asks for the passphrase of the new backup. One that the two entries or the rules refuse, or that is the passphrase of the key
// file, is asked for again, three times in all.
func (r *run) newBackupPassphrase(p *changePrep) error {
	const what = "the passphrase of the backup"
	e := p.op.enc
	for i := 1; ; i++ {
		var pass []byte
		err := guardPrompt(func() (e error) { pass, e = r.in.Encryption.Prompts.NewBackupPassphrase(r.ctx); return e })
		if err == nil {
			err = software.CheckPassphrase(pass)
		}
		var said string
		switch {
		case err == nil:
			same := false
			// both passphrases are in memory: they are compared in constant time. Under the published key there is no key file.
			if p.session != nil && !p.session.Try(software.KeyFile, func(key []byte) { same = subtle.ConstantTimeCompare(key, pass) == 1 }) {
				clear(pass)
				return ownf("the passphrase of the backup could not be compared with that of the key file; nothing was written")
			}
			if !same {
				e.passphrase = pass
				return r.ctx.Err()
			}
			said = "that is the passphrase of your key file, and the backup needs one of its own"
		case r.ctx.Err() == nil && classifyEntry(err) == entryMismatch:
			said = "the two entries are not the same"
		case r.ctx.Err() == nil && classifyEntry(err) == entryRule:
			said = "that passphrase is not accepted: " + ruleWords(err)
		default:
			clear(pass)
			return r.answered(what, err)
		}
		clear(pass)
		if i >= maxPassphraseTries {
			return &BackendError{Reasons: []string{ReasonPassphraseRefused}, Msg: said + "; no passphrase was taken for the backup, so nothing was written"}
		}
		r.console.Err("%s; %s left", said, plural(int64(maxPassphraseTries-i), "try", "tries"))
	}
}

// openCandidate opens the backup that is finished, with three tries, and keeps the public half of its key. The content is held to the primary, the
// subkey of the name of the file, the generation and the creation time of the plan, before anything is signed: whoever can write the bundle can put a
// file and a record there. [software.OpenEncryptionKey] itself holds the block for GnuPG to the same scalar, subkey and primary. The secrets of the
// content are wiped here: a finishing run seals nothing.
//
// The block for GnuPG inside the file keeps the binding of the stopped run. That is good enough: the certificate of the new trust set, with the new
// binding, is imported after it, and GnuPG takes the newer signature.
func (r *run) openCandidate(e *encryptionRun) error {
	const what = "the passphrase of the backup"
	name := jsonset.EscapeExact(e.path)
	created, err := planTime(e.doc.Created)
	if err != nil {
		return ownErr(err, "the creation time of the stopped make cannot be read again; nothing was written")
	}
	fingerprint, _, ok := files.ParseEncryptionKeyPath(e.path)
	if !ok {
		return ownf("the name of the backup is not in its form; nothing was written")
	}
	of := software.EncryptionKeyOf(r.state.Fingerprint, fingerprint, int(e.doc.Generation))
	check := func(k *software.EncryptionKey) error {
		if !k.Created.Equal(created) {
			return ownf("the file holds a key that was made at another time")
		}
		return of(k)
	}
	for i := 1; ; i++ {
		var pass []byte
		err := guardPrompt(func() (ge error) {
			pass, ge = r.in.Encryption.Prompts.BackupPassphrase(r.ctx, e.path, i > 1)
			return ge
		})
		// An entry that the rules refuse, as an empty line, is one of the tries.
		if err != nil && (r.ctx.Err() != nil || classifyEntry(err) != entryRule) {
			clear(pass)
			return r.answered(what, err)
		}
		if cerr := r.ctx.Err(); cerr != nil {
			clear(pass)
			return cerr
		}
		if err == nil {
			content, oerr := software.OpenEncryptionKey(pass, e.finishing, check)
			clear(pass)
			switch {
			case oerr == nil:
				sub, serr := openpgp.NewEncryptionSubkey(content.SecretKey.Value(), content.Created)
				content.Wipe()
				if serr != nil || sub.Fingerprint() != fingerprint {
					return refused(ReasonBackupWrong, "the backup %s does not hold the key that its name says", name)
				}
				e.sub = sub
				return nil
			case !errors.Is(oerr, software.ErrWrongPassphrase) && !errors.Is(oerr, software.ErrPassphrase):
				return refused(ReasonBackupWrong, "the file %s does not open as the backup of this key, of this generation", name)
			}
		}
		clear(pass)
		if i >= maxPassphraseTries {
			return &BackendError{Reasons: []string{ReasonWrongPassphrase},
				Msg: "that passphrase did not open the backup " + name + ", or the file is damaged; nothing was written; " +
					"if the passphrase is lost, raise encryption_generation: no card has that key"}
		}
		r.console.Err("that passphrase did not open the backup %s; %s left", name, plural(int64(maxPassphraseTries-i), "try", "tries"))
	}
}

// make is the make step of a make ([changeOp]): the key, unless it is that of a backup, the extension of the adopted key when the plan has one, and the
// binding, each signature counted in the journal before the next one is made.
func (e *encryptionRun) make(ctx context.Context, m *changeMaker) ([]byte, error) {
	if e.doc.Finishes == nil {
		m.tell.begin(LineMakeEncryptionKey, "")
		created, err := planTime(e.doc.Created)
		if err != nil {
			return nil, ownErr(err, "the creation time of the plan cannot be read")
		}
		if e.scalar, err = openpgp.GenerateEncryptionScalar(m.env.Rand); err != nil {
			return nil, ownErr(err, "the new key was not made")
		}
		if e.sub, err = openpgp.NewEncryptionSubkey(e.scalar, created); err != nil {
			return nil, ownErr(err, "the new subkey was not made")
		}
		m.tell.done()
	}
	var ext *openpgp.Extension
	if e.extend != nil {
		var err error
		if ext, err = e.extend.sign(ctx, m); err != nil {
			return nil, err
		}
	}
	s, err := m.next(ctx, files.KindSubkeyBinding, e.doc.Label)
	if err != nil {
		return nil, err
	}
	if m.announce != nil {
		if err := m.announce(PlanSubkey{Ends: e.doc.Ends}, e.sub.Fingerprint()); err != nil {
			return nil, err
		}
	}
	binding, err := openpgp.BindAdoptedEncryptionSubkey(nil, m.issuer, e.sub, m.plan.Time)
	if err != nil {
		return nil, ownErr(err, "the binding %d was not made", s.n)
	}
	if binding.Fingerprint() != e.sub.Fingerprint() {
		return nil, ownf("the binding %d is not of the new subkey", s.n)
	}
	if err := bindingVerifies(m.primary, binding, m.plan.Time); err != nil {
		return nil, ownErr(err, "the binding %d does not verify", s.n)
	}
	if err := m.count(s, binding.Signature()); err != nil {
		return nil, err
	}
	return m.merge(ctx, ext, binding)
}

// beforeBackupOrSet is the last look before a write of a make: the run was not cancelled, and no other command settled the attempt or moved the
// history meanwhile. A close of the attempt of a live run is seen here.
func (r *run) beforeBackupOrSet(e *encryptionRun) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if err := r.lookAgain(); err != nil {
		e.overtaken = r.ctx.Err() == nil
		return err
	}
	return nil
}

// sealBackup writes the backup of the new key and then reads it back from the disk, opens it with the passphrase and compares what it holds with what
// was sealed. A make that is finished writes none. It returns the step that failed.
func (r *run) sealBackup(e *encryptionRun, made *ChangeMade) (step string, err error) {
	defer e.wipe()
	// a run that finishes a stopped make has no such line, so nothing is told
	r.tell.begin(LineSealBackup, "")
	if err := r.beforeBackupOrSet(e); err != nil {
		return StepSeal, err
	}
	if e.doc.Finishes != nil {
		made.Checked = append(made.Checked, checkedBackupOpened)
		return "", nil
	}
	cert, certDigest := made.Certificate, made.CertificateSHA256
	if made.set != nil { // the published key's certificate holds the certification by the adopted key, which the block does not take
		own, _, err := openpgp.SplitCertifications(cert)
		if err != nil {
			return StepSeal, ownErr(err, "the new certificate does not split")
		}
		cert, certDigest = own, digestHex(own)
	}
	held, err := openpgp.ParseHeldDigest(certDigest)
	if err != nil {
		return StepSeal, ownErr(err, "the digest of the new certificate is not in its form")
	}
	block, err := openpgp.EncryptionSecretBlock(cert, held, e.scalar)
	if err != nil {
		return StepSeal, ownErr(err, "the block for GnuPG was not made")
	}
	content := &software.EncryptionKey{
		Primary: made.Fingerprint, Fingerprint: e.sub.Fingerprint(), Created: e.sub.Created(), Generation: int(e.doc.Generation), Ceremony: r.plan.Name,
		SecretKey: software.NewKeySecret(bytes.Clone(e.scalar)), OpenPGP: software.NewKeySecret(block),
	}
	defer content.Wipe()
	data, err := software.SealEncryptionKey(e.passphrase, content)
	if err != nil {
		return StepSeal, err
	}
	digest := files.Digest(data)
	path := files.EncryptionKeyPath(content.Fingerprint, digest)
	if path == "" {
		return StepSeal, ownf("the backup has no name")
	}
	for _, dir := range []string{"sealed", files.SealedEncryptionDir} {
		if err := r.ensureDir(dir); err != nil {
			return StepSeal, err
		}
	}
	e.path, e.sha256, e.file = path, digest, writeTried
	if err := r.in.Writer.WriteFile(path, data, sealedFileMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			e.file = notWritten
			return StepSeal, ownErr(err, "a file of the name %s stands already, and it was not changed", jsonset.EscapeExact(path))
		}
		return StepSeal, err
	}
	e.file, e.unopened = written, true
	back, err := fsx.ReadFile(r.in.Writer.FS, path)
	if err != nil {
		return StepReadBack, err
	}
	if files.Digest(back) != digest {
		e.misnamed = true
		return StepReadBack, ownf("the file on the disk is not the file that was sealed")
	}
	opened, err := software.OpenEncryptionKey(e.passphrase, back, software.EncryptionKeyOf(made.Fingerprint, content.Fingerprint, int(e.doc.Generation)))
	if err != nil {
		return StepReadBack, err
	}
	defer opened.Wipe()
	if !software.SameEncryptionKey(content, opened) {
		return StepReadBack, ownf("the file holds other content than what was sealed")
	}
	e.unopened = false
	made.Checked = append(made.Checked, checkedBackupSealed)
	r.console.Err("the backup of the new key is %s; the file was read back and opened", jsonset.EscapeExact(path))
	r.tell.done()
	return "", nil
}

// beforeMakeSet is the look before the trust set of a make: the bundle is as the run left it, and the backup that the record will list still holds
// its bytes.
func (r *run) beforeMakeSet(e *encryptionRun) error {
	if err := r.beforeBackupOrSet(e); err != nil {
		return err
	}
	return r.verifyDigest(e.path, e.sha256)
}

// verifyDigest reads the file at path back and holds it to the digest.
func (r *run) verifyDigest(path, digest string) error {
	got, err := fsx.ReadFile(r.in.Writer.FS, path)
	if err != nil {
		return fmt.Errorf("%s could not be read back: %w", path, err)
	}
	if files.Digest(got) != digest {
		return ownf("%s does not hold the bytes that it held", jsonset.EscapeExact(path))
	}
	return nil
}

// currentBackup reads the history as the next ceremony reads it: the current encryption key must be the backup of this one.
func (r *run) currentBackup(e *encryptionRun) error {
	insp, err := history.Inspect(r.ctx, r.in.Writer.FS)
	if err != nil {
		return ownErr(err, "the history cannot be read again")
	}
	facts, err := personalstate.ReadFacts(r.in.Writer.FS, insp.State)
	if err != nil {
		return ownErr(err, "the history does not give the encryption key")
	}
	if c := facts.Encryption.Current; c == nil || c.Path != e.path || c.SHA256 != e.sha256 {
		return ownf("the history does not give the backup of this ceremony as the current key")
	}
	return nil
}

// stands says what stands of the backup after a stop, for [run.changeStands]. It is "" for any run but a make.
func (e *encryptionRun) stands() string {
	if e == nil {
		return ""
	}
	path := jsonset.EscapeExact(e.path)
	switch {
	case e.doc.Finishes != nil:
		return "; the backup " + jsonset.EscapeExact(e.doc.Finishes.Path) + " of the stopped make stands, and this run wrote no backup"
	case e.file == notWritten:
		return "; no backup was written"
	case e.file == writeTried:
		return "; the backup " + path + " may or may not stand"
	}
	return "; the backup " + path + " stands"
}

// goOn is how to go on after a stop of a make, beside closing, which says that the attempt is closed with close and apply run again.
func (e *encryptionRun) goOn(closing string) string {
	path := jsonset.EscapeExact(e.path)
	switch {
	case e.overtaken:
		late := ""
		if e.file != notWritten {
			late = "; if it says that no record lists " + path + ", delete that file: nothing public holds its key"
		}
		return "another command may have changed the bundle during this run: run ritueel check history and read what it says" + late +
			"; then run ritueel status, close the attempt of this run if it is still open, and run ritueel apply again"
	case e.misnamed:
		return "the bytes of " + path + " do not fit its name, so close cannot list it: delete that file, then " + closing + ", with a new key"
	case e.unopened:
		return "nothing public holds the key of " + path + ", so you may delete that file before you close; " + closing +
			": without the file it makes a new key; with the file it finishes it, and if it does not open, raise encryption_generation in the root file"
	case e.doc.Finishes != nil || e.file == written:
		return closing + "; it finishes the backup: keep its passphrase"
	case e.file == writeTried:
		return closing + "; it finishes the backup if the file stands, and makes a new key if it does not"
	}
	return closing + "; it makes a new key"
}

// summaryLines are what the run of a make says after its record, beside what every change says.
func (e *encryptionRun) summaryLines() []string {
	lines := []string{
		fmt.Sprintf("encryption subkey %s: ends %s", e.sub.Fingerprint(), e.doc.Ends),
		"its backup is " + jsonset.EscapeExact(e.path),
		"write its passphrase down, apart from the bundle",
		"no card holds the key yet: do not import or publish the new certificate before a later apply has put it on a card",
	}
	if e.doc.Finishes == nil {
		lines = append(lines, copyBundleWords+": that file is the only copy of the key; "+commitLaterWords)
	}
	return lines
}

// compareBeforePublishing is the first step after a make under the published key: the steps that import and publish come only with the load.
func compareBeforePublishing() NextStep {
	return NextStep{NextCompareResult, "Compare the result with the plan on a second device. Do not import or publish the new certificate before a later apply has put the key on a card."}
}

// nextSteps are the steps of a change without the import and the publishing of the certificate: a program that has it encrypts to the new subkey, and
// no card holds the key yet. The load of the key on a card offers both.
func (e *encryptionRun) nextSteps(steps []NextStep) []NextStep {
	return slices.DeleteFunc(steps, func(s NextStep) bool { return s.Code == NextImportCertificate || s.Code == NextPublishOptional })
}
