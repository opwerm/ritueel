package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of the run of a change of the adopted key that happens before its attempt is opened: a second or later ceremony of a personal
// bundle. The run is one for every change; what differs from one change to the next is its [changeOp]. Everything that can fail harmlessly fails here:
// the key file is opened with its passphrase before the attempt, so that a wrong passphrase leaves no attempt behind.

// MaxChangePlanAge is the oldest that a plan of a change of the adopted key may be when it is run, as for an adoption ([MaxAdoptionPlanAge]): its
// signatures are dated at its ceremony time.
const MaxChangePlanAge = MaxAdoptionPlanAge

// ChangeStore is the key store of the run of a change: it opens the adopted key and writes nothing.
type ChangeStore interface {
	// OpenAdopted opens the key file of the adopted key, asks its session for the passphrase, and holds the key to what is expected.
	OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error)
	Close() error
}

var _ ChangeStore = (*software.Store)(nil)

// openChangeStore is the key store of a run that was given no other: the software store in the passphrase mode over the key directory of the adoption.
func openChangeStore(keyDir, bundleDir string, src software.PassphraseSource) (ChangeStore, error) {
	st, err := software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
	if err != nil {
		return nil, restoreBackend(err)
	}
	return st, nil
}

// changeOp is one kind of change of the adopted key, for the run: the plan as this program makes it from the bundle now, and the work of its make step.
// A new kind of change brings its own plan, its own word in applies, and a function that makes this value.
type changeOp struct {
	// plan is the plan made again; its bytes must be those that the person confirms.
	plan *PlanOut
	// key is the adopted key as its kept certificate reads, which every signature of the change is made from.
	key *openpgp.ForeignKey
	// make signs what the plan lists, each signature counted in the journal before the next one is made ([changeMaker.count]), and returns the new
	// certificate, which holds the old one.
	make func(ctx context.Context, m *changeMaker) (cert []byte, err error)
	// found is what the plan was made from, and bound the plan with what its signatures are made from.
	found *Found
	bound *boundPlan
	// enc is the make of an encryption key, nil for any other change.
	enc *encryptionRun
	// revoke is the revocation of a card, nil for any other change.
	revoke *cardPlan
	// renewal is a renewal, nil for any other change.
	renewal *renewalPlanned
}

// records are the requests as the record holds them; a change with no request has none.
func (o *changeOp) records() []files.RecordRequest {
	if o.bound == nil {
		return nil
	}
	return o.bound.records()
}

// changePrep is what the run of a change holds when everything before the attempt has passed.
type changePrep struct {
	op      *changeOp
	store   ChangeStore
	session *software.Session
	key     *software.AdoptedKey
	// card is the card of a plan with births, nil for any other plan, and sealed the current sealed file of that card.
	card   *cardRun
	sealed *cardSealed
	// root is the signer of the root card when the published key signs; store, session and key are then nil.
	root *RootSigner
	// cloud is the session of a plan that binds a signing key in the cloud key service, nil for any other plan.
	cloud *cloudKeyRun
	once  sync.Once
}

// release wipes the opened key, closes the store and clears the session. It is safe on a value that holds only some of its parts, and a second call does
// nothing; each part happens whatever the others do.
func (p *changePrep) release() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		defer func() {
			if p.session != nil {
				_ = p.session.Close()
			}
		}()
		defer func() {
			if p.store != nil {
				_ = p.store.Close()
			}
		}()
		defer func() {
			if p.card != nil {
				_ = p.card.card.Done()
			}
		}()
		defer func() {
			if p.root != nil {
				p.root.Release()
			}
		}()
		if p.op != nil {
			p.op.enc.wipe()
		}
		if p.key != nil {
			_ = p.key.Close()
		}
	})
}

// prepareChange is the run of a change up to the attempt, in this order; nothing is written but the plan folder of a direct apply (step 8):
//
//  1. the state of the bundle ([run.judgeState]): one completed adoption, no open attempt, the end of the history and the trust set that the plan names;
//  2. the program and the age of the plan, and the copies of the wanted files of a saved plan;
//  3. the wanted files and the requests as they are now must be those of the plan ([ReasonWantedChanged], [ReasonPlanStale]), and the plan that this
//     program makes from them at the ceremony time of the plan must be the plan, byte for byte ([ReasonPlanDiffers]). What is signed later comes from
//     the plan made here, and from no field that was read from a file;
//  4. the key directory, which must hold the key file of the adopted key, and the key store;
//  5. for a plan with births, the sealed file of the card is found and read ([run.findCardSealed]), the card is opened, checked and each slot held to
//     the plan ([run.openCard]); the plan in words and its digest are shown, with the sealed file that the Admin PIN is read from, and 6. confirmed;
//  7. the key file is opened with its passphrase (up to three times when the source can be asked again) and held to the certificate; for a plan with
//     births the sealed file is opened for the Admin PIN, the user PIN is asked and both are verified ([run.unlockCard]); the clock and the console
//     are looked at again, since a person took time;
//  8. the plan folder of a direct apply is written, and 9. the state is judged again.
//
// For a signing key in the cloud key service the session of the admin role is looked at before the plan is shown and again before step 8.
//
// When the published key signs, no key directory and no key file is used. Step 7 is then: the PIN of the root card is
// proven and the card closed, and only then the day card of a plan with births is opened, checked and unlocked.
//
// On every error the opened key, the store and the session are released here.
func (r *run) prepareChange() (prep *changePrep, err error) {
	p := &changePrep{}
	r.change = p
	ok := false
	defer func() {
		if !ok {
			p.release()
			prep = nil
		}
	}()
	if err := r.beginKind(kindChange); err != nil {
		return nil, err
	}
	if r.plan.MakesEncryptionKey() {
		if err := r.beginMake(); err != nil {
			return nil, err
		}
	}
	if r.plan.RevokesCard() && r.in.Saved {
		return nil, &adoptFault{msg: "the plan of the revocation of a card is made and confirmed in one command, ritueel revoke --card, and is not run from a folder; nothing was written"}
	}
	if r.plan.NamesKeys() && r.in.Saved {
		return nil, &adoptFault{msg: "the plan that " + namedDoes(r.plan) + " day-to-day keys is made and confirmed in one command, " + r.plan.namedCommand() + ", and is not run from a folder; nothing was written"}
	}
	makes := r.plan.MakesKeys()
	if makes && (isNilValue(r.in.OpenCard) || isNilValue(r.in.CardUserPIN)) {
		return nil, ownf("there is no way to open the card or to ask for its user PIN, and the plan has a card make a key; nothing was written")
	}
	// without a signature neither a root card nor a key file is opened
	under, byFile := r.underRoot(), r.opensKeyFile()
	if byFile && isNilValue(r.in.Passphrases) {
		return nil, ownf("there is no source of passphrases for the key file; nothing was written")
	}
	if under && isNilValue(r.in.RootSign.Prompts) {
		return nil, ownf("there is no way to ask for the PIN of the root card; nothing was written")
	}
	if err := r.stateAndCopies(); err != nil {
		return nil, err
	}
	if err := r.checkChangeClock(); err != nil {
		return nil, err
	}
	if p.op, err = r.planAgain(); err != nil {
		return nil, err
	}
	r.plan = p.op.plan
	if byFile {
		if err := r.openChangeStore(p); err != nil {
			return nil, err
		}
	}
	if makes {
		if err := r.findCardSealed(p); err != nil {
			return nil, err
		}
		if !under {
			if err := r.openCard(p); err != nil {
				return nil, err
			}
		}
	}
	if p.op.enc != nil {
		if err := r.readCandidate(p.op.enc); err != nil {
			return nil, err
		}
	}
	if err := r.lookCloudKey(p); err != nil {
		return nil, err
	}
	if err := r.show(); err != nil {
		return nil, err
	}
	if p.cloud != nil {
		r.console.Err("the session in the cloud key service: %s", jsonset.EscapeExact(p.cloud.session))
	}
	if r.plan.SignsNothing() {
		r.limitShown = false // the words of a plan that uses no key hold no accepted limit
	}
	if p.sealed != nil {
		r.console.Err("the Admin PIN of the card is not typed: it is read from the sealed file at %s", jsonset.EscapeExact(p.sealed.path))
	}
	r.cardNotes(p)
	if err := r.confirm(); err != nil {
		return nil, err
	}
	if err := r.checkConsole(); err != nil {
		return nil, err
	}
	if under {
		if err := r.proveRoot(p); err != nil {
			return nil, err
		}
		if makes {
			if err := r.openCard(p); err != nil {
				return nil, dayCardWords(p.sealed.card, err)
			}
			r.cardNotes(p)
			// no key file is open here, so the passphrase of the sealed file is always asked, ahead of the user PIN
			r.console.Err("next is the day card %s: first the passphrase of its sealed file, then its user PIN", jsonset.EscapeExact(p.sealed.card))
		}
	} else if byFile {
		if err := r.openAdoptedKey(p); err != nil {
			return nil, err
		}
	}
	if makes {
		if err := r.unlockCard(p); err != nil {
			if under {
				err = dayCardWords(p.sealed.card, err)
			}
			return nil, err
		}
	}
	if p.op.enc != nil {
		if err := r.askBackup(p); err != nil {
			return nil, err
		}
	}
	if err := p.cloud.sameSession(r.ctx); err != nil {
		return nil, err
	}
	if err := r.checkConsole(); err != nil {
		return nil, err
	}
	if err := r.checkChangeClock(); err != nil {
		return nil, err
	}
	if err := r.writeFolder(); err != nil {
		return nil, err
	}
	if err := r.recheck(); err != nil {
		return nil, err
	}
	ok = true
	return p, nil
}

// opensKeyFile reports whether the run opens the key file of the adopted key: that key signs what the plan says.
func (r *run) opensKeyFile() bool { return !r.underRoot() && !r.plan.SignsNothing() }

// cardNotes says what the look at the open card adds to the words of the plan.
func (r *run) cardNotes(p *changePrep) {
	if p.card != nil {
		for _, note := range p.card.notes {
			r.console.Err("%s", note)
		}
	}
}

// checkChangeClock holds the clock to the plan: not behind its ceremony time, and not more than [MaxChangePlanAge] after it. The end of the key needs no
// look: after the ceremony the key lasts at least as long as the subkeys of the plan.
func (r *run) checkChangeClock() error {
	now, err := r.in.Env.now()
	if err != nil {
		return err
	}
	p := r.plan
	switch {
	case now.Before(p.Time):
		return refused(ReasonClockBehind, "the clock shows %s, which is before the ceremony time of the plan, %s", timeText(now), timeText(p.Time))
	case now.Sub(p.Time) > MaxChangePlanAge:
		return refused(ReasonPlanTooOld, "the plan was made at %s and the clock shows %s, which is more than %d hours later; make the plan again", timeText(p.Time), timeText(now), int(MaxChangePlanAge/time.Hour))
	}
	return nil
}

// changeKeyFacts are the facts of the adopted key that the plan of every change says; end is its end after the ceremony.
type changeKeyFacts struct {
	label, fingerprint, certSHA256, end string
}

// changeKey returns the facts of the adopted key of the plan of a change, whatever the change is; it is empty for any other plan.
func (p *PlanOut) changeKey() changeKeyFacts {
	// the plan of a make names the new end of the key only when it extends it
	if p.MakesEncryptionKey() {
		k := p.EncryptionKey
		end := ""
		if k.Extension != nil {
			end = k.Extension.End
		}
		return changeKeyFacts{label: k.Label, fingerprint: k.Fingerprint, certSHA256: k.CertificateSHA256, end: end}
	}
	if p.Binds() {
		return changeKeyFacts{label: p.Bindings.Label, fingerprint: p.Bindings.Fingerprint, certSHA256: p.Bindings.CertificateSHA256, end: p.Bindings.endAfter()}
	}
	if p.ChangesSubkeys() {
		k := p.revocations()
		return changeKeyFacts{label: k.Label, fingerprint: k.Fingerprint, certSHA256: k.CertificateSHA256}
	}
	if p.Renews() {
		// the plan of a renewal names the certificate by the record that it follows, and no digest; its end is the new
		// one of the key, when the renewal extends the key
		end := ""
		for _, item := range p.Plan.Renewal.Items {
			if strings.HasPrefix(item.Object, renewalRootPrefix) {
				end = item.Ends
			}
		}
		return changeKeyFacts{label: p.Plan.Root.Label, fingerprint: p.Plan.Root.OpenPGP, end: end}
	}
	return changeKeyFacts{}
}

// changeSignature is one signature of the plan of a change, as the journal names it.
type changeSignature struct {
	n                  int64
	kind, subject, tbs string
}

// changeSignatures are the signatures of the plan of a change, in the order of n, whatever the change is.
func (p *PlanOut) changeSignatures() []changeSignature {
	if !p.ChangesKey() {
		return nil
	}
	out := make([]changeSignature, 0, len(p.BindSignatures))
	for _, s := range p.BindSignatures {
		out = append(out, changeSignature{n: s.N, kind: s.Kind, subject: s.Subject, tbs: s.TBSSHA256})
	}
	return out
}

// planAgain is step 3: the wanted files and the requests of the bundle are read now, held to the plan, and the plan is made again from them.
func (r *run) planAgain() (*changeOp, error) {
	if r.plan.ChangesSubkeys() {
		return r.revocationAgain()
	}
	if r.plan.Renews() {
		return r.renewalAgain()
	}
	f, err := Find(r.ctx, FindInput{FS: r.in.Writer.FS, Now: r.in.Env.Now})
	if err != nil {
		return nil, err
	}
	if f.Renews() {
		return nil, refused(ReasonWantedChanged, "%s", renewalFirstOfSaved)
	}
	if err := sameWanted(f.Wanted, r.copies); err != nil {
		return nil, err
	}
	// the plan is made at the ceremony time of the plan and by the program that it names: a saved plan of another program was refused before
	t, program := r.plan.Time, r.plan.Program
	at := Env{
		Now:  func() time.Time { return t },
		Self: func() (buildinfo.Program, error) { return program, nil },
		// a signing key in the cloud key service whose request stands is read again
		Cloud: r.in.Env.Cloud,
	}
	var op *changeOp
	switch {
	case r.plan.Binds() && f.Binds():
		if err := sameInputs(r.plan, f); err != nil {
			return nil, err
		}
		b, err := makeBindingPlan(r.ctx, f, r.in.Change, at)
		if err != nil {
			return nil, err
		}
		op = b.op()
		op.found, op.bound = f, b
	case r.plan.MakesEncryptionKey() && f.MakesEncryptionKey():
		e, err := makeEncryptionPlan(f, at)
		if err != nil {
			return nil, err
		}
		enc := &encryptionRun{doc: e.out.EncryptionKey, extend: e.extend}
		op = &changeOp{plan: e.out, key: e.key, make: enc.make, found: f, enc: enc}
	default:
		return nil, refused(ReasonWantedChanged, "the bundle no longer asks for the change that the plan describes")
	}
	if !bytes.Equal(op.plan.JSON, r.plan.JSON) || op.plan.SHA256 != r.plan.SHA256 {
		return nil, refused(ReasonPlanDiffers, "the plan is not the plan that this program makes from the bundle at the ceremony time of the plan; make the plan again")
	}
	return op, nil
}

// renewalFirstOfSaved is the refusal of a saved plan of another change once a due renewal goes first.
const renewalFirstOfSaved = "a renewal is due and goes first, so this older plan is not run: run ritueel apply, which renews, and then ritueel apply again " +
	"for the change that this plan describes; nothing was written"

// sameWanted holds the wanted files that Find used now to the copies that the plan was made from: the same paths and the same bytes.
func sameWanted(now, copies []wanted.File) error {
	if len(now) != len(copies) {
		return refused(ReasonWantedChanged, "the wanted files of the bundle no longer ask for the change that the plan describes")
	}
	byPath := make(map[string]wanted.File, len(copies))
	for _, c := range copies {
		byPath[c.Path] = c
	}
	for _, w := range now {
		if c, ok := byPath[w.Path]; !ok || !bytes.Equal(c.Data, w.Data) {
			return refused(ReasonWantedChanged, "the wanted file %s is not the file that the plan was made from", jsonset.EscapeExact(w.Path))
		}
	}
	return nil
}

// sameInputs holds the files of the requests as they were read now to the inputs of the plan: a request that changed after the plan was made makes the
// plan stale (docs/reference/ceremony-record.md, "A plan is bound to the state it was made against").
func sameInputs(p *PlanOut, f *Found) error {
	now := map[string]string{}
	for _, b := range f.binds {
		if b.request == nil {
			continue
		}
		for suffix, data := range b.request.Files {
			now[requestPath(b.request.Stem, suffix)] = files.Digest(data)
		}
	}
	for _, in := range p.Plan.Inputs {
		if now[in.Path] != in.SHA256 {
			return refused(ReasonPlanStale, "the request file %s is not the file that the plan was made from", jsonset.EscapeExact(in.Path))
		}
		delete(now, in.Path)
	}
	if len(now) > 0 {
		return refused(ReasonPlanStale, "a request holds a file that the plan was not made from")
	}
	return nil
}

// adoptedKeyFile is the name of the key file of an adopted key in the key directory.
func adoptedKeyFile(label string) string { return label + ".openpgp.key.age" }

// adoptedRevocationFile is the name of the stored revocation of an adopted key for the reason, in the key directory.
func adoptedRevocationFile(label, reason string) string {
	return label + ".revocation." + reason + ".pgp.age"
}

// openChangeStore is step 4: the key directory must hold the key file of the adopted key, and the store is opened over a session that asks for its
// passphrase once.
func (r *run) openChangeStore(p *changePrep) error {
	if err := CheckChangeKeyDir(r.in.KeyDir, r.in.BundleDir, r.plan.changeKey().label); err != nil {
		return plainBackend(err)
	}
	sess, err := software.NewSession(r.in.Passphrases, software.ZeroIsRemembered)
	if err != nil {
		return ownErr(err, "the session of passphrases cannot be made; nothing was written")
	}
	p.session = sess
	open := r.in.OpenChangeStore
	if open == nil {
		open = openChangeStore
	}
	var st ChangeStore
	if err := guardAdopt(func() (e error) { st, e = open(r.in.KeyDir, r.in.BundleDir, sess); return e }); err != nil {
		return plainBackend(err)
	}
	if isNilValue(st) {
		return ownf("the key store was not opened; nothing was written")
	}
	p.store = st
	return nil
}

// openAdoptedKey is step 7: the key file is opened with its passphrase and held to the certificate of the bundle. A person at a terminal is asked again
// after a passphrase that did not open the file.
func (r *run) openAdoptedKey(p *changePrep) error {
	st := r.state // for a revocation by the adopted key, the judgement put that key's facts here
	want := software.Expect{Fingerprint: st.Fingerprint, Created: st.Created, Cert: st.Certificate}
	const what = "the passphrase of the key file"
	n := r.tries()
	for i := 1; ; i++ {
		var key *software.AdoptedKey
		err := guardAdopt(func() (e error) { key, e = p.store.OpenAdopted(r.ctx, st.Label, want); return e })
		if err == nil && key != nil {
			p.key = key
			if key.Fingerprint() != st.Fingerprint || !key.Created().Equal(st.Created) {
				return &BackendError{Reasons: []string{ReasonKeyFile}, Msg: "the key file holds another key than the adopted one; nothing was written"}
			}
			return nil
		}
		var said string
		switch {
		case err == nil:
			return ownf("the key store opened no key; nothing was written")
		case errors.Is(err, software.ErrWrongPassphrase):
			said = "that passphrase did not open the key file"
		case classifyEntry(err) == entryRule:
			said = "that passphrase is not accepted: " + ruleWords(err)
		default:
			return changeKeyError(what, "the key file "+adoptedKeyFile(st.Label), err)
		}
		if ferr := p.session.Forget(software.KeyFile); ferr != nil {
			return ferr
		}
		if i >= n {
			return &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: said + ", or the file is damaged; nothing was written, and the key directory is as it was"}
		}
		r.console.Err("%s; %s left", said, plural(int64(n-i), "try", "tries"))
	}
}

// changeKeyError is the error of a key file that did not open for another reason than its passphrase: a refusal of the file or of the key directory is a
// refusal of the key store (exit code 4), and anything else is a fault of the source of the passphrase. what names the passphrase and file the file.
func changeKeyError(what, file string, err error) error {
	back := func(reason, msg string) error {
		return &BackendError{Reasons: []string{reason}, Msg: msg + "; nothing was written"}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return back(ReasonKeyFile, "the key directory does not hold "+file)
	case errors.Is(err, fs.ErrPermission):
		return back(ReasonKeyDir, "the key directory cannot be read: permission was denied")
	case errors.Is(err, software.ErrOtherKey):
		return back(ReasonKeyFile, file+" holds another key than the adopted one")
	case errors.Is(err, software.ErrWrongMode):
		return back(ReasonKeyFile, file+" is a file of a test root, not an encrypted file of the key store")
	case errors.Is(err, software.ErrKeyFile):
		return back(ReasonKeyFile, file+" is not of the form that ritueel keeps, or is damaged")
	case errors.Is(err, software.ErrKeyDir):
		return back(ReasonKeyDir, "the key directory is refused")
	}
	var own *adoptFault
	if errors.As(err, &own) {
		return err
	}
	return entryStop(what, classifyEntry(err), err)
}

// judgeChangeState is the part of [run.judgeState] for the plan of a change: the bundle holds one completed adoption, the files of its key are what the
// newest completed record says, the certificate is the one that the plan names, and the number of the next trust set is the plan's. A plan that does not
// fit is stale. It keeps the verified state of the key for the run.
func (r *run) judgeChangeState(st *personalstate.State, phase personalstate.Phase, facts *personalstate.Facts) error {
	k := r.plan.changeKey()
	// an earlier key revokes an old card while the published key is the active one
	if r.plan.underEarlier() && st != nil {
		st = st.EarlierState(k.fingerprint)
	}
	// the published key may be renewed alone, which the plan does not tell from a visit of the standby
	r.plan.ofPublished = st != nil && st.Label == k.label && st.Fingerprint == k.fingerprint
	visit := r.plan.renewsStandby()
	switch {
	case !phase.HoldsKey() || st == nil:
		return refused(ReasonPlanStale, "the plan changes an adopted key, and the bundle holds none")
	case st.NoEarlierKey && r.opensKeyFile():
		return refused(ReasonPlanStale, "the plan changes a key with its key file, and the bundle holds only keys that were born on root cards")
	case visit && standbyKey(st, k.label, k.fingerprint) == nil:
		return refused(ReasonPlanStale, "the plan extends a standby key that the bundle does not hold as its standby")
	case !visit && (st.Label != k.label || st.Fingerprint != k.fingerprint || !r.plan.Renews() && st.CertificateSHA256 != k.certSHA256):
		return refused(ReasonPlanStale, "the plan was made against another certificate of the adopted key than the one that the bundle holds")
	case r.plan.Plan.TrustSequence == nil || *r.plan.Plan.TrustSequence != facts.NextSequence():
		return refused(ReasonPlanStale, "the number of the trust set that the plan writes is not the next number of the bundle")
	}
	r.state, r.changeFacts = st, facts
	return nil
}

// sameSignatures says that what was made is what the plan lists: the number, the kind and the subject of each signature.
func sameSignatures(planned []changeSignature, made []MadeAdoptSignature) bool {
	return slices.EqualFunc(planned, made, func(p changeSignature, m MadeAdoptSignature) bool {
		return p.n == m.N && p.kind == m.Kind && p.subject == m.Subject
	})
}

// wroteNothingMore says what a run did not do after it wrote its plan folder and before its attempt: an adoption and a first apply make a key, and a
// change signs with one that exists.
func (r *run) wroteNothingMore() string {
	folder := jsonset.EscapeExact(r.plan.Name)
	if r.change != nil {
		return fmt.Sprintf("; this run wrote the plan folder history/%s before it found this, and wrote no attempt and signed nothing", folder)
	}
	return fmt.Sprintf("; this run wrote the plan folder history/%s before it found this, and wrote no attempt and made no key", folder)
}
