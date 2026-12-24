package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of the run of an adoption that happens before an attempt is opened (record 0008, rule 5).
// Everything that can fail harmlessly fails here, with nothing written: a stop after the attempt opens leaves the bundle
// with an open attempt, and there is no command that closes it. The one thing that may be written is the plan folder
// of a direct apply, as for the first apply of a test root.

// ReasonWrongPassphrase is the reason code of an exported file that none of the passphrases that were tried opened
// (exit code 4). Nothing was written.
const ReasonWrongPassphrase = "wrong-passphrase"

// maxPassphraseTries is how many times a person is asked for a passphrase that was wrong or refused, when the source
// can be asked again.
const maxPassphraseTries = 3

// ReasonPassphraseRefused is the reason code of a new passphrase that was not given in a way that is accepted, after the
// last try: the two entries differed, or the rules of a passphrase refused it (exit code 4). Nothing was written.
const ReasonPassphraseRefused = "passphrase-refused"

// AdoptRunStore is the key store of the run of an adoption: what the make step uses, and the close that ends the run.
type AdoptRunStore interface {
	AdoptStore
	// CheckAdopted is the store's own check of an adopted key: it opens the key file, holds it to what is expected and signs once.
	CheckAdopted(ctx context.Context, label string, want software.Expect) error
	Close() error
}

var _ AdoptRunStore = (*software.Store)(nil)

// openAdoptStore is the key store of a run that was given no other: the software store in the passphrase mode over the
// key directory. Opening it writes nothing.
func openAdoptStore(keyDir, bundleDir string, src software.PassphraseSource) (AdoptRunStore, error) {
	if keyDir == "" || bundleDir == "" {
		return nil, &adoptFault{msg: "the key directory and the bundle folder are both needed for the key store; nothing was written"}
	}
	st, err := software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
	if err != nil {
		return nil, keyDirError(err)
	}
	return st, nil
}

// adoptionPrep is what the run of an adoption holds when everything before the attempt has passed: the verified plan, the
// key store and the session that gives it its passphrases, the plan that is in use, what confirmed it and the folder.
// The caller that goes on to the make step takes what it needs and calls [adoptionPrep.Release] when the run ends; the
// make step wipes the verified plan itself, and releasing it again does nothing more.
type adoptionPrep struct {
	// Verified is the plan, held to the exported file and the wanted files; [MakeAdoption] takes it.
	Verified *VerifiedAdoption
	// Store keeps the key, over Session, which remembers the passphrase of the exported file and the new one.
	Store   AdoptRunStore
	Session *software.Session
	// Confirmed is what confirmed the plan, as [AdoptMakeIn.Confirmed] takes it, and ConfirmedAt the time of the
	// confirmation.
	Confirmed   string
	ConfirmedAt string
	// Folder is the folder of the plan, written (direct apply) or adopted (saved plan).
	Folder *Folder

	once sync.Once
}

// Plan is the plan in use: the verified plan as its own bytes read, a new value on every call, so that nothing a caller
// changes in it reaches the run. It is nil for a value that holds no verified plan.
func (p *adoptionPrep) Plan() *PlanOut {
	if p == nil || p.Verified == nil {
		return nil
	}
	return p.Verified.Plan()
}

// Release wipes the verified plan, closes the store and clears and closes the session. It is for a caller that does not
// go on, and is safe to call more than once and on a value that holds only some of its parts. Each part happens whatever
// the others do: a store whose Close panics leaves the verified value wiped and the session closed and cleared, and the
// first panic is passed on after the others ran.
func (p *adoptionPrep) Release() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		var failure any
		part := func(f func()) {
			defer func() {
				if x := recover(); x != nil && failure == nil {
					failure = x
				}
			}()
			f()
		}
		part(func() {
			if p.Verified != nil {
				p.Verified.Wipe()
			}
		})
		part(func() {
			if p.Store != nil {
				_ = p.Store.Close()
			}
		})
		part(func() {
			if p.Session != nil {
				_ = p.Session.Close()
			}
		})
		if failure != nil {
			panic(failure)
		}
	})
}

// prepareAdoption is the run of an adoption up to the attempt, in this order, and nothing is written but the plan folder of a
// direct apply (step 9):
//
//  1. the state of the bundle ([run.judgeState]), the program that made a saved plan, and the copies of the wanted files
//     that the plan folder holds ([Folder.Adopt]);
//  2. the wanted files of the bundle as they are now ([Find]) must be the copies, else [ReasonWantedChanged]; what Find
//     leaves out is what the verification compares the plan with;
//  3. [VerifyAdoptionPlan]; from here the plan in use is the one that the verified value keeps;
//  4. the key directory ([CheckKeyDir]) and then the key store, opened over a session of one new passphrase;
//  5. the plan in words and its digest are shown, and 6. confirmed; nothing is asked of a person before that;
//  7. the passphrase of the exported file when it is protected, tried against the file (up to three times when the
//     source can be asked again, else once), and 8. the new passphrase, asked once through the session (up to three times
//     after two entries that differ or a passphrase that the rules refuse, when the source can be asked again);
//     After the passphrases the console is asked once more, and the input of the make step is checked again
//     ([checkAdoptionInput]: the clock against the plan, the store, the confirmation, the certificate), so that what a person's
//     time at the prompts can change is found while nothing is written;
//  9. the plan folder of a direct apply is written; 10. the state is judged again.
//
// For a saved plan its own clock bounds (the clock behind it, the plan too old, the end of the key passed) are judged before
// the wanted files are found, so that one fact has one reason at every moment; a direct apply has no plan yet at that point
// and keeps the refusal of the wanted file.
//
// A fault is returned with nothing released that the caller still needs: on every error and on a panic the value is released
// here (the verified plan wiped, the store and the session closed), so a caller that gets an error has nothing to clean up. An
// entry that was interrupted ends the run at once.
func (r *run) prepareAdoption() (prep *adoptionPrep, err error) {
	p := &adoptionPrep{}
	r.adopt = p
	// The value is released unless the run goes on: an error, and also a panic of a seam or of the source.
	ok := false
	defer func() {
		if !ok {
			p.Release()
			prep = nil
		}
	}()
	if err := r.beginAs(true); err != nil {
		return nil, err
	}
	if len(r.in.Export) == 0 {
		return nil, &adoptFault{msg: "there is no exported key file to run the adoption with; nothing was written"}
	}
	if isNilValue(r.in.Passphrases) {
		return nil, &adoptFault{msg: "there is no source of passphrases for the adoption; nothing was written"}
	}
	if err := r.stateAndCopies(); err != nil {
		return nil, err
	}
	if r.in.Saved {
		now, err := r.in.Env.now()
		if err != nil {
			return nil, err
		}
		if err := checkAdoptionClock(r.plan, now); err != nil {
			return nil, err
		}
	}
	found, err := r.liveWanted()
	if err != nil {
		return nil, err
	}
	v, err := VerifyAdoptionPlan(r.plan, r.in.Export, r.copies, found.LeavesOut, r.in.Env)
	if err != nil {
		return nil, err
	}
	p.Verified = v
	// From here the plan in use is the verified value's own copy, and nothing else.
	own := v.Plan()
	if own == nil {
		return nil, &adoptFault{msg: "the verified plan cannot be read again, so the run stopped; nothing was written"}
	}
	r.plan = own
	if err := r.openAdoptStore(p); err != nil {
		return nil, err
	}
	if err := r.show(); err != nil {
		return nil, err
	}
	if err := r.confirm(); err != nil {
		return nil, err
	}
	if err := r.checkConsole(); err != nil {
		return nil, err
	}
	p.Confirmed, p.ConfirmedAt = r.confirmedText, r.confirmed
	if err := r.askExportPassphrase(p); err != nil {
		return nil, err
	}
	if err := r.askNewPassphrase(p); err != nil {
		return nil, err
	}
	// The retry lines were printed after the first check of the console, and a person who took long may have met the end
	// of the plan: both are found here, while nothing is written.
	if err := r.checkConsole(); err != nil {
		return nil, err
	}
	if _, err := checkAdoptionInput(r.ctx, r.in.Env, p.Store, p.Verified, p.Confirmed, r.plan.Adoption.Label); err != nil {
		return nil, err
	}
	if err := r.writeFolder(); err != nil {
		return nil, err
	}
	p.Folder = r.folder
	if err := r.recheck(); err != nil {
		return nil, err
	}
	ok = true
	return p, nil
}

// stateAndCopies is step 1 of the run of an adoption and of a change of the adopted key: the state of the bundle, the program of a saved plan, and the
// copies of the wanted files.
func (r *run) stateAndCopies() error {
	if err := r.judgeState(); err != nil {
		return err
	}
	if r.in.Saved {
		if err := checkVersion(r.in.Env, r.plan); err != nil {
			return err
		}
	}
	folder, err := NewFolder(r.in.Writer, r.plan.Name)
	if err != nil {
		return err
	}
	r.folder = folder
	if !r.in.Saved {
		// The bytes are copied: the caller may change its own while a person types.
		r.copies = make([]wanted.File, len(r.in.Wanted))
		for i, f := range r.in.Wanted {
			f.Data = slices.Clone(f.Data)
			r.copies[i] = f
		}
		return nil
	}
	if r.copies, err = folder.Adopt(r.plan.JSON); err != nil {
		return fmt.Errorf("the plan folder is not the folder that the plan describes, and nothing was written: %w", err)
	}
	return nil
}

// liveWanted is step 2: Find runs now on the bundle, and the wanted files that it reads must be, byte for byte, the copies that
// the plan lists (for a saved plan, those of its folder). A change of a wanted file after the plan was made is
// [ReasonWantedChanged]. The refusals of Find itself are returned as they are.
func (r *run) liveWanted() (*Found, error) {
	f, err := Find(r.ctx, FindInput{FS: r.in.Writer.FS, Now: r.in.Env.Now})
	if err != nil {
		return nil, err
	}
	if !f.Adopts() || len(f.Wanted) != len(r.copies) {
		return nil, refused(ReasonWantedChanged, "the wanted files of the bundle no longer ask for the adoption that the plan describes")
	}
	byPath := make(map[string]wanted.File, len(r.copies))
	for _, c := range r.copies {
		byPath[c.Path] = c
	}
	for _, w := range f.Wanted {
		c, ok := byPath[w.Path]
		if !ok || string(c.Data) != string(w.Data) {
			return nil, refused(ReasonWantedChanged, "the wanted file %s is not the file that the plan was made from", jsonset.EscapeExact(w.Path))
		}
	}
	return f, nil
}

// openAdoptStore is step 4: the key directory is judged, and the store is opened over the session of the run. A session
// built with [software.ZeroIsChosen] gives the key file and every revocation file one new passphrase.
func (r *run) openAdoptStore(p *adoptionPrep) error {
	if err := CheckAdoptionKeyDir(r.in.KeyDir, r.in.BundleDir); err != nil {
		return plainBackend(err)
	}
	sess, err := software.NewSession(r.in.Passphrases, software.ZeroIsChosen)
	if err != nil {
		return &adoptFault{msg: "the session of passphrases cannot be made; nothing was written", err: err}
	}
	p.Session = sess
	open := r.in.OpenAdoptStore
	if open == nil {
		open = openAdoptStore
	}
	var st AdoptRunStore
	if err := guardAdopt(func() (e error) { st, e = open(r.in.KeyDir, r.in.BundleDir, sess); return e }); err != nil {
		return plainBackend(err)
	}
	if isNilValue(st) {
		return &adoptFault{msg: "the key store was not opened; nothing was written"}
	}
	p.Store = st
	// A store that does not give one new passphrase is refused now, before anything is asked of a person.
	return checkStoreGivesOneNewPassphrase(st)
}

// guardAdopt calls fn and turns a panic of it into a fault in plain words: a store that fails by a panic is the fault of that one.
func guardAdopt(fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = &adoptFault{msg: "the key store failed in an unexpected way; nothing was written"}
		}
	}()
	return fn()
}

// plainBackend shows a refusal of the key directory or of the key store with its own fixed reason in plain words: the name of the
// package that the refusal text begins with is cut off. The reasons and the kind of the error stay as they are. A fault that is no
// refusal (a key directory that cannot be checked) gets fixed words, with the operating system's own fault in words when the
// cause holds an error number, and keeps its cause for errors.Is; a fault that is plain already stays as it is.
func plainBackend(err error) error {
	var be *BackendError
	if errors.As(err, &be) {
		msg := be.Msg
		for _, prefix := range []string{"keydir: ", "software: ", "ceremony: "} {
			msg = strings.TrimPrefix(msg, prefix)
		}
		return &BackendError{Reasons: slices.Clone(be.Reasons), Msg: msg}
	}
	var af *adoptFault
	if errors.As(err, &af) {
		return err
	}
	msg := "the key directory cannot be checked, or the key store cannot be opened"
	if w := systemWords(err); w != "" {
		msg += ": " + w
	}
	return &adoptFault{msg: msg + "; nothing was written", err: err}
}

// tries is how many times a person may be asked for one passphrase.
func (r *run) tries() int {
	if r.in.PassphrasesAgain {
		return maxPassphraseTries
	}
	return 1
}

// adoptFault is a fault of the run of an adoption before its attempt: a fixed text for a person and the cause, which stays
// reachable with errors.Is and errors.As and is not part of the text.
type adoptFault struct {
	msg string
	err error
}

func (e *adoptFault) Error() string { return e.msg }
func (e *adoptFault) Unwrap() error { return e.err }

// ownf is a fault of the program in its own plain words.
func ownf(format string, args ...any) error { return &adoptFault{msg: fmt.Sprintf(format, args...)} }

// ownErr is a fault of the program in its own plain words, with the cause kept for errors.Is and errors.As and not shown.
func ownErr(cause error, format string, args ...any) error {
	return &adoptFault{msg: fmt.Sprintf(format, args...), err: cause}
}

// guardMake calls fn and turns a panic of it into a fault in plain words, for the steps of the make step.
func guardMake(what string, fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = &adoptFault{msg: "the " + what + " failed in an unexpected way (it panicked)"}
		}
	}()
	return fn()
}

// An entry that did not give a passphrase, by what a person is told.
type entryKind uint8

const (
	// entryInterrupted: the entry was interrupted, and the run ends at once.
	entryInterrupted entryKind = iota
	// entrySource: the source could not give the entry (a descriptor that cannot be read, that ends early or does not follow its
	// protocol, a terminal that fails, a context that ended); it is not a try.
	entrySource
	// entryMismatch: the two entries of a new passphrase differ.
	entryMismatch
	// entryRule: the rules of a passphrase refuse it.
	entryRule
	// entryWrong: the passphrase did not open the exported file.
	entryWrong
)

// classifyEntry tells what an entry that gave no passphrase is. Several faults of a descriptor wrap the sentinel of the rules of a
// passphrase without being one, so the faults of a source are told first, and a refusal of the rules is that only when the rule's
// own sentence is found. Which passphrase a rule refused is [ruleRole].
func classifyEntry(err error) entryKind {
	switch {
	case errors.Is(err, prompt.ErrInterrupted):
		return entryInterrupted
	case errors.Is(err, passfd.ErrProtocol), errors.Is(err, passfd.ErrTimeout), errors.Is(err, prompt.ErrRead),
		errors.Is(err, prompt.ErrNoEntry), errors.Is(err, prompt.ErrNotTerminal), errors.Is(err, prompt.ErrWrite):
		return entrySource
	case errors.Is(err, prompt.ErrMismatch):
		return entryMismatch
	case errors.Is(err, ErrExportPassphrase):
		return entryWrong
	}
	// A refusal of the rules is that only when the rule's own sentence is found: a descriptor that cannot be read or gives
	// nothing wraps the same sentinel, and is a fault of the source.
	if _, ok := software.RuleWords(err); ok {
		return entryRule
	}
	return entrySource
}

// ruleRole says which passphrase a rule refused, when the source knows: a descriptor is read and judged whole at the first ask, so
// the refusal of its second line, the new passphrase, comes up at the prompt of the passphrase of the exported file. ok is false
// for an entry that says nothing of it (a terminal asks for one passphrase at a time).
func ruleRole(err error) (role software.Role, ok bool) {
	var le *passfd.LineError
	if errors.As(err, &le) {
		return le.Role, true
	}
	return 0, false
}

// ruleWords is the words of the rule that refused a passphrase, as the rule says them: they hold no byte of the input. A text
// that is not a rule's own words is replaced by a fixed sentence.
func ruleWords(err error) string {
	if w, ok := software.RuleWords(err); ok && len(w) <= 120 && printableASCII(w) {
		return w
	}
	return "the passphrase does not follow the rules"
}

// entryStop is the error of an entry that is not a try: an interrupt ends the run at once, and a fault of the source says so.
func entryStop(what string, kind entryKind, err error) error {
	if kind == entryInterrupted {
		return &adoptFault{msg: "the entry of " + what + " was interrupted, so the run stopped; nothing was written", err: err}
	}
	return &adoptFault{msg: what + " could not be read from its source, so the run stopped; nothing was written", err: err}
}

// askExportPassphrase is step 7: for a protected export the passphrase is asked and tried against the file, before anything
// is written. A try that failed makes the session forget it, and the person is asked again while tries are left; the last
// failure is the refusal wrong-passphrase.
func (r *run) askExportPassphrase(p *adoptionPrep) error {
	n := r.tries()
	const what = "the passphrase of the exported file"
	for i := 1; ; i++ {
		_, err := p.Verified.CheckExportPassphrase(r.ctx, p.Session, p.Confirmed)
		if err == nil {
			return nil
		}
		kind := classifyEntry(err)
		if kind != entryWrong && kind != entryRule {
			return entryStop(what, kind, err)
		}
		if role, ok := ruleRole(err); kind == entryRule && ok && role == software.Choose {
			// The descriptor judged both of its lines at once: this is the refusal of the new passphrase.
			return &BackendError{Reasons: []string{ReasonPassphraseRefused}, Msg: "the new passphrase is not accepted: " + ruleWords(err) + ", so the run stopped; nothing was written"}
		}
		if ferr := p.Session.Forget(software.Import); ferr != nil {
			return ferr
		}
		said := "that passphrase did not open the exported file"
		if kind == entryRule {
			said = "that passphrase is not accepted: " + ruleWords(err)
		}
		if i >= n {
			return &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: said + ", or the file is damaged; nothing was written, and the key directory is as it was"}
		}
		r.console.Err("%s; %s left", said, plural(int64(n-i), "try", "tries"))
	}
}

// askNewPassphrase is step 8: the new passphrase is asked once through the session, which remembers it for the make step.
// Two entries that differ, or a passphrase that the rules refuse, ask again while tries are left; the last failure is the
// refusal passphrase-refused. Every copy that is held is cleared.
func (r *run) askNewPassphrase(p *adoptionPrep) error {
	n := r.tries()
	const what = "the new passphrase"
	for i := 1; ; i++ {
		pass, err := p.Session.Passphrase(r.ctx, software.Purpose{Label: r.plan.Adoption.Label, File: software.FileOpenPGP, Role: software.Choose})
		clear(pass)
		if err == nil {
			return nil
		}
		kind := classifyEntry(err)
		if kind != entryMismatch && kind != entryRule {
			return entryStop(what, kind, err)
		}
		if role, ok := ruleRole(err); kind == entryRule && ok && role == software.Import {
			return &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: "the passphrase of the exported file is not accepted: " + ruleWords(err) + ", so the run stopped; nothing was written"}
		}
		said := "the two entries of the new passphrase differ"
		if kind == entryRule {
			said = "the new passphrase is not accepted: " + ruleWords(err)
		}
		if i >= n {
			return &BackendError{Reasons: []string{ReasonPassphraseRefused}, Msg: said + ", so the run stopped; nothing was written"}
		}
		r.console.Err("%s; %s left", said, plural(int64(n-i), "try", "tries"))
	}
}
