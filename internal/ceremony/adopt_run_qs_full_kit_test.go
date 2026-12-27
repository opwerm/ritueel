package ceremony_test

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"sync"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	gecdh "github.com/ProtonMail/go-crypto/openpgp/ecdh"
	gecdsa "github.com/ProtonMail/go-crypto/openpgp/ecdsa"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
)

// The kit of the tests of the whole run of an adoption, after its attempt. The names start with qs.

// qsFSState counts the calls of the bundle's file system, changing calls from the start and reads from the creation of the
// attempt, and makes the nth call of a kind fail with an error of the test's choice, corrupt the nth write, or tell a hook.
type qsFSState struct {
	mu        sync.Mutex
	writes    int
	reads     int
	armed     bool
	kind      string // "write" or "read"
	at        int
	err       error
	corruptAt int
	data      int
	fired     string
	log       []string
	onOp      func(kind, desc string, n int)
	// onAny sees every call, also the reads before the attempt, which are not counted.
	onAny func(kind, desc string)
	// flip is a part of a path and the number of the read of such a file (after the attempt) whose bytes have the first one changed.
	flip     string
	flipAt   int
	flipSeen int
	// rdPart and rdErr make the reads of a file whose path ends so fail, once a fault has fired (the look of a stop at a file).
	rdPart string
	rdErr  error
	// flipTo, when it is set, makes the changed bytes instead of changing the first one.
	flipTo func([]byte) []byte
}

func (s *qsFSState) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes, s.reads, s.armed, s.fired, s.log, s.data = 0, 0, false, "", nil, 0
}

func (s *qsFSState) op(kind, desc string) error {
	s.mu.Lock()
	if h := s.onAny; h != nil {
		s.mu.Unlock()
		h(kind, desc)
		s.mu.Lock()
	}
	if kind == "read" && !s.armed {
		s.mu.Unlock()
		return nil
	}
	var n int
	if kind == "write" {
		s.writes++
		n = s.writes
	} else {
		s.reads++
		n = s.reads
	}
	s.log = append(s.log, kind+" "+desc)
	fire := s.kind == kind && s.at == n && s.fired == ""
	if fire {
		s.fired = kind + " " + desc
	}
	hook, err := s.onOp, s.err
	s.mu.Unlock()
	if hook != nil {
		hook(kind, desc, n)
	}
	if fire {
		return err
	}
	return nil
}

func (s *qsFSState) arm() { s.mu.Lock(); s.armed = true; s.mu.Unlock() }

// readFault is the error of a read of the file that the test made unreadable, after the first fault.
func (s *qsFSState) readFault(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rdPart != "" && s.fired != "" && strings.HasSuffix(path, s.rdPart) {
		return s.rdErr
	}
	return nil
}

// flipHere says that this read is the one whose bytes are changed.
func (s *qsFSState) flipHere(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flip == "" || !s.armed || !strings.Contains(path, s.flip) {
		return false
	}
	s.flipSeen++
	return s.flipSeen == s.flipAt
}

func (s *qsFSState) isArmed() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.armed }

// ops are the calls that were counted, as "write ..." and "read ...".
func (s *qsFSState) ops() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.log) }

func (s *qsFSState) corrupt() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data++
	return s.corruptAt > 0 && s.data == s.corruptAt
}

type qsFS struct {
	in   fsx.FS
	st   *qsFSState
	path string
}

func (f *qsFS) at(name string) string {
	if f.path == "" {
		return name
	}
	return f.path + "/" + name
}

func (f *qsFS) OpenDir(name string) (fsx.FS, error) {
	if err := f.st.op("read", "open "+f.at(name)); err != nil {
		return nil, err
	}
	d, err := f.in.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &qsFS{in: d, st: f.st, path: f.at(name)}, nil
}

func (f *qsFS) Mkdir(name string, perm fs.FileMode) error {
	if err := f.st.op("write", "mkdir "+f.at(name)); err != nil {
		return err
	}
	return f.in.Mkdir(name, perm)
}

func (f *qsFS) CreateExcl(name string, perm fs.FileMode) (fsx.File, error) {
	if err := f.st.op("write", "create "+f.at(name)); err != nil {
		return nil, err
	}
	file, err := f.in.CreateExcl(name, perm)
	if err != nil {
		return nil, err
	}
	return &qsFile{File: file, st: f.st, path: f.at(name)}, nil
}

func (f *qsFS) RenameNoReplace(oldName, newName string) error {
	if err := f.st.op("write", "rename "+f.at(newName)); err != nil {
		return err
	}
	err := f.in.RenameNoReplace(oldName, newName)
	if err == nil && newName == "attempt.json" {
		f.st.arm()
	}
	return err
}

func (f *qsFS) Sync() error {
	if err := f.st.op("write", "sync-dir "+f.path); err != nil {
		return err
	}
	return f.in.Sync()
}

func (f *qsFS) ReadFile(name string) ([]byte, error) {
	if err := f.st.op("read", "read "+f.at(name)); err != nil {
		return nil, err
	}
	if rerr := f.st.readFault(f.at(name)); rerr != nil {
		return nil, rerr
	}
	data, err := f.in.ReadFile(name)
	if err == nil && len(data) > 0 && f.st.flipHere(f.at(name)) {
		if f.st.flipTo != nil {
			data = f.st.flipTo(bytes.Clone(data))
		} else {
			data = bytes.Clone(data)
			data[0] ^= 1
		}
	}
	return data, err
}

func (f *qsFS) ReadDir() ([]fs.DirEntry, error) {
	if err := f.st.op("read", "list "+f.path); err != nil {
		return nil, err
	}
	return f.in.ReadDir()
}

func (f *qsFS) Close() error { return f.in.Close() }

type qsFile struct {
	fsx.File
	st   *qsFSState
	path string
}

func (f *qsFile) Write(p []byte) (int, error) {
	if err := f.st.op("write", "write "+f.path); err != nil {
		n, _ := f.File.Write(p[:len(p)/2])
		return n, err
	}
	if f.st.corrupt() && len(p) > 0 {
		q := bytes.Clone(p)
		q[0] ^= 1
		return f.File.Write(q)
	}
	return f.File.Write(p)
}

func (f *qsFile) Sync() error {
	if err := f.st.op("write", "sync-file "+f.path); err != nil {
		return err
	}
	return f.File.Sync()
}

// qsFaultStore is the key store of the run with a fault in it: the nth call of a method fails, or a hook sees every call.
type qsFaultStore struct {
	inner  ceremony.AdoptRunStore
	mu     sync.Mutex
	calls  map[string]int
	method string
	at     int
	err    error
	onCall func(method string, n int)
	closed int
	fired  bool
	// panics makes the faulted call panic instead of returning its error.
	panics bool
	// corruptRead is the number of the call of ReadRevocation whose answer has its first byte changed.
	corruptRead int
}

func (s *qsFaultStore) enter(method string) error {
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[method]++
	n := s.calls[method]
	fire := s.method == method && s.at == n && !s.fired
	if fire {
		s.fired = true
	}
	hook, err := s.onCall, s.err
	s.mu.Unlock()
	if hook != nil {
		hook(method, n)
	}
	if fire && s.panics {
		panic("test: the store panics")
	}
	if fire {
		return err
	}
	return nil
}

func (s *qsFaultStore) count(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

func (s *qsFaultStore) OneNewPassphrase() bool { return s.inner.OneNewPassphrase() }

func (s *qsFaultStore) SaveAdopted(ctx context.Context, label string, fk *openpgp.ForeignKey) error {
	if err := s.enter("SaveAdopted"); err != nil {
		return err
	}
	return s.inner.SaveAdopted(ctx, label, fk)
}

func (s *qsFaultStore) OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error) {
	if err := s.enter("OpenAdopted"); err != nil {
		return nil, err
	}
	return s.inner.OpenAdopted(ctx, label, want)
}

func (s *qsFaultStore) SaveRevocation(label, reason string, sig []byte) error {
	if err := s.enter("SaveRevocation"); err != nil {
		return err
	}
	return s.inner.SaveRevocation(label, reason, sig)
}

func (s *qsFaultStore) ReadRevocation(ctx context.Context, label, reason string) ([]byte, error) {
	if err := s.enter("ReadRevocation"); err != nil {
		return nil, err
	}
	b, err := s.inner.ReadRevocation(ctx, label, reason)
	if s.corruptRead > 0 && s.count("ReadRevocation") == s.corruptRead && err == nil && len(b) > 0 {
		b = bytes.Clone(b)
		b[0] ^= 1
	}
	return b, err
}

func (s *qsFaultStore) CheckAdopted(ctx context.Context, label string, want software.Expect) error {
	if err := s.enter("CheckAdopted"); err != nil {
		return err
	}
	return s.inner.CheckAdopted(ctx, label, want)
}

func (s *qsFaultStore) Close() error {
	s.mu.Lock()
	s.closed++
	s.mu.Unlock()
	return s.inner.Close()
}

// qsW is a setup for the whole run: the setup of the plan, a store (the fake that keeps the revocations in memory, or the real
// one over the key directory), the file system with its faults, and the context.
type qsW struct {
	*arSetup
	saved   bool
	protect bool
	real    bool
	fake    *crStore
	fq      *qsFaultStore
	fsst    *qsFSState
	ctx     context.Context
	cancel  context.CancelFunc
	before  map[string]string
	edit    func(in *ceremony.RunIn)
}

// qsWNew makes the setup. The fake store holds the key file of the protected fixture, so an unprotected export always uses the
// real store, and so does a setup that asks for it; the real store makes its key files with the key derivation of the
// age format, which is slow, so the real store is for few runs.
func qsWNew(t *testing.T, saved, protect, real bool) *qsW {
	t.Helper()
	return qsWOf(t, arNew(t, protect), saved, protect, real)
}

// qsWOf is qsWNew for a setup that the caller made.
func qsWOf(t *testing.T, setup *arSetup, saved, protect, real bool) *qsW {
	t.Helper()
	w := &qsW{arSetup: setup, saved: saved, protect: protect, real: real || !protect}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	t.Cleanup(w.cancel)
	inner, err := fsx.OpenFS(w.bundleDir())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fsx.OpenFS(w.bundleDir())
	if err != nil {
		t.Fatal(err)
	}
	w.fsst = &qsFSState{}
	wr := &fsx.Writer{FS: &qsFS{in: inner, st: w.fsst}}
	t.Cleanup(func() { _ = wr.Close(); _ = raw.Close() })
	w.bundle = &bundle{t: t, dir: w.bundleDir(), w: wr, r: &rec{}, raw: raw}
	if !w.real {
		f, _ := mgFakeFor(t)
		f.cancel = w.cancel
		w.fake = &crStore{mgFake: f}
	}
	if saved {
		w.writePlanFolder()
	}
	w.fsst.reset()
	w.before = qsList(t, w.parent())
	return w
}

func (w *qsW) parent() string { return filepath.Dir(w.root) }

// in is the RunIn of the run with the store of the setup behind the faults.
func (w *qsW) in() ceremony.RunIn {
	in := w.arSetup.in(w.saved)
	in.OpenAdoptStore = func(keyDir, bundleDir string, src software.PassphraseSource) (ceremony.AdoptRunStore, error) {
		w.opened++
		var inner ceremony.AdoptRunStore
		if w.real {
			st, err := software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
			if err != nil {
				return nil, err
			}
			inner = st
		} else {
			inner = w.fake
		}
		old := w.fq
		w.fq = &qsFaultStore{inner: inner}
		if old != nil {
			w.fq.method, w.fq.at, w.fq.err, w.fq.onCall, w.fq.corruptRead, w.fq.panics = old.method, old.at, old.err, old.onCall, old.corruptRead, old.panics
		}
		return w.fq, nil
	}
	if w.edit != nil {
		w.edit(&in)
	}
	return in
}

// storeFault makes the nth call of a method of the store fail; it is set before the run, so it is kept for the store that the
// run opens.
func (w *qsW) storeFault(method string, at int, err error) {
	w.fq = &qsFaultStore{method: method, at: at, err: err}
}

// run is Run.
func (w *qsW) run() (*ceremony.Done, error) { return ceremony.Run(w.ctx, w.in()) }

// disk is what stands after a run, as the words of a stop speak of it.
type qsDisk struct {
	plan, attempt, birthsFile, sigsFile bool
	births, sigs                        int
	transcript, rootJSON, record        bool
	setDir                              bool
	setFiles                            int
	anyCert                             bool
	keyFiles                            []string
	bundleFiles                         []string
}

// disk reads the bundle and the key directory.
func (w *qsW) disk() qsDisk {
	t := w.t
	t.Helper()
	var d qsDisk
	hist := filepath.Join(w.bundleDir(), "history", w.f.plan.Name)
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	lines := func(p string) (int, bool) {
		b, err := os.ReadFile(p)
		if err != nil {
			return 0, false
		}
		return bytes.Count(b, []byte{'\n'}), true
	}
	d.plan = exists(filepath.Join(hist, "plan.json"))
	d.attempt = exists(filepath.Join(hist, "attempt.json"))
	d.births, d.birthsFile = lines(filepath.Join(hist, "births.jsonl"))
	d.sigs, d.sigsFile = lines(filepath.Join(hist, "signatures.jsonl"))
	d.transcript = exists(filepath.Join(hist, "transcript.txt"))
	d.record = exists(filepath.Join(hist, "record.json"))
	d.rootJSON = exists(filepath.Join(w.bundleDir(), "roots", w.label(), "root.json"))
	trust := filepath.Join(w.bundleDir(), "trust")
	_ = filepath.WalkDir(trust, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(trust, p)
		if e.IsDir() && strings.HasPrefix(rel, "1-") && !strings.Contains(rel, "/") {
			d.setDir = true
			ents, _ := os.ReadDir(p)
			d.setFiles = len(ents)
		}
		if !e.IsDir() && strings.HasSuffix(p, ".pgp") {
			d.anyCert = true
		}
		return nil
	})
	_ = filepath.WalkDir(w.bundleDir(), func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			rel, _ := filepath.Rel(w.bundleDir(), p)
			d.bundleFiles = append(d.bundleFiles, rel)
		}
		return nil
	})
	d.keyFiles = w.keyFiles()
	return d
}

func (w *qsW) label() string { return "A" }

// recordLists says that the record that stands names each revocation file that the key directory holds, by its reason.
func (w *qsW) recordLists() bool {
	b, err := os.ReadFile(filepath.Join(w.bundleDir(), "history", w.f.plan.Name, "record.json"))
	if err != nil {
		return false
	}
	n := 0
	for _, k := range w.keyFiles() {
		if strings.Contains(k, ".revocation.") {
			n++
		}
	}
	return n > 0 && bytes.Count(b, []byte(`"revocations"`)) == 1
}

// keyFiles are the files that the key store holds in the key directory: for the real store, the names in the folder; for the
// fake, what it was asked to keep and kept.
func (w *qsW) keyFiles() []string {
	if w.real {
		ents, err := os.ReadDir(w.keyDir)
		if err != nil {
			return nil
		}
		var out []string
		for _, e := range ents {
			out = append(out, e.Name())
		}
		slices.Sort(out)
		return out
	}
	var out []string
	if w.fake.saved {
		out = append(out, "A.openpgp.key.age")
	}
	for _, r := range w.fake.revOrder {
		out = append(out, "A.revocation."+r+".pgp.age")
	}
	slices.Sort(out)
	return out
}

var (
	qsRxBundle    = regexp.MustCompile(`^the plan folder history/\S+ stands, with an attempt that is open and its two journals$`)
	qsRxNoAttempt = regexp.MustCompile(`^the plan folder history/\S+ stands, and no attempt, journal line, root.json, trust set or record was written$`)
	qsRxMaybe     = regexp.MustCompile(`^the plan folder history/\S+ stands, attempt.json may or may not have been written, and no journal line, root.json, trust set or record was written$`)
	qsRxWritten   = regexp.MustCompile(`^the plan folder history/\S+ stands, attempt.json was written, so an attempt is open, and no journal line, root.json, trust set or record was written$`)
	// the sentences of a stop at look-again, which the disk holds: the attempt stands and the two journals are empty, no key was made, and the way on is close by name
	qsRxLookBundle = regexp.MustCompile(`^the plan folder history/\S+ stands, attempt.json was written, so an attempt is open, and its two journals hold no line$`)
	qsRxLookNone   = regexp.MustCompile(`^no key was made and nothing was signed, and no transcript, trust set or record was written by this run$`)
	qsRxLookWay    = regexp.MustCompile(`^close this attempt with ritueel close \S+ --reason "<why>", and an attempt of another run that stopped too by its own name \(an attempt that made signatures first\), and then make a new plan$`)
	// the sentence of a stop at the look just before the record
	qsRxLateBundle = regexp.MustCompile(`^the plan folder history/\S+ holds the attempt of this run and its two journals$`)
	qsRxOwn        = regexp.MustCompile(`^the plan folder history/\S+ stands, with its attempt and its two journals$`)
	qsRxWhole      = regexp.MustCompile(`^the plan folder history/\S+ holds the whole ceremony, which means the transcript, root.json, the trust set and the record were written, and the record closes the attempt$`)
	qsRxSigLines   = regexp.MustCompile(`^the journal of signatures holds (?:the )?(\d+) lines(?: that the make step wrote)?(, or one more when the last write was cut)?$`)
	qsRxKeyDirHold = regexp.MustCompile(`^the key directory holds (\S+\.age(?:, \S+\.age)*)$`)
	qsRxKeyWritten = regexp.MustCompile(`^the key directory holds (\S+\.age), written`)
	qsRxRevsRead   = regexp.MustCompile(`^ritueel wrote and read back the revocation files (\S+\.age(?:, \S+\.age)*)$`)
	qsRxRevCounts  = regexp.MustCompile(`the key revocations that stand in the key directory are those named above \((\d+) of (\d+)\), and (\d+) of the (\d+) signatures of the plan have a line in the journal of signatures(, or one more when the last write was cut)?$`)
)

// falseSentences holds each sentence of the text of a stop to the disk: the sentences that say what stands and what was not written
// are false when the disk shows the other. A sentence that the table does not know is reported too, so that a new sentence
// is looked at.
func (w *qsW) falseSentences(text string, d qsDisk) []string {
	var bad []string
	no := func(a string, why string) { bad = append(bad, fmt.Sprintf("%q: %s", a, why)) }
	hasRev := func() int {
		n := 0
		for _, k := range d.keyFiles {
			if strings.Contains(k, ".revocation.") {
				n++
			}
		}
		return n
	}
	noneOf := func(a string, ok bool, why string) {
		if !ok {
			no(a, why)
		}
	}
	// the words of the way on, as goOn writes them
	keepsPlain := "this bundle keeps its open attempt until you close it with ritueel close " + w.f.plan.Name + " --reason \"<why>\""
	const keepsSet = "this bundle keeps its open attempt, and a root file or a trust set may stand from this ceremony"
	const notBuilt = "closing an attempt after which one stands is not built yet, so ritueel close refuses it if one stands"
	// where close settles the attempt, a new apply is made in this bundle; where a root file or a trust set may stand, close refuses it and the way is a new bundle
	const tryAgainHere = "the same plan is never run again, and once the attempt is closed, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan"
	const tryAgain = "the same plan is never run again, and to try again, make a new bundle with the same wanted files and use a fresh key directory"
	// the sentence that follows "if attempt.json stands" or "if it does not stand" is said under that condition, and the disk cannot show it false
	conditional := strings.Contains(text, "if attempt.json stands, ") || strings.Contains(text, "if it does not stand, this bundle keeps")
	// the two ways on are never both said, and the one that is said is the one of the words that came with it
	if strings.Contains(text, keepsPlain) && strings.Contains(text, tryAgain) {
		no(text, "close settles this attempt, and the words send the person to a new bundle")
	}
	if strings.Contains(text, keepsSet) && strings.Contains(text, tryAgainHere) {
		no(text, "close refuses this attempt if a root file or a trust set stands, and the words send the person to apply again in this bundle")
	}
	for _, a := range strings.Split(text, "; ") {
		switch {
		// the old words are untrue now that ritueel close is built
		case strings.Contains(a, "the command that closes an attempt is not built yet") || strings.Contains(a, "no command closes") || strings.Contains(a, "close is not built") ||
			strings.Contains(a, "close, which closes an open attempt, is not built yet"):
			no(a, "the command that closes an attempt is built")
		case strings.HasPrefix(a, "the ceremony history/") && strings.Contains(a, " stopped at "),
			a == "the exported file was not touched", a == "ritueel deleted nothing", a == "nothing was retried":
		case strings.HasPrefix(a, "the plan folder history/") && strings.HasSuffix(a, " may hold some of its files, and no attempt, journal line, root.json, trust set or record was written"):
			noneOf(a, !d.attempt && d.births == 0 && d.sigs == 0 && !d.rootJSON && !d.setDir && !d.record, "something of that stands")
		case a == "no attempt was opened, so nothing needs closing":
			noneOf(a, !d.attempt, "an attempt stands")
		case strings.HasPrefix(a, "ritueel wrote the revocation file ") && strings.HasSuffix(a, ", and its read-back or its check did not succeed"):
			name := strings.TrimSuffix(strings.TrimPrefix(a, "ritueel wrote the revocation file "), ", and its read-back or its check did not succeed")
			noneOf(a, slices.Contains(d.keyFiles, name), name+" does not stand")
		case a == "nothing was retried, and ritueel deleted nothing":
		case qsRxBundle.MatchString(a):
			noneOf(a, d.plan && d.attempt && d.birthsFile && d.sigsFile && !d.record, "plan folder, attempt and journals must stand, and no record")
		case qsRxNoAttempt.MatchString(a):
			noneOf(a, d.plan && !d.attempt && d.births == 0 && d.sigs == 0 && !d.rootJSON && !d.setDir && !d.record, "something of that stands")
		case qsRxMaybe.MatchString(a):
			noneOf(a, d.plan && d.births == 0 && d.sigs == 0 && !d.rootJSON && !d.setDir && !d.record, "something of that stands")
		case qsRxWritten.MatchString(a):
			noneOf(a, d.plan && d.attempt && d.births == 0 && d.sigs == 0 && !d.rootJSON && !d.setDir && !d.record, "no attempt stands, or something else does")
		case qsRxLookBundle.MatchString(a):
			noneOf(a, d.plan && d.attempt && d.birthsFile && d.sigsFile && d.births == 0 && d.sigs == 0 && !d.rootJSON && !d.setDir && !d.record && !d.transcript, "the attempt does not stand, or a journal holds a line, or something after the attempt stands")
		case qsRxLookNone.MatchString(a):
			noneOf(a, d.births == 0 && d.sigs == 0 && len(d.keyFiles) == 0 && !d.anyCert && !d.rootJSON && !d.setDir && !d.transcript && !d.record, "a key, a signature or a file of the ceremony stands")
		case qsRxLookWay.MatchString(a):
			// the words name ritueel close, so close must not refuse the attempt: it is open, and no root file and no trust set stands
			noneOf(a, d.attempt && !d.record && !d.rootJSON && !d.setDir, "the attempt is not open, or a root file or a trust set stands")
		case qsRxLateBundle.MatchString(a):
			noneOf(a, d.plan && d.attempt && d.birthsFile && d.sigsFile && d.setDir && !d.record, "the attempt, a journal or the trust set does not stand, or a record does")
		case qsRxOwn.MatchString(a):
			noneOf(a, d.plan && d.attempt && d.birthsFile && d.sigsFile, "the attempt or a journal does not stand")
		case a == "record.json stands, and it closes the attempt":
			noneOf(a, d.record, "the record does not stand")
		case a == "the new certificate, with the signatures on the user IDs, is in no trust set":
			noneOf(a, !d.setDir || d.setFiles != 2, "a whole trust set stands")
		case strings.HasPrefix(a, "a copy of it may stand in the temporary folder of the writer in trust/"):
		case strings.HasPrefix(a, "no trust set stands, and a temporary folder of the writer may stand in trust/"):
			noneOf(a, !d.setDir, "a trust set stands")
		case a == "if attempt.json stands, "+keepsPlain, a == "if it does not stand, no attempt was opened":
		case strings.HasPrefix(a, "if it stands, it closes the attempt, and if not, the attempt is open"):
		case strings.HasPrefix(a, "the key file in the key directory is an encrypted copy of the key under the new passphrase, and the revocation files are those that the record of this ceremony lists"):
			noneOf(a, d.record && w.recordLists(), "the record does not list the revocation files")
		case strings.HasPrefix(a, "the key file in the key directory is an encrypted copy of the key under the new passphrase, and the revocation files are revocation signatures that no finished ceremony records, unless record.json stands, and then the record lists them"):
			noneOf(a, !d.record || w.recordLists(), "the record stands and does not list the revocation files")
		case qsRxWhole.MatchString(a):
			noneOf(a, d.transcript && d.rootJSON && d.setDir && d.setFiles == 2 && d.record, "a file of the ceremony is missing")
		case qsRxSigLines.MatchString(a):
			m := qsRxSigLines.FindStringSubmatch(a)
			n, _ := strconv.Atoi(m[1])
			noneOf(a, d.sigs == n || m[2] != "" && d.sigs == n+1, fmt.Sprintf("the journal holds %d lines", d.sigs))
		case a == "no transcript, root.json, trust set or record was written by this run" || a == "no transcript, root.json, trust set or record was written":
			noneOf(a, !d.transcript && !d.rootJSON && !d.setDir && !d.record, "one of them stands")
		case a == "no certificate, no root file and no record was written by this step":
			noneOf(a, !d.rootJSON && !d.setDir && !d.anyCert && !d.record, "one of them stands")
		case a == "no root.json, trust set or record was written":
			noneOf(a, !d.rootJSON && !d.setDir && !d.record, "one of them stands")
		case a == "transcript.txt was not written":
			noneOf(a, !d.transcript, "it stands")
		case a == "transcript.txt may or may not stand":
		case a == "transcript.txt was written":
			noneOf(a, d.transcript, "it does not stand")
		case a == lostWordsQS:
			noneOf(a, !d.anyCert, "a certificate stands in the trust folder")
		case a == "root.json was not written":
			noneOf(a, !d.rootJSON, "it stands")
		case a == "root.json stands":
			noneOf(a, d.rootJSON, "it does not stand")
		case a == "root.json may stand":
		case a == "the trust set was not written":
			noneOf(a, !d.setDir && !d.anyCert, "a set or a certificate stands")
		case a == "the trust set stands":
			noneOf(a, d.setDir && d.setFiles == 2, "it does not stand whole")
		case a == "a folder of the trust set stands with some of its files":
			noneOf(a, d.setDir, "no folder of the set stands")
		case strings.HasPrefix(a, "the trust set does not stand, and a temporary folder"):
			noneOf(a, !d.setDir, "a set stands")
		case strings.HasPrefix(a, "the trust set may stand"):
		case a == "the folders roots/, roots/A/ and trust/ may stand, some of them empty":
		case a == "no record was written":
			noneOf(a, !d.record, "the record stands")
		case a == "the transcript, root.json and the trust set were written":
			noneOf(a, d.transcript && d.rootJSON && d.setDir, "one of them does not stand")
		case a == "record.json was not written":
			noneOf(a, !d.record, "the record stands")
		case strings.HasPrefix(a, "record.json may or may not stand"):
		case strings.HasPrefix(a, "ritueel wrote nothing to the key directory"):
			if !strings.Contains(a, ", or the key file may stand") {
				noneOf(a, len(d.keyFiles) == 0, fmt.Sprintf("the key directory holds %v", d.keyFiles))
			}
		case qsRxKeyWritten.MatchString(a):
			noneOf(a, slices.Contains(d.keyFiles, qsRxKeyWritten.FindStringSubmatch(a)[1]), "the key file does not stand")
		case qsRxKeyDirHold.MatchString(a):
			names := strings.Split(qsRxKeyDirHold.FindStringSubmatch(a)[1], ", ")
			slices.Sort(names)
			noneOf(a, slices.Equal(names, d.keyFiles), fmt.Sprintf("the key directory holds %v", d.keyFiles))
		case strings.HasPrefix(a, "the key directory may hold "):
		case qsRxRevsRead.MatchString(a):
			for _, n := range strings.Split(qsRxRevsRead.FindStringSubmatch(a)[1], ", ") {
				noneOf(a, slices.Contains(d.keyFiles, n), n+" does not stand")
			}
		case a == "ritueel wrote no revocation file":
			noneOf(a, hasRev() == 0, "a revocation file stands")
		case strings.HasPrefix(a, "ritueel may have written the revocation file"):
		case strings.HasPrefix(a, "none of the signatures of the plan was made"):
			noneOf(a, d.sigs == 0, "the journal holds lines")
		case strings.HasPrefix(a, "signatures of the plan may have been made with the real key and were not kept"):
			noneOf(a, d.sigs == 0 && !d.rootJSON && !d.setDir, "a line or a file stands")
		case strings.HasPrefix(a, "signatures of the real key exist, though none was published"):
			m := qsRxRevCounts.FindStringSubmatch(a)
			if m == nil {
				no(a, "the counts are not found")
				break
			}
			stored, _ := strconv.Atoi(m[1])
			lines, _ := strconv.Atoi(m[3])
			noneOf(a, stored == hasRev() && (lines == d.sigs || m[5] != "" && lines+1 == d.sigs), fmt.Sprintf("%d revocation files and %d lines stand", hasRev(), d.sigs))
		// how to go on
		case a == keepsPlain:
			// the words name ritueel close, so close must not refuse the attempt: no root file and no trust set stands
			noneOf(a, d.attempt && !d.record && !d.rootJSON && !d.setDir, "the attempt is not open, or a root file or a trust set stands")
		case a == keepsSet:
			noneOf(a, d.attempt && !d.record, "the attempt is not open")
		case a == notBuilt:
		case a == tryAgain:
			noneOf(a, conditional || d.attempt && !d.record, "the attempt is not open")
		case a == tryAgainHere:
			noneOf(a, conditional || d.attempt && !d.record && !d.rootJSON && !d.setDir, "the attempt is not open, or a root file or a trust set stands")
		case strings.HasPrefix(a, "to try again, make a new bundle with the same wanted files and use a fresh key directory"):
		case strings.HasPrefix(a, "if record.json stands, it closes the attempt"):
		case a == "if it does not stand, "+keepsPlain, a == "if it does not stand, "+keepsSet:
		case a == "no attempt was opened, so nothing needs closing, and the plan folder stands":
			noneOf(a, d.plan && !d.attempt, "an attempt stands")
		case strings.HasPrefix(a, "the ceremony has its record: run ritueel check history"):
			noneOf(a, d.record, "no record stands")
		case strings.HasPrefix(a, "a key file in the old key directory is an encrypted copy of the key under the new passphrase, and the revocation files are revocation signatures that no finished ceremony records"):
			noneOf(a, !d.record, "the ceremony has its record, and the record lists the revocation files")
		default:
			if !qsKnownOther(a) {
				no(a, "a sentence that the test does not know")
			}
		}
	}
	return bad
}

// lostWordsQS is the sentence about the new certificate.
const lostWordsQS = "the new certificate, with the signatures on the user IDs, was not written to the bundle and is gone with this run"

// qsKnownOther are the sentences that say no fact of the disk that the test can hold: causes in fixed words, the plain words of a
// stop of the make step.
func qsKnownOther(a string) bool {
	for _, p := range []string{
		"the key directory may hold", "a file named", "the make step", "the operating system says", "an operating-system fault",
		"the run was cancelled", "the check of ", "context canceled", "opening it again did not succeed",
		"what to do with them is for you to decide", "artifact check ", "the history check refuses the bundle", "a write of the ceremony folder failed, so the folder writes no more", "the clock could not be read",
		"the clock gives a time outside", "the time that the run was given ran out", "a line of the console could not be shown",
		"permission was denied", "a link stands where", "something that is not a plain file", "a file is longer than a read takes",
		"a file or folder of that name stands already", "a file or folder does not exist", "the key store failed in an unexpected way",
		"the writer stopped after", "a file in the ceremony folder is not what was written", "the ceremony folder refused", "a step of the ceremony folder",
		"there is no clock to read", "what was passed is not the digest", "personal trust set: ", "a temporary file of the writer may stand beside it",
		"a key file of that name stands already in the key directory", "the passphrase did not open the key file",
		"a key file is missing, or is not of the shape", "a key file of the other mode stands", "the key directory is refused",
		"the key file was asked to open before", "the passphrase is not accepted: ", "the key store refused a request of the program", "a refusal of the clock", "a refusal of the key store", "record.json on disk is not what was written", "the record does not list the certificate",
	} {
		if strings.Contains(a, p) {
			return true
		}
	}
	return false
}

// qsStepOrder is the order of the steps of the run after the attempt.
var qsStepOrder = []string{
	ceremony.StepWritePlan, ceremony.StepAttempt, ceremony.StepLookAgain, ceremony.StepAdoptInput, ceremony.StepAdoptKeyFile, ceremony.StepAdoptOpenKey, ceremony.StepAdoptSign,
	ceremony.StepAdoptRevoke, ceremony.StepAdoptCertificate, ceremony.StepJournals, ceremony.StepTranscript,
	ceremony.StepArtifacts, ceremony.StepRecord, ceremony.StepCheck,
}

// qsSecrets are the passphrases of the run and the secret numbers of the exported key, with the forms in which they could be
// written: as they are, in hexadecimal and in four alphabets of base64. The numbers are those of the primary key and of both
// subkeys.
func qsSecrets(t testing.TB, export []byte, protect bool) [][]byte {
	t.Helper()
	out := [][]byte{[]byte(mgNewPass)}
	if protect {
		out = append(out, []byte(mgExportPass))
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(export))
	if err != nil || len(ents) != 1 {
		t.Fatalf("reading the export: %v", err)
	}
	e := ents[0]
	if protect {
		if err := e.PrivateKey.Decrypt([]byte(mgExportPass)); err != nil {
			t.Fatal(err)
		}
		for _, s := range e.Subkeys {
			if err := s.PrivateKey.Decrypt([]byte(mgExportPass)); err != nil {
				t.Fatal(err)
			}
		}
	}
	add := func(k any) {
		switch p := k.(type) {
		case *gecdsa.PrivateKey:
			out = append(out, p.D.Bytes())
		case *gecdh.PrivateKey:
			out = append(out, p.D)
		}
	}
	add(e.PrivateKey.PrivateKey)
	for _, s := range e.Subkeys {
		add(s.PrivateKey.PrivateKey)
	}
	if len(out) < 4 {
		t.Fatalf("the secret numbers were not found: %d", len(out))
	}
	return out
}

// qsFormsOf are the forms of a secret.
func qsFormsOf(b []byte) [][]byte {
	forms := [][]byte{b, []byte(hex.EncodeToString(b)), []byte(strings.ToUpper(hex.EncodeToString(b)))}
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		forms = append(forms, []byte(e.EncodeToString(b)))
	}
	return forms
}

// leaks scans the bundle's files, the key directory's files, the console and the error chain for the secrets, and for the name
// and the path of the exported file.
func (w *qsW) leaks(err error, secrets [][]byte) []string {
	var found []string
	scan := func(where string, data []byte) {
		for _, s := range secrets {
			for _, f := range qsFormsOf(s) {
				if len(f) >= 8 && bytes.Contains(data, f) {
					found = append(found, fmt.Sprintf("%s holds a secret of %d bytes", where, len(s)))
					break
				}
			}
		}
		for _, n := range []string{"key.asc", w.export, filepath.Dir(w.export)} {
			if bytes.Contains(data, []byte(n)) {
				found = append(found, where+" names the exported file or its place: "+n)
			}
		}
	}
	for _, root := range []string{w.bundleDir(), w.keyDir} {
		_ = filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				if b, rerr := os.ReadFile(p); rerr == nil {
					scan(p, b)
				}
			}
			return nil
		})
	}
	scan("the console", w.console.Bytes())
	if err != nil {
		for _, c := range qsChain(err) {
			scan("an error of the chain", []byte(c))
		}
		scan("the error with %+v and %#v", []byte(fmt.Sprintf("%+v|%#v", err, err)))
	}
	return found
}

// exportUntouched fails when the folder of the exported file is not as it was.
func (w *qsW) exportUntouched(what string) {
	w.t.Helper()
	after := qsList(w.t, w.parent())
	prefix := filepath.Join(filepath.Base(w.root), "export")
	for k, v := range w.before {
		if (k == prefix || strings.HasPrefix(k, prefix+"/")) && after[k] != v {
			w.t.Errorf("%s: %s changed", what, k)
		}
	}
	for k := range after {
		if _, had := w.before[k]; !had && strings.HasPrefix(k, prefix+"/") {
			w.t.Errorf("%s: %s appeared", what, k)
		}
	}
}

// outside fails when something outside the bundle and the key directory was written.
func (w *qsW) outside(what string) {
	w.t.Helper()
	after := qsList(w.t, w.parent())
	base := filepath.Base(w.root)
	for k := range after {
		in := k == base || strings.HasPrefix(k, base+"/ca") || strings.HasPrefix(k, base+"/keys") || k == base+"/ca" || k == base+"/keys"
		if _, had := w.before[k]; !had && !in {
			w.t.Errorf("%s: %s appeared outside the bundle and the key directory", what, k)
		}
		if had := w.before[k]; had != "" && !in && after[k] != had {
			w.t.Errorf("%s: %s changed outside the bundle and the key directory", what, k)
		}
	}
}

// qsErrno is a fault of the operating system as the file system gives it: a path error with a wrapper.
func qsErrno(en error, where string) error {
	return fmt.Errorf("fsx: write %s: %w", where, &fs.PathError{Op: "write", Path: where, Err: en})
}

var qsNowBad = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)

var _ = errors.New
