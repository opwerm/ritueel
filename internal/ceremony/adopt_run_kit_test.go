package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The kit of the tests of the run of an adoption before its attempt. The names start with ar.

// arAns is one answer of the scripted source: a passphrase, or a fault.
type arAns struct {
	pass string
	err  error
}

// arEvents is the order of what happened, shared by the source, the standard input and the store.
type arEvents struct {
	mu  sync.Mutex
	log []string
}

func (e *arEvents) add(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.log = append(e.log, s)
}

func (e *arEvents) all() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return strings.Join(e.log, ",")
}

// arSource is a source of passphrases with an answer for each ask of a role, in order; an ask with no answer left is a
// fault of the test.
type arSource struct {
	ev      *arEvents
	imports []arAns
	chooses []arAns
	// afterChoose runs when the new passphrase was given: the moment between the passphrases and the last judgement.
	afterChoose func()
	// onAsk runs at every ask, before it is answered.
	onAsk func()
}

func (s *arSource) Passphrase(_ context.Context, p software.Purpose) ([]byte, error) {
	if s.onAsk != nil {
		s.onAsk()
	}
	var list *[]arAns
	switch p.Role {
	case software.Import:
		s.ev.add("ask-import")
		list = &s.imports
	case software.Choose:
		s.ev.add("ask-choose")
		list = &s.chooses
	default:
		s.ev.add("ask-other")
		return nil, errors.New("test: an ask of another role")
	}
	if len(*list) == 0 {
		return nil, errors.New("test: the script has no answer left")
	}
	a := (*list)[0]
	*list = (*list)[1:]
	if p.Role == software.Choose && s.afterChoose != nil && a.err == nil {
		defer s.afterChoose()
	}
	if a.err != nil {
		return nil, a.err
	}
	return []byte(a.pass), nil
}

// arStdin is a standard input that says when it is first read.
type arStdin struct {
	ev *arEvents
	r  *strings.Reader
}

func (s *arStdin) Read(p []byte) (int, error) {
	s.ev.add("confirm-read")
	return s.r.Read(p)
}

// arStore is a key store for the part of the run before the attempt, which must never be asked to write.
type arStore struct {
	ev          *arEvents
	closePanics bool
	notOne      bool // the store says that its source is not a session of one new passphrase
	mu          sync.Mutex
	closed      int
	writes      int
}

func (s *arStore) OneNewPassphrase() bool { return !s.notOne }
func (s *arStore) write()                 { s.mu.Lock(); s.writes++; s.mu.Unlock() }
func (s *arStore) SaveAdopted(context.Context, string, *openpgp.ForeignKey) error {
	s.write()
	return errors.New("test: the store was asked to write")
}
func (s *arStore) OpenAdopted(context.Context, string, software.Expect) (*software.AdoptedKey, error) {
	s.write()
	return nil, errors.New("test: the store was asked to open the key")
}
func (s *arStore) SaveRevocation(string, string, []byte) error {
	s.write()
	return errors.New("test: the store was asked to write")
}
func (s *arStore) ReadRevocation(context.Context, string, string) ([]byte, error) {
	s.write()
	return nil, errors.New("test: the store was asked to read")
}
func (s *arStore) CheckAdopted(context.Context, string, software.Expect) error {
	s.write()
	return errors.New("test: the store was asked to check the key")
}
func (s *arStore) Close() error {
	s.mu.Lock()
	s.closed++
	s.mu.Unlock()
	if s.closePanics {
		panic("test: the store panics when it is closed")
	}
	return nil
}

// arSetup is a personal bundle that adopts a key, with its plan, the exported file and a key directory, all under one
// folder, so that one listing of that folder says that nothing was written.
type arSetup struct {
	t       *testing.T
	f       *mgFix
	root    string
	bundle  *bundle
	keyDir  string
	export  string
	src     *arSource
	ev      *arEvents
	store   *arStore
	opened  int
	console *bytes.Buffer
	now     time.Time
	typed   string
	flag    bool
	again   bool
	term    bool
	// alt is a source of passphrases that replaces the scripted one.
	alt software.PassphraseSource
	// clockHook sees every read of the clock (from 1) and may answer another time.
	clockHook func(n int) *time.Time
	clockN    int
	mark      int // the changing calls of the file system that the setup made
}

// arNew makes the setup for a protected export (or not), with the answers of a person who types everything right.
func arNew(t *testing.T, protect bool) *arSetup { return arNewUntil(t, protect, aoUntil) }

// arNewUntil is arNew for a key that the wanted file lets end at 00:00 UTC of the day until.
func arNewUntil(t *testing.T, protect bool, until string) *arSetup {
	t.Helper()
	var edit func(string) string
	if until != aoUntil {
		edit = func(text string) string { return strings.ReplaceAll(text, aoUntil, until) }
	}
	return arNewEdited(t, protect, edit)
}

// arNewEdited is arNew for wanted files that edit changes, one by one; nil changes none.
func arNewEdited(t *testing.T, protect bool, edit func(string) string) *arSetup {
	t.Helper()
	f := mgFixture(t, exporttest.P384, protect)
	if edit != nil {
		for p, text := range f.files {
			f.files[p] = edit(text)
		}
		f.plan = aoPlan(t, f.files, f.export)
	}
	return arNewOf(t, f, protect)
}

// arNewOf is arNew for a key and its wanted files that are made already.
func arNewOf(t *testing.T, f *mgFix, protect bool) *arSetup {
	t.Helper()
	s := &arSetup{t: t, f: f, ev: &arEvents{}, console: &bytes.Buffer{}, again: true, term: true}
	s.root = t.TempDir()
	for p, text := range s.f.files {
		full := filepath.Join(s.root, "ca", filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s.keyDir = filepath.Join(s.root, "keys")
	if err := os.Mkdir(s.keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.root, "export"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.export = filepath.Join(s.root, "export", "key.asc")
	if err := os.WriteFile(s.export, s.f.export, 0o600); err != nil {
		t.Fatal(err)
	}
	s.bundle = openBundle(t, s.bundleDir(), 0)
	s.store = &arStore{ev: s.ev}
	s.src = &arSource{ev: s.ev, chooses: []arAns{{pass: mgNewPass}}}
	if protect {
		s.src.imports = []arAns{{pass: mgExportPass}}
	}
	s.now = aoClock.Add(10 * time.Minute)
	s.typed = s.f.plan.Prefix + "\n"
	return s
}

func (s *arSetup) bundleDir() string { return filepath.Join(s.root, "ca") }

// env is the Env of the run: the clock of the setup, the program that made the plan, and the person at the terminal.
func (s *arSetup) env() ceremony.Env {
	e := ceremony.Env{Now: s.clock, Self: aoClockEnv().Self, Out: ceremony.NewConsole(s.console, &bytes.Buffer{}), InIsTerminal: s.term}
	e.In = &arStdin{ev: s.ev, r: strings.NewReader(s.typed)}
	return e
}

// in is the RunIn of the run. Saved is the form apply PLAN, whose plan folder was written by an earlier run.
func (s *arSetup) in(saved bool) ceremony.RunIn {
	in := ceremony.RunIn{
		Writer: s.bundle.w, Env: s.env(), Plan: s.f.plan, Saved: saved, KeyDir: s.keyDir, BundleDir: s.bundleDir(),
		Export: s.f.export, Passphrases: s.source(), PassphrasesAgain: s.again,
		OpenAdoptStore: func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
			s.opened++
			return s.store, nil
		},
	}
	if s.flag {
		in.Confirm = ceremony.Confirm{Flag: true, Digest: s.f.plan.SHA256}
	}
	if !saved {
		in.Wanted = s.f.copies()
	}
	return in
}

// writePlanFolder is the plan step of the saved form: the plan folder, as an earlier run wrote it.
func (s *arSetup) writePlanFolder() {
	s.t.Helper()
	fol, err := ceremony.NewFolder(s.bundle.w, s.f.plan.Name)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := fol.WritePlan(s.f.plan.JSON, s.f.copies()); err != nil {
		s.t.Fatalf("WritePlan: %v", err)
	}
	s.mark = s.bundle.r.mark()
}

// prepare runs the part of the run before the attempt.
func (s *arSetup) prepare(saved bool) (*ceremony.PreparedAdoption, error) {
	return ceremony.PrepareAdoption(context.Background(), s.in(saved))
}

// arWiped says that the verified plan of a run was let go.
func arWiped(p *ceremony.PreparedAdoption) bool {
	return p != nil && p.Verified != nil && ceremony.VerifiedWiped(p.Verified)
}

func (s *arSetup) source() software.PassphraseSource {
	if s.alt != nil {
		return s.alt
	}
	return s.src
}

// clock is the clock of the run: the time of the setup, unless the hook answers another.
func (s *arSetup) clock() time.Time {
	s.clockN++
	if s.clockHook != nil {
		if t := s.clockHook(s.clockN); t != nil {
			return *t
		}
	}
	return s.now
}
