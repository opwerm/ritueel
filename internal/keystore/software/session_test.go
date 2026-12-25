package software

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// scriptSource answers each ask from a script and counts the asks of each role.
type scriptSource struct {
	mu      sync.Mutex
	answers map[Role][]string // the next answers of a role, in order
	asked   []Purpose
	err     error
}

func (s *scriptSource) Passphrase(_ context.Context, p Purpose) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, p)
	if s.err != nil {
		return nil, s.err
	}
	list := s.answers[p.Role]
	if len(list) == 0 {
		return nil, errors.New("script: no answer left")
	}
	s.answers[p.Role] = list[1:]
	return []byte(list[0]), nil
}

func (s *scriptSource) count(role Role) int {
	n := 0
	for _, p := range s.asked {
		if p.Role == role {
			n++
		}
	}
	return n
}

const (
	sessNew    = "a new passphrase of the file" // 28 characters
	sessNewTwo = "another new passphrase value"
	sessOpen   = "the passphrase of an old file"
	sessExport = "export-secret"
)

func newScript() *scriptSource {
	return &scriptSource{answers: map[Role][]string{
		KeyFile: {sessOpen, "second try of the file"},
		Import:  {sessExport, "second export value"},
		Choose:  {sessNew, sessNewTwo},
	}}
}

func mustSession(t *testing.T, in PassphraseSource, zero ZeroRole) *Session {
	t.Helper()
	s, err := NewSession(in, zero)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return s
}

func TestSessionAsksTheInnerSourceOncePerRememberedRole(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroPassesThrough)
	for i := 0; i < 3; i++ {
		got, err := s.Passphrase(ctx, Purpose{Label: "A", File: FileOpenPGP, Role: Choose})
		if err != nil || string(got) != sessNew {
			t.Fatalf("ask %d of Choose: %q, %v", i, got, err)
		}
		got, err = s.Passphrase(ctx, Purpose{Label: "A", File: FileRevocation, Role: Import})
		if err != nil || string(got) != sessExport {
			t.Fatalf("ask %d of Import: %q, %v", i, got, err)
		}
	}
	if in.count(Choose) != 1 || in.count(Import) != 1 {
		t.Fatalf("the inner source was asked %d times for Choose and %d for Import, want 1 and 1", in.count(Choose), in.count(Import))
	}
}

func TestSessionTryWithNothingRememberedDoesNothingAndAsksNothing(t *testing.T) {
	in := newScript()
	s := mustSession(t, in, ZeroIsRemembered)
	if s.Try(KeyFile, func([]byte) { t.Error("fn was called") }) || len(in.asked) != 0 {
		t.Errorf("something was tried, %d asks", len(in.asked))
	}
}

func TestSessionTryClearsTheCopyAfterTheFunction(t *testing.T) {
	s := mustSession(t, newScript(), ZeroIsRemembered)
	got, err := s.Passphrase(context.Background(), Purpose{Role: KeyFile})
	if err != nil {
		t.Fatal(err)
	}
	clear(got)
	for _, panics := range []bool{false, true} {
		var held []byte
		func() {
			defer func() { _ = recover() }()
			s.Try(KeyFile, func(pass []byte) {
				if string(pass) != sessOpen {
					t.Errorf("tried %q", pass)
				}
				held = pass
				if panics {
					panic("in fn")
				}
			})
		}()
		if len(held) == 0 || string(held) != string(make([]byte, len(held))) {
			t.Errorf("panics %v: the copy was not cleared", panics)
		}
	}
}

func TestSessionHandsOutACopyEveryTime(t *testing.T) {
	ctx := context.Background()
	s := mustSession(t, newScript(), ZeroPassesThrough)
	first, err := s.Passphrase(ctx, Purpose{Role: Choose})
	if err != nil {
		t.Fatal(err)
	}
	clear(first) // what the store does with what it is given
	second, err := s.Passphrase(ctx, Purpose{Role: Choose})
	if err != nil || string(second) != sessNew {
		t.Fatalf("a cleared answer changed the memory: %q, %v", second, err)
	}
	clear(second)
	third, _ := s.Passphrase(ctx, Purpose{Role: Choose})
	if string(third) != sessNew {
		t.Fatalf("the memory was changed through a copy: %q", third)
	}
	if &first[0] == &second[0] || &second[0] == &third[0] {
		t.Fatal("two answers share one backing array")
	}
}

func TestSessionZeroRolePassesThroughByDefault(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroPassesThrough)
	a, _ := s.Passphrase(ctx, Purpose{Label: "A", Role: KeyFile})
	b, _ := s.Passphrase(ctx, Purpose{Label: "A", Role: KeyFile})
	if string(a) != sessOpen || string(b) != "second try of the file" || in.count(KeyFile) != 2 {
		t.Fatalf("the zero role was not passed through: %q %q, %d asks", a, b, in.count(KeyFile))
	}
}

func TestSessionRemembersTheZeroRoleForTheCeremonyWhenBuiltTo(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroIsRemembered)
	for _, p := range []Purpose{
		{Label: "A", File: FileOpenPGP}, {Label: "A", File: FileRevocation}, {Label: "B", File: FileX509},
	} {
		got, err := s.Passphrase(ctx, p)
		if err != nil || string(got) != sessOpen {
			t.Fatalf("%v: %q, %v", p, got, err)
		}
	}
	if in.count(KeyFile) != 1 {
		t.Fatalf("asked %d times, want 1", in.count(KeyFile))
	}
	// A wrong passphrase: the caller forgets the role and the next ask goes to the inner source.
	if err := s.Forget(KeyFile); err != nil {
		t.Fatal(err)
	}
	got, err := s.Passphrase(ctx, Purpose{Label: "A", File: FileOpenPGP})
	if err != nil || string(got) != "second try of the file" || in.count(KeyFile) != 2 {
		t.Fatalf("after Forget: %q, %v, %d asks", got, err, in.count(KeyFile))
	}
}

func TestSessionGivesEveryFileOfACeremonyTheSameNewPassphrase(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroPassesThrough)
	// What the store asks for the writes of one ceremony: Choose for each file.
	for _, file := range []FileKind{FileOpenPGP, FileRevocation, FileRevocation, FileX509, FileRemoval} {
		got, err := s.Passphrase(ctx, Purpose{Label: "A", File: file, Role: Choose})
		if err != nil || string(got) != sessNew {
			t.Fatalf("%v: %q, %v", file, got, err)
		}
	}
	if len(in.asked) != 1 || in.asked[0].Role != Choose {
		t.Fatalf("the inner source was asked %v, want one ask as Choose", in.asked)
	}
	// The inner source hears the purpose as it was asked.
	if in.asked[0] != (Purpose{Label: "A", File: FileOpenPGP, Role: Choose}) {
		t.Fatalf("the inner purpose is %+v", in.asked[0])
	}
}

func TestSessionForgetOfANewPassphraseIsRefusedAndChangesNothing(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroIsRemembered)
	first, _ := s.Passphrase(ctx, Purpose{Role: Choose})
	if err := s.Forget(Choose); !errors.Is(err, ErrParams) {
		t.Fatalf("Forget(Choose): %v", err)
	}
	second, err := s.Passphrase(ctx, Purpose{Role: Choose})
	if err != nil || string(first) != sessNew || string(second) != sessNew || len(in.asked) != 1 {
		t.Fatalf("the new passphrase changed: %q %q %v, %d asks", first, second, err, len(in.asked))
	}
	if err := s.Forget(Role(9)); !errors.Is(err, ErrParams) {
		t.Fatalf("Forget of a role that is none: %v", err)
	}
}

func TestSessionForgetAsksAgainForOneRoleOnly(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroPassesThrough)
	_, _ = s.Passphrase(ctx, Purpose{Role: Import})
	_, _ = s.Passphrase(ctx, Purpose{Role: Choose})
	for _, role := range []Role{Import, KeyFile} { // KeyFile has no memory under ZeroPassesThrough: a no-op
		if err := s.Forget(role); err != nil {
			t.Fatal(err)
		}
	}
	imp, _ := s.Passphrase(ctx, Purpose{Role: Import})
	cho, _ := s.Passphrase(ctx, Purpose{Role: Choose})
	if string(imp) != "second export value" || string(cho) != sessNew || in.count(Import) != 2 || in.count(Choose) != 1 {
		t.Fatalf("got %q and %q, with %d and %d asks", imp, cho, in.count(Import), in.count(Choose))
	}
}

func TestSessionCloseClearsTheMemoryAndRefusesLaterAsks(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroIsRemembered)
	if _, err := s.Passphrase(ctx, Purpose{Role: Choose}); err != nil {
		t.Fatal(err)
	}
	mem := s.mem[Choose]
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for i, b := range mem {
		if b != 0 {
			t.Fatalf("byte %d of the memory is not cleared", i)
		}
	}
	if s.mem[Choose] != nil || s.mem[Import] != nil || s.mem[KeyFile] != nil {
		t.Fatal("a slot still points at memory")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
	_, err := s.Passphrase(ctx, Purpose{Role: Choose})
	if !errors.Is(err, ErrParams) || len(in.asked) != 1 {
		t.Fatalf("an ask after Close: %v, %d asks of the inner source", err, len(in.asked))
	}
	if err := s.Forget(Import); err != nil { // after Close: nothing happens
		t.Fatal(err)
	}
}

func TestSessionRefusesWhatTheStoreWouldRefuseAndRemembersNothingOfIt(t *testing.T) {
	ctx := context.Background()
	in := &scriptSource{answers: map[Role][]string{Choose: {"zzqx", sessNew}}}
	s := mustSession(t, in, ZeroPassesThrough)
	_, err := s.Passphrase(ctx, Purpose{Role: Choose})
	if !errors.Is(err, ErrPassphrase) || strings.Contains(err.Error(), "zzqx") {
		t.Fatalf("a short passphrase: %v", err)
	}
	got, err := s.Passphrase(ctx, Purpose{Role: Choose})
	if err != nil || string(got) != sessNew || len(in.asked) != 2 {
		t.Fatalf("the ask after a refusal: %q, %v, %d asks", got, err, len(in.asked))
	}
}

func TestSessionPassesTheErrorOfTheInnerSourceAndRemembersNothing(t *testing.T) {
	boom := errors.New("script: no terminal")
	in := &scriptSource{err: boom}
	s := mustSession(t, in, ZeroIsRemembered)
	for i := 0; i < 2; i++ {
		if _, err := s.Passphrase(context.Background(), Purpose{Role: Choose}); !errors.Is(err, boom) {
			t.Fatalf("ask %d: %v", i, err)
		}
	}
	if len(in.asked) != 2 {
		t.Fatalf("%d asks, want 2: an error is not remembered", len(in.asked))
	}
}

func TestSessionParametersAndFixedWords(t *testing.T) {
	if _, err := NewSession(nil, ZeroPassesThrough); !errors.Is(err, ErrParams) {
		t.Fatalf("a nil inner source: %v", err)
	}
	var nilReader *readerSource
	if _, err := NewSession(nilReader, ZeroPassesThrough); !errors.Is(err, ErrParams) {
		t.Fatalf("a nil pointer inner source: %v", err)
	}
	if _, err := NewSession(newScript(), ZeroRole(3)); !errors.Is(err, ErrParams) {
		t.Fatalf("an unknown ZeroRole: %v", err)
	}
	s := mustSession(t, newScript(), ZeroIsRemembered)
	if _, err := s.Passphrase(context.Background(), Purpose{Role: Role(5)}); !errors.Is(err, ErrParams) {
		t.Fatalf("an unknown role: %v", err)
	}
	if _, err := s.Passphrase(nil, Purpose{}); !errors.Is(err, ErrParams) { //nolint:staticcheck // a nil context is the case
		t.Fatalf("a nil context: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Passphrase(ctx, Purpose{Role: Choose}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled context: %v", err)
	}
	_, _ = s.Passphrase(context.Background(), Purpose{Role: Choose})
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		if out := fmt.Sprintf(verb, s); out != "software.Session" {
			t.Fatalf("%s prints %q", verb, out)
		}
	}
}

func TestSessionAsksOnceWhenSeveralGoroutinesAsk(t *testing.T) {
	in := newScript()
	s := mustSession(t, in, ZeroIsRemembered)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.Passphrase(context.Background(), Purpose{Role: Choose})
			if err != nil || string(got) != sessNew {
				t.Errorf("%q, %v", got, err)
			}
		}()
	}
	wg.Wait()
	if len(in.asked) != 1 {
		t.Fatalf("%d asks, want 1", len(in.asked))
	}
}

// A store asks Choose for every write, so one session gives the key file and its stored revocation
// one new passphrase, and the same typing then opens both.
func TestSessionUnderAStoreGivesOneNewPassphraseToEveryWrittenFile(t *testing.T) {
	lowWork(t)
	in := &scriptSource{answers: map[Role][]string{Choose: {testPass}, KeyFile: {testPass}}}
	sess := mustSession(t, in, ZeroIsRemembered)
	defer func() { _ = sess.Close() }()
	s, _, keys := openPassStore(t, sess)
	f := makeFourFiles(t)
	if err := s.SaveX509("A", f.k); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRevocation("A", "compromised", f.revoke); err != nil {
		t.Fatal(err)
	}
	if in.count(Choose) != 1 || len(in.asked) != 1 {
		t.Fatalf("the inner source was asked %v, want one ask as Choose", in.asked)
	}
	for _, name := range []string{"A.x509.key.age", "A.revocation.compromised.pgp.age"} {
		if _, err := libraryOpen(t, testPass, readKeyFile(t, keys, name)); err != nil {
			t.Errorf("%s does not open with the one new passphrase: %v", name, err)
		}
	}
	// Opening is the zero role: one typing opens the key file and the stored revocation.
	if _, err := s.OpenX509(bg(), "A"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadRevocation(bg(), "A", "compromised"); err != nil {
		t.Fatal(err)
	}
	if in.count(KeyFile) != 1 {
		t.Fatalf("the zero role was asked %d times, want 1", in.count(KeyFile))
	}
}

func TestSessionZeroIsChosenAnswersAnOpeningWithTheChosenPassphraseAndRefusesOneBeforeAChoice(t *testing.T) {
	ctx := context.Background()
	in := newScript()
	s := mustSession(t, in, ZeroIsChosen)
	// an opening before anything was chosen is refused, and asks nothing of the inner source
	if _, err := s.Passphrase(ctx, Purpose{Label: "A", File: FileOpenPGP, Role: KeyFile}); !errors.Is(err, ErrOpenBeforeChosen) || len(in.asked) != 0 {
		t.Fatalf("an opening before a choice: %v, %d asks", err, len(in.asked))
	}
	// a write chooses; then every opening and every write have that one passphrase
	for _, p := range []Purpose{
		{Label: "A", File: FileOpenPGP, Role: Choose}, {Label: "A", File: FileRevocation, Role: Choose},
		{Label: "A", File: FileRevocation, Role: KeyFile}, {Label: "A", File: FileOpenPGP, Role: KeyFile},
	} {
		got, err := s.Passphrase(ctx, p)
		if err != nil || string(got) != sessNew {
			t.Fatalf("%v: %q, %v", p, got, err)
		}
	}
	if in.count(KeyFile) != 0 || in.count(Choose) != 1 {
		t.Fatalf("asked %d times for an opening and %d for a choice, want 0 and 1", in.count(KeyFile), in.count(Choose))
	}
	if err := s.Forget(KeyFile); !errors.Is(err, ErrParams) {
		t.Fatalf("an opening is not forgotten under ZeroIsChosen: %v", err)
	}
}

func TestStoreOneNewPassphraseIsTrueOnlyForASessionThatIsChosen(t *testing.T) {
	for name, tc := range map[string]struct {
		src  func() PassphraseSource
		want bool
	}{
		"a chosen session":     {func() PassphraseSource { return mustSession(t, newScript(), ZeroIsChosen) }, true},
		"a remembered session": {func() PassphraseSource { return mustSession(t, newScript(), ZeroIsRemembered) }, false},
		"a passing session":    {func() PassphraseSource { return mustSession(t, newScript(), ZeroPassesThrough) }, false},
		"a bare source":        {func() PassphraseSource { return newScript() }, false},
	} {
		st, _, _ := openPassStore(t, tc.src())
		if got := st.OneNewPassphrase(); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	var nilStore *Store
	if nilStore.OneNewPassphrase() {
		t.Error("a nil store")
	}
	st, _, _ := openStore(t)
	if st.OneNewPassphrase() {
		t.Error("a store of the test mode")
	}
}
