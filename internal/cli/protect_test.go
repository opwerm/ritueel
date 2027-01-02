package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// hardenOK is the Env.Harden of the tests whose commands open a key: it protects nothing.
func hardenOK(func(error)) error { return nil }

// protection says whether the Env.Harden of a run succeeded yet.
type protection struct {
	t    testing.TB
	done atomic.Bool
}

// guarded returns env with every way to a hidden prompt and to a card wrapped: each fails the test when it is used
// before env.Harden succeeded. The test calls ran with the end of the run.
func guarded(t testing.TB, env Env) (Env, *protection) {
	p := &protection{t: t}
	if harden := env.Harden; harden != nil {
		env.Harden = func(hook func(error)) error {
			err := harden(hook)
			if err == nil {
				p.done.Store(true)
			}
			return err
		}
	}
	if env.Terminal == nil && env.Stdin != nil {
		env.Terminal = prompt.NewTerminal(env.Stdin, env.Stderr) // what the command makes itself
	}
	if env.Terminal != nil {
		env.Terminal = guardedTerminal{env.Terminal, p}
	}
	if list := env.CardPorts; list != nil {
		env.CardPorts = func() ([]string, error) { p.before("the cards were listed"); return list() }
	}
	if open := env.CardOpener; open != nil {
		env.CardOpener = func(c usbreader.Choice, o openpgpapp.Options) (*openpgpapp.Session, error) {
			p.before("a card was opened")
			return open(c, o)
		}
	}
	if open := env.ManagementOpener; open != nil {
		env.ManagementOpener = func(c usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, error) {
			p.before("a card was opened")
			return open(c, o)
		}
	}
	if open := env.RootCardOpener; open != nil {
		env.RootCardOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error) {
			p.before("a root card was opened")
			return open(ctx, serial, row)
		}
	}
	if open := env.MainKeyBirthOpener; open != nil {
		env.MainKeyBirthOpener = func(ctx context.Context, serial uint32, row int) (ceremony.MainKeyBirthCard, error) {
			p.before("a root card was opened")
			return open(ctx, serial, row)
		}
	}
	if open := env.CompanyBirthOpener; open != nil {
		env.CompanyBirthOpener = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.CompanyBirthCard, error) {
			p.before("a root card was opened")
			return open(ctx, serial, row, purpose)
		}
	}
	if open := env.CompanyKeyOpener; open != nil {
		env.CompanyKeyOpener = func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.MainKeySignCard, error) {
			p.before("a root card was opened")
			return open(ctx, serial, row, purpose)
		}
	}
	if open := env.MainKeySignOpener; open != nil {
		env.MainKeySignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.MainKeySignCard, error) {
			p.before("a root card was opened")
			return open(ctx, serial, row)
		}
	}
	if open := env.RootSignOpener; open != nil {
		env.RootSignOpener = func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
			p.before("a root card was opened")
			return open(ctx, serial, row)
		}
	}
	if list := env.Cards.Plugs; list != nil {
		env.Cards.Plugs = func() ([]usbreader.Plug, error) { p.before("the cards were listed"); return list() }
	}
	return env, p
}

func (p *protection) before(what string) {
	if !p.done.Load() {
		p.t.Errorf("%s before the process was protected", what)
	}
}

// ran judges a run that ended well. One of a saved plan, and one that was given a passphrase descriptor, must have
// been protected: a descriptor has no wrapper that sees the first read.
func (p *protection) ran(args []string, code ExitCode) {
	p.t.Helper()
	secret := slices.ContainsFunc(args, func(a string) bool { return a == "--passphrase-fd" || strings.HasSuffix(a, "/plan.json") })
	if code == ExitOK && secret && !slices.Contains(args, "--help") {
		p.before("a run of a saved plan or with a passphrase descriptor ended")
	}
}

type guardedTerminal struct {
	prompt.Terminal
	p *protection
}

func (g guardedTerminal) Hide(ctx context.Context) (prompt.Hidden, error) {
	g.p.before("a secret was asked")
	return g.Terminal.Hide(ctx)
}

func TestEveryWordSaysWhetherItOpensSecrets(t *testing.T) {
	var opening []string
	var walk func(words []spec, above string)
	walk = func(words []spec, above string) {
		for _, s := range words {
			word := strings.TrimSpace(above + " " + s.name)
			walk(s.subs, word)
			if s.run == nil {
				continue
			}
			switch s.secrets {
			case opensSecrets:
				opening = append(opening, word)
			case opensNothing:
			default:
				t.Errorf("the word %q does not say whether it opens a key or reads a secret", word)
			}
		}
	}
	walk(append(slices.Clone(specs), revokeSpec), "")
	if want := []string{"check restore", "check recovery-pair", "new", "apply", "keys make gpg", "keys make root", "keys make software", "keys sign intermediate", "keys add", "keys renew", "keys replace", "keys end", "cards check-pin", "cards lost", "cards unlock", "cards show", "cards test", "cards change", "cards reset", "cards name", "cards keep", "app", "practise", "revoke"}; !slices.Equal(opening, want) {
		t.Errorf("the words that open secrets are %q, want %q; give a new one a case in the tests of the protection", opening, want)
	}
}

// protectedRuns are command lines that reach a secret, each in a bundle of its own.
func protectedRuns(t *testing.T) map[string][]string {
	t.Helper()
	root := t.TempDir()
	ca, keys := root+"/ca", root+"/keys"
	var out bytes.Buffer
	if code := Run(t.Context(), []string{"new", "--test-root", ca}, Env{Stdout: &out, Stderr: &out}); code != ExitOK {
		t.Fatalf("new, which needs no protection: %d %s", code, out.String())
	}
	removeOpenPGPRoot(t, ca)
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	var planned, diag bytes.Buffer
	if code := Run(t.Context(), []string{"--dir", ca, "--output", "json", "apply", "--plan-only", "--key-dir", keys}, Env{Stdout: &planned, Stderr: &diag}); code != ExitOK {
		t.Fatalf("the plan, which needs no protection: %d %s", code, diag.String())
	}
	var object struct{ Plan struct{ Path string } }
	if err := json.Unmarshal(planned.Bytes(), &object); err != nil || object.Plan.Path == "" {
		t.Fatalf("the plan: %s, %v", planned.String(), err)
	}
	return map[string][]string{
		"apply of a saved plan":     {"--dir", ca, "apply", object.Plan.Path, "--key-dir", keys},
		"check restore":             {"--dir", ca, "check", "restore", "--key-dir", keys},
		"apply":                     {"--dir", ca, "apply", "--key-dir", keys},
		"app":                       {"app"},
		"keys make gpg":             {"keys", "make", "gpg"},
		"keys make root":            {"keys", "make", "root"},
		"keys make software":        {"keys", "make", "software"},
		"keys sign intermediate":    {"keys", "sign", "intermediate"},
		"keys add":                  {"keys", "add"},
		"keys renew":                {"keys", "renew"},
		"keys replace":              {"keys", "replace"},
		"keys end":                  {"keys", "end"},
		"cards lost":                {"cards", "lost", "day-a"},
		"practise":                  {"practise"},
		"apply plan with an import": {"--dir", ca, "apply", "--plan-only", "--import", root + "/no-file"},
		"cards check-pin":           {"--dir", ca, "cards", "check-pin", "root-a"},
		"cards unlock":              {"--dir", ca, "cards", "unlock", "root-a"},
		"cards show":                {"cards", "show"},
		"cards test":                {"cards", "test", "day-a", "pin"},
		"cards change":              {"cards", "change", "day-a", "pin"},
		"cards reset":               {"cards", "reset", "day-a", "gpg"},
		"cards name":                {"cards", "name", "spare"},
		"cards keep":                {"cards", "keep"},
		"new recovery-pair":         {"new", "recovery-pair", "--out", keys},
		"check recovery-pair":       {"check", "recovery-pair", root + "/no-file", "--public", root + "/no-file"},
	}
}

func TestACommandThatCannotBeProtectedRefusesBeforeAnySecret(t *testing.T) {
	step := func(name string) error { return &harden.StepError{Step: name, Err: errors.New("it said no")} }
	for name, tc := range map[string]struct {
		harden func(func(error)) error
		want   string
	}{
		"no way to protect": {nil, "cannot protect its memory"},
		"swap":              {func(func(error)) error { return step(harden.StepMemoryLock) }, "this computer has swap, or it cannot be ruled out, so an opened key could be written to its disk; switch swap off"},
		"another step":      {func(func(error)) error { return step(harden.StepCoreLimit) }, "the step core-limit of the protection of the process failed: it said no"},
		"not Linux":         {func(func(error)) error { return harden.ErrUnsupported }, "this system is not Linux"},
	} {
		for command, args := range protectedRuns(t) {
			t.Run(name+"/"+command, func(t *testing.T) {
				// A terminal and card openers that fail the test when anything reaches them.
				var stdout, stderr bytes.Buffer
				code := Run(t.Context(), append(args, "--output", "json"), Env{
					Stdout: &stdout, Stderr: &stderr, Harden: tc.harden,
					Terminal:  untouchedTerminal{t},
					CardPorts: func() ([]string, error) { t.Error("the cards were listed"); return nil, nil },
				})
				if code != ExitFailure || !strings.Contains(stderr.String(), tc.want) || !strings.Contains(stdout.String(), `"outcome": "failed"`) && !strings.Contains(stdout.String(), `"outcome":"failed"`) {
					t.Errorf("code %d, stderr %q, stdout %q", code, stderr.String(), stdout.String())
				}
				if command == "new recovery-pair" {
					if entries, err := os.ReadDir(args[3]); err != nil || len(entries) != 0 {
						t.Errorf("the folder of --out: %v %v", entries, err)
					}
				}
				if tc.harden != nil && !strings.Contains(stderr.String(), nothingDone) {
					t.Errorf("stderr does not say that nothing was read or written: %q", stderr.String())
				}
			})
		}
	}
}

type untouchedTerminal struct{ t *testing.T }

func (u untouchedTerminal) IsTerminal() bool   { u.t.Error("the terminal was asked for"); return false }
func (u untouchedTerminal) Write(string) error { u.t.Error("a question was written"); return nil }
func (u untouchedTerminal) Hide(context.Context) (prompt.Hidden, error) {
	u.t.Error("the echo was switched off")
	return nil, errors.New("no")
}

func TestACommandThatOpensNothingIsNotProtected(t *testing.T) {
	asked := func(func(error)) error { t.Error("Harden was called"); return errors.New("swap") }
	ca := t.TempDir() + "/ca"
	for _, args := range [][]string{{"version"}, {"new", "--test-root", ca}, {"--dir", ca, "check", "history"}, {"--dir", ca, "apply", "--plan-only", "--key-dir", t.TempDir()}} {
		var out bytes.Buffer
		again := func() error { t.Error("the program started again"); return nil }
		if code := Run(t.Context(), args, Env{Stdout: &out, Stderr: &out, Harden: asked, Again: again}); code != ExitOK {
			t.Errorf("%q: %d %s", args, code, out.String())
		}
		if args[0] == "new" {
			removeOpenPGPRoot(t, ca)
		}
	}
}

func TestOnlyACommandThatCannotKeepItsMemoryOutOfSwapStartsAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		step  string
		again int
	}{
		"swap":         {harden.StepMemoryLock, 1},
		"another step": {harden.StepCoreLimit, 0},
	} {
		for command, args := range protectedRuns(t) {
			t.Run(name+"/"+command, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				asked := 0
				code := Run(t.Context(), args, Env{
					Stdout: &stdout, Stderr: &stderr,
					Harden:   func(func(error)) error { return &harden.StepError{Step: tc.step, Err: errors.New("it said no")} },
					Terminal: untouchedTerminal{t}, Stdin: unreadable{t},
					CardPorts: func() ([]string, error) { t.Error("the cards were listed"); return nil, nil },
					Again: func() error {
						asked++
						// The second start says everything itself, so the first one has said nothing yet.
						if stdout.Len() != 0 || stderr.Len() != 0 {
							t.Errorf("said before the new start: %q %q", stdout.String(), stderr.String())
						}
						return errors.New("there is no systemd here")
					},
				})
				if asked != tc.again || code != ExitFailure {
					t.Errorf("asked %d times, want %d; code %d, %q", asked, tc.again, code, stderr.String())
				}
				said := strings.Contains(stderr.String(), "ritueel could not start itself again without swap: there is no systemd here")
				if said != (tc.again == 1) || !strings.Contains(stderr.String(), nothingDone) {
					t.Errorf("stderr %q", stderr.String())
				}
				if tc.again == 1 && !strings.Contains(stderr.String(), "sudo swapoff -a") {
					t.Errorf("stderr names no command: %q", stderr.String())
				}
			})
		}
	}
}

type unreadable struct{ t *testing.T }

func (u unreadable) Read([]byte) (int, error) {
	u.t.Error("standard input was read")
	return 0, errors.New("no")
}

// removeOpenPGPRoot takes the root of the starter files that is not built out of the bundle ca.
func removeOpenPGPRoot(t *testing.T, ca string) {
	t.Helper()
	if err := os.Remove(filepath.Join(ca, "want", "roots", "openpgp.yaml")); err != nil {
		t.Fatal(err)
	}
}

func TestSwapThatAppearsEndsTheContextOfTheCommand(t *testing.T) {
	for name, fails := range map[string]bool{"the run stops": true, "the run had ended": false} {
		t.Run(name, func(t *testing.T) {
			var hook func(error)
			returned := make(chan struct{})
			withSpecs(t, spec{name: "fake", usage: "u", secrets: opensSecrets, run: func(ctx context.Context, c *Call) (*Result, error) {
				ctx, err := c.protect(ctx)
				if err != nil {
					return nil, err
				}
				go func() { defer close(returned); hook(errors.New("swap")) }()
				<-ctx.Done()
				if fails {
					return nil, ctx.Err()
				}
				return &Result{}, nil
			}})
			var stdout, stderr bytes.Buffer
			code := Run(t.Context(), []string{"--output", "json", "fake"}, Env{Stdout: &stdout, Stderr: &stderr,
				Harden: func(h func(error)) error { hook = h; return nil }})
			<-returned
			if code != ExitSwapLoss || !strings.Contains(stderr.String(), "ritueel: "+swapLossLine+"\n") || strings.Count(stderr.String(), swapLossLine) != 1 {
				t.Errorf("code %d, stderr %q", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "70") || !strings.Contains(stdout.String(), "swap appeared") {
				t.Errorf("the object does not say it: %q", stdout.String())
			}
		})
	}
}

// writerFunc is a stream of a test that does what the test says at each write.
type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestAStandardErrorThatTakesNoLineDoesNotKeepARunGoingAfterSwapAppeared(t *testing.T) {
	var hook func(error)
	returned, stopped := make(chan struct{}), make(chan struct{})
	withSpecs(t, spec{name: "fake", usage: "u", secrets: opensSecrets, run: func(ctx context.Context, c *Call) (*Result, error) {
		ctx, err := c.protect(ctx)
		if err != nil {
			return nil, err
		}
		go func() { defer close(returned); hook(errors.New("swap")) }()
		<-ctx.Done()
		close(stopped)
		return &Result{}, nil
	}})
	var held atomic.Bool
	stderr := writerFunc(func(p []byte) (int, error) {
		if bytes.Contains(p, []byte(swapLossLine)) {
			select {
			case <-stopped:
			case <-time.After(10 * time.Second):
				held.Store(true)
			}
		}
		return len(p), nil
	})
	done := make(chan ExitCode)
	go func() {
		done <- Run(t.Context(), []string{"fake"}, Env{Stderr: stderr, Harden: func(h func(error)) error { hook = h; return nil }})
	}()
	select {
	case code := <-done:
		<-returned
		if code != ExitSwapLoss || held.Load() {
			t.Errorf("code %d; the command waited for the line: %v", code, held.Load())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not end")
	}
}

func TestSwapThatAppearsWhileTheEndIsWrittenChangesNothing(t *testing.T) {
	var hook func(error)
	withSpecs(t, spec{name: "fake", usage: "u", secrets: opensSecrets, run: func(ctx context.Context, c *Call) (*Result, error) {
		if _, err := c.protect(ctx); err != nil {
			return nil, err
		}
		return &Result{}, nil
	}})
	var stderr bytes.Buffer
	returned := make(chan struct{})
	stdout := writerFunc(func(p []byte) (int, error) {
		// finish writes the object: the watcher finds swap only now.
		go func() { hook(errors.New("swap")); close(returned) }()
		select {
		case <-returned:
			t.Error("the hook returned, and the protection would end the process with its own code")
		case <-time.After(200 * time.Millisecond):
		}
		return len(p), nil
	})
	code := Run(t.Context(), []string{"--output", "json", "fake"}, Env{Stdout: stdout, Stderr: &stderr,
		Harden: func(h func(error)) error { hook = h; return nil }})
	if code != ExitOK || stderr.Len() != 0 {
		t.Errorf("code %d, stderr %q", code, stderr.String())
	}
}
