package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/prompt"
)

// hardenOK is the Env.Harden of the tests whose commands open a key: it protects nothing.
func hardenOK(func(error)) error { return nil }

func TestEveryWordSaysWhetherItOpensSecrets(t *testing.T) {
	var opening []string
	var walk func(words []spec, above string)
	walk = func(words []spec, above string) {
		for _, s := range words {
			word := strings.TrimSpace(above + " " + s.name)
			if len(s.subs) > 0 {
				walk(s.subs, word)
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
	if want := []string{"check restore", "apply"}; !slices.Equal(opening, want) {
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
	return map[string][]string{
		"check restore":             {"--dir", ca, "check", "restore", "--key-dir", keys},
		"apply":                     {"--dir", ca, "apply", "--key-dir", keys},
		"apply plan with an import": {"--dir", ca, "apply", "--plan-only", "--import", root + "/no-file"},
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
		if code := Run(t.Context(), args, Env{Stdout: &out, Stderr: &out, Harden: asked}); code != ExitOK {
			t.Errorf("%q: %d %s", args, code, out.String())
		}
		if args[0] == "new" {
			removeOpenPGPRoot(t, ca)
		}
	}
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
			if code != ExitSwapLoss || !strings.Contains(stderr.String(), "ritueel: "+swapLossLine+"\n") {
				t.Errorf("code %d, stderr %q", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "70") || !strings.Contains(stdout.String(), "swap appeared") {
				t.Errorf("the object does not say it: %q", stdout.String())
			}
		})
	}
}
