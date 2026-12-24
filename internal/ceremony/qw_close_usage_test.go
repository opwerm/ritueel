package ceremony_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
)

// C. A usage error, a failure and a refusal write nothing, anywhere, and open no key directory.

func TestQwCloseWritesNothingAnywhereOnAUsageErrorAFailureOrARefusalAndNeverOpensTheKeyDirectory(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	cases := []struct {
		what string
		args func(w *qwWorld) []string
		call qwCall
		code cli.ExitCode
	}{
		{"no argument", func(w *qwWorld) []string { return []string{"--dir", w.bundle(), "close"} }, qwCall{}, cli.ExitUsage},
		{"no name", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitUsage},
		{"two names", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, s.name, "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitUsage},
		{"the key directory as a second argument", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, filepath.Join(w.root, "keys"), "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitUsage},
		{"the key directory after the flags", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", "--reason", "x", "--confirm", s.plan, s.name, filepath.Join(w.root, "keys")}
		}, qwCall{}, cli.ExitUsage},
		{"a flag for the key directory", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", s.plan, "--key-dir", filepath.Join(w.root, "keys")}
		}, qwCall{}, cli.ExitUsage},
		{"a flag for the exported file", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", s.plan, "--import", filepath.Join(w.root, "export", "key.asc")}
		}, qwCall{}, cli.ExitUsage},
		{"a flag for a passphrase", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", s.plan, "--passphrase-fd", "3"}
		}, qwCall{}, cli.ExitUsage},
		{"a flag that is not known", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", s.plan, "--force"}
		}, qwCall{}, cli.ExitUsage},
		{"no reason", func(w *qwWorld) []string { return []string{"--dir", w.bundle(), "close", s.name, "--confirm", s.plan} }, qwCall{}, cli.ExitUsage},
		{"a reason that is blank", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, "--reason", " ", "--confirm", s.plan}
		}, qwCall{}, cli.ExitUsage},
		{"no confirmation", func(w *qwWorld) []string { return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x"} }, qwCall{}, cli.ExitNotConfirmed},
		{"a wrong confirmation", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", strings.Repeat("a", 64)}
		}, qwCall{}, cli.ExitNotConfirmed},
		{"a wrong typed confirmation", func(w *qwWorld) []string { return []string{"--dir", w.bundle(), "close", s.name, "--reason", "x"} }, qwCall{stdin: "zzzzzzzz\n", terminal: true}, cli.ExitNotConfirmed},
		{"a ceremony that is not there", func(w *qwWorld) []string {
			return []string{"--dir", w.bundle(), "close", "20250101T000000Z-apply", "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitRefused},
		{"a bundle folder that is not there", func(w *qwWorld) []string {
			return []string{"--dir", filepath.Join(w.root, "nothing"), "close", s.name, "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitFailure},
		{"a bundle folder that is a file", func(w *qwWorld) []string {
			return []string{"--dir", filepath.Join(w.root, "export", "key.asc"), "close", s.name, "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitFailure},
		{"the key directory as the bundle", func(w *qwWorld) []string {
			return []string{"--dir", filepath.Join(w.root, "keys"), "close", s.name, "--reason", "x", "--confirm", s.plan}
		}, qwCall{}, cli.ExitFailure},
	}
	for _, c := range cases {
		for _, mode := range []string{"text", "json"} {
			t.Run(c.what+" "+mode, func(t *testing.T) {
				w := qwNewWorld(t, s.tree)
				before := w.list()
				// the key directory and the exported file cannot be opened: a close that tries fails differently
				var shut []string
				for _, d := range []string{filepath.Join(w.root, "keys"), filepath.Join(w.root, "export")} {
					if c.what != "the key directory as the bundle" {
						shut = append(shut, d)
					}
				}
				t.Cleanup(func() {
					for _, d := range shut {
						_ = os.Chmod(d, 0o700)
					}
				})
				for _, d := range shut {
					if err := os.Chmod(d, 0); err != nil {
						t.Fatal(err)
					}
				}
				args := c.args(w)
				if mode == "json" {
					args = append([]string{"--output", "json"}, args...)
				}
				res := qwCLI(t, c.call, args...)
				for _, d := range shut {
					_ = os.Chmod(d, 0o700)
				}
				if res.code != c.code {
					t.Errorf("(%d) %s, want %d", res.code, res.stderr, c.code)
				}
				qwSame(t, c.what, before, w.list())
				if c.what == "no reason" && !strings.Contains(res.stderr, "close needs --reason TEXT, why the attempt is closed") {
					t.Errorf("the words of a close with no reason: %s", res.stderr)
				}
				if c.what == "a reason that is blank" && !strings.Contains(res.stderr, "--reason needs the reason for closing the attempt, as a few words") {
					t.Errorf("the words of a blank reason: %s", res.stderr)
				}
				if mode == "json" {
					o := qwDecode(t, res.stdout)
					if o["command"] != "close" && c.code != cli.ExitUsage {
						t.Errorf("the object: %v", o)
					}
					// a close that wrote nothing carries no member of a record, whatever it ended as
					for _, member := range []string{"ceremony", "record", "closes"} {
						if _, has := o[member]; has {
							t.Errorf("the object of a close that wrote nothing has the member %s: %v", member, o)
						}
					}
				}
			})
		}
	}
}
