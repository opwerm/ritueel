//go:build linux && !offline

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

// The way of a key that only a server has: keys publish finds it and saves it, and revoke --mine adds it. The names hold
// RevokeMine.

const rmSettings = `version: 1
kind: personal
person: {name: Quokka Tester, address: quokka@example.org}
policy:
  stores: [openpgp-card, software]
  min_firmware: 5.7.0
  pin_policy: [once]
  require_name_constraints: true
  validity_months: 13
`

// rmWorld is a bundle and a server that has count keys more under the main key with the label.
func rmWorld(t *testing.T, label string, count int) (c *acCase, net func(*Env), extra []string) {
	t.Helper()
	b := rvBundle(t)
	if err := os.WriteFile(filepath.Join(b.Dir, "ritueel.yaml"), []byte(rmSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	had := rmKeys(toState(t, b.Dir), label)
	for i := range count {
		b.AddSubkey(label, severaltest.Born.Add(time.Duration(i+1)*time.Hour))
	}
	w := servertest.New(publish.OpenPGPOrg, publish.Ubuntu)
	w.At(publish.Ubuntu).Put(b.Certificate(label))
	copied, err := openpgp.ReadPublicCopy(b.Certificate(label))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range copied.Subkeys {
		if !slices.Contains(had, s.Fingerprint) {
			extra = append(extra, s.Fingerprint)
		}
	}
	config := filepath.Join(t.TempDir(), "ritueel")
	c = &acCase{rcCase: &rcCase{t: t, bundle: b.Dir}, now: severaltest.Born.AddDate(0, 1, 0)}
	return c, func(e *Env) { e.Network, e.ConfigDir = w, config }, extra
}

func rmKeys(st *personalstate.State, label string) []string {
	var out []string
	for _, k := range st.MainKeys {
		for _, s := range k.Subkeys {
			if k.Label == label {
				out = append(out, s.Fingerprint)
			}
		}
	}
	return out
}

// rmNext is the command of revoke that a run prints.
func rmNext(t *testing.T, out string) []string {
	t.Helper()
	for line := range strings.Lines(out) {
		if args, ok := strings.CutPrefix(strings.TrimSpace(line), "ritueel revoke"); ok {
			return append([]string{"revoke"}, strings.Fields(args)...)
		}
	}
	t.Fatalf("no command:\n%s", out)
	return nil
}

func TestRevokeMineTheLifeOfAKeyThatOnlyAServerHas(t *testing.T) {
	for _, label := range []string{"A", "B"} {
		t.Run(label, func(t *testing.T) {
			c, net, extra := rmWorld(t, label, 2)
			before := rvSnapshot(t, c.bundle)
			file := filepath.Join(t.TempDir(), "found.asc")
			find := []string{"keys", "publish", "--find-older", "--mine", extra[0], "--mine", extra[1]}

			// without a file the run says what is missing, and that is no failure
			r := lcPty(c, net, nil, find...)
			if r.code != ExitOK || !strings.Contains(r.stdout, "Give the same command again with --save FILE") || strings.Contains(r.stdout, "ritueel revoke") {
				t.Fatalf("without --save: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			r = lcPty(c, net, nil, append(find, "--save", file)...)
			if r.code != ExitOK || !strings.Contains(r.stdout, "It talks to no server.") {
				t.Fatalf("publish: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			next := rmNext(t, r.stdout)
			want := []string{"revoke", "--mine", extra[0], "--mine", extra[1], "--found", file}
			slices.Sort(want)
			if got := slices.Sorted(slices.Values(next)); !slices.Equal(got, want) {
				t.Errorf("the next command: %q", next)
			}
			for path, data := range rvSnapshot(t, c.bundle) {
				if before[path] != data {
					t.Errorf("keys publish changed %s", path)
				}
			}
			if r = lcPty(c, net, nil, append(find, "--save", file)...); r.code != ExitRefused || !strings.Contains(r.stderr, "is there already") {
				t.Errorf("the file is there already: (%d, %q)", int(r.code), r.stderr)
			}
			if r = lcPty(c, net, nil, append(find, "--save", filepath.Join(c.bundle, "found.asc"))...); r.code != ExitRefused || !strings.Contains(r.stderr, "in the bundle folder") {
				t.Errorf("a file in the bundle: (%d, %q)", int(r.code), r.stderr)
			}

			// one yes, and no PIN, no passphrase and no server: the environment has none of them
			r = lcPty(c, nil, []lcAnswer{lcConfirm}, next...)
			if r.code != ExitOK {
				t.Fatalf("revoke: (%d, %q)", int(r.code), r.stderr)
			}
			for _, words := range []string{"adds 2 day-to-day keys to the public key of the main key " + label, "you say that you made them", "no card and no key file is asked for",
				"publish the changed certificate"} {
				if !strings.Contains(r.stderr, words) {
					t.Errorf("revoke does not say %q:\n%s", words, r.stderr)
				}
			}
			if keys := rmKeys(toState(t, c.bundle), label); !slices.Contains(keys, extra[0]) || !slices.Contains(keys, extra[1]) {
				t.Errorf("the keys of %s are %v, and %v were added", label, keys, extra)
			}
			if h := c.do("check", "history"); h.code != ExitOK {
				t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
			}
			lcGnuPG(c, label, nil)
			if r = lcPty(c, net, nil, "keys", "publish", "--find-older"); r.code != ExitOK || strings.Contains(r.stdout, "Did you make this key?") {
				t.Errorf("after the addition: (%d, %q)", int(r.code), r.stdout)
			}
			if r = lcPty(c, nil, nil, next...); r.code != ExitRefused || !strings.Contains(r.stderr, "in your own copy already") {
				t.Errorf("a second time: (%d, %q)", int(r.code), r.stderr)
			}
		})
	}
}

// The command of a plan that adds and ends names both, and the key directory only when the key that was brought along signs.
func TestRevokeMineThePlanThatAddsAndEnds(t *testing.T) {
	for label, tail := range map[string]string{"A": " --key-dir DIR", "B": ""} {
		c, net, extra := rmWorld(t, label, 1)
		file := filepath.Join(t.TempDir(), "found.asc")
		r := lcPty(c, net, nil, "keys", "publish", "--find-older", "--mine", extra[0], "--unused", extra[0], "--save", file)
		want := "  ritueel revoke --mine " + extra[0] + " --found " + file + " --unused " + extra[0] + tail + "\n"
		if r.code != ExitOK || !strings.Contains(r.stdout, want) {
			t.Errorf("%s: (%d, %q), want %q", label, int(r.code), r.stdout, want)
		}
		if saved, err := os.ReadFile(file); err != nil || !strings.HasPrefix(string(saved), "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
			t.Errorf("the file: %v\n%s", err, saved)
		}
		usage := revokeKeysNeedKeyDir
		args := []string{"revoke", "--mine", extra[0], "--found", file, "--unused", extra[0]}
		if label == "B" {
			usage, args = revokeKeysNoKeyDir, append(args, "--key-dir", t.TempDir())
		}
		if r = lcPty(c, nil, nil, args...); r.code != ExitUsage || !strings.Contains(r.stderr, usage) {
			t.Errorf("%s: (%d, %q), want %q", label, int(r.code), r.stderr, usage)
		}
	}
}

func TestRevokeMineAPathInACommandIsPlainOrTheWordFILE(t *testing.T) {
	for path, want := range map[string]string{
		"/tmp/a-b_c+1.asc": "/tmp/a-b_c+1.asc", "found.asc": "found.asc", "": "FILE", "-x": "FILE", "a b": "FILE", "$(id)": "FILE", "a\x1b": "FILE", "é": "FILE",
	} {
		if got := pathWord(path); got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
		}
	}
}
