package verifier

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/jsonset"
)

// A signature is checked by gpgv and sqv, which need no agent. Whether GnuPG takes a secret key and decrypts with it
// only gpg can say, with an agent. GPGHome runs gpg in a new home of its own, so that no file, key or agent of the
// person on the machine is read or changed, and with the smart-card daemon switched off, so that no card is touched.

// GPGHome is a GnuPG home of one test, with its own agent. [NewGPGHome] makes it.
type GPGHome struct {
	dir     string
	gpg     string
	gpgconf string
}

// NewGPGHome makes a new empty home with disable-scdaemon in the configuration of its agent, written before any
// program of GnuPG runs. When the test ends, the daemons of this home are stopped and the home is removed. The test is
// skipped, or fails, when gpg is missing (see [Require]).
func NewGPGHome(t testing.TB) *GPGHome {
	t.Helper()
	h := &GPGHome{gpg: Require(t, "gpg"), gpgconf: Require(t, "gpgconf")}
	// A short name: the folder of a test can be too long for the socket of the agent.
	dir, err := os.MkdirTemp("", "gh") //nolint:usetesting // t.TempDir has the name of the test in its path
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	h.dir = dir
	t.Cleanup(func() {
		// Both name the home, so only its own daemons are stopped and only its own socket folder is removed.
		if out, err := h.run(h.gpgconf, nil, "--homedir", h.dir, "--kill", "all"); err != nil {
			t.Errorf("verifier: gpgconf --kill: %v: %s", err, jsonset.Escape(out.stderr))
		}
		_, _ = h.run(h.gpgconf, nil, "--homedir", h.dir, "--remove-socketdir") // fails where there is no socket folder
		if err := os.RemoveAll(h.dir); err != nil {
			t.Errorf("verifier: %v", err)
		}
	})
	if err := os.WriteFile(filepath.Join(dir, "gpg-agent.conf"), []byte("disable-scdaemon\n"), 0o600); err != nil {
		t.Fatalf("verifier: %v", err)
	}
	return h
}

// Run runs gpg on this home, in batch mode and with --pinentry-mode error, so that no prompt for a passphrase or a PIN
// can appear, with stdin as its standard input. It returns the standard output, and as
// status the status lines and the messages of gpg together. An exit with a code other than 0 is an error. A test must
// not act on the text of the status beyond what it asserts.
func (h *GPGHome) Run(stdin []byte, args ...string) (stdout []byte, status string, err error) {
	out, err := h.run(h.gpg, stdin, append([]string{"--homedir", h.dir, "--batch", "--no-tty", "--pinentry-mode", "error", "--status-fd", "2"}, args...)...)
	return []byte(out.stdout), out.stderr, err
}

type gpgOutput struct{ stdout, stderr string }

// run runs one program with a time limit and with an environment that names only this home.
func (h *GPGHome) run(bin string, stdin []byte, args ...string) (gpgOutput, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"HOME=" + h.dir, "GNUPGHOME=" + h.dir, "LC_ALL=C", "LANGUAGE=C", "TZ=UTC"}
	cmd.Stdin = bytes.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	// An agent that gpg starts may hold the pipes open after gpg ends.
	cmd.WaitDelay = toolTimeout / 10
	err := cmd.Run()
	if ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	}
	return gpgOutput{o.String(), e.String()}, err
}
