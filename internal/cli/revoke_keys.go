package cli

import (
	"context"
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
)

// revoke --lost and --unused: the ceremony behind the plan of keys publish --find-older (record 0021, rule 11). publish talks
// to servers and signs nothing, and this command signs and talks to no server, so the two are two processes. The answers
// have the same words in both.

// flagLost and flagUnused are what a person says about a day-to-day key, in revoke and in keys publish.
const (
	flagLost   = "lost"
	flagUnused = "unused"
)

// The words of the usage errors of revoke --lost and --unused.
const (
	revokeKeysAlone      = "revoke --lost and --unused name day-to-day keys, and take no main key, no --card, --reason, --material or --removal: the flag says the reason"
	revokeKeysTwice      = "one key is given with --lost and with --unused: give it once"
	revokeKeysNoTerminal = "revoke --lost and --unused show a plan to confirm and ask for a PIN or a passphrase at a terminal, and standard input is not a terminal: run it at a terminal"
	revokeKeysNeedKeyDir = "these keys belong to the main key that you brought along, which signs with its key file: give --key-dir DIR, the key directory of the adoption"
	revokeKeysNoKeyDir   = "these keys belong to the published key, which signs on its root card and opens no key file: leave --key-dir out"
)

// errFingerprint is an argument that is not the fingerprint of a key.
var errFingerprint = errors.New("needs the fingerprint of a key, 40 hexadecimal digits")

// readFingerprint reads the fingerprint of a key as a person copies it: in groups or not, in capitals or not.
func readFingerprint(typed string) (string, error) {
	fp := strings.ToLower(strings.ReplaceAll(typed, " ", ""))
	if len(fp) != 40 || strings.Trim(fp, "0123456789abcdef") != "" {
		return "", errFingerprint
	}
	return fp, nil
}

// endKeysOfFlags are the keys that --lost and --unused name, each once.
func endKeysOfFlags(c *Call) ([]ceremony.EndKey, error) {
	var out []ceremony.EndKey
	for _, f := range []struct {
		flag   string
		reason openpgp.Reason
	}{{flagLost, openpgp.Compromised}, {flagUnused, openpgp.Superseded}} {
		if !c.FlagSet(f.flag) {
			continue
		}
		for _, typed := range c.FlagStrings(f.flag) {
			fp, err := readFingerprint(typed)
			if err != nil {
				return nil, UsageError{Msg: "--" + f.flag + " " + err.Error()}
			}
			k := ceremony.EndKey{Fingerprint: fp, Reason: f.reason}
			i := slices.IndexFunc(out, func(o ceremony.EndKey) bool { return o.Fingerprint == fp })
			switch {
			case i < 0:
				out = append(out, k)
			case out[i] != k:
				return nil, UsageError{Msg: revokeKeysTwice}
			}
		}
	}
	return out, nil
}

// runRevokeKeys is revoke --lost and --unused: it judges the named keys, protects the process, and runs the ceremony, as
// revoke --card does.
func runRevokeKeys(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 || slices.ContainsFunc([]string{flagCard, flagReason, flagMaterial, flagRemoval}, c.FlagSet) {
		return nil, UsageError{Msg: revokeKeysAlone}
	}
	keys, err := endKeysOfFlags(c)
	if err != nil {
		return nil, err
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: revokeKeysNoTerminal}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return nil, applyError(err)
	}
	// Judged before anything is asked: whether the keys can be ended, and which main key signs.
	judged, err := ceremony.JudgeEndedKeys(ctx, w.FS, keys, c.Env.Now())
	if err != nil {
		_ = w.Close() // nothing was written, and the refusal is what counts
		return nil, applyError(err)
	}
	return runSubkeyRevocation(ctx, c, subkeyRevocation{
		writer: w, dir: dir, terminal: terminal, judged: judged,
		in:        ceremony.RunIn{EndKeys: keys},
		needsKeys: revokeKeysNeedKeyDir, noKeys: revokeKeysNoKeyDir,
	})
}
