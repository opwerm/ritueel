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

// revoke --mine, --lost and --unused: the ceremony behind the plan of keys publish --find-older (record 0021, rules 11 and
// 13). publish talks to servers and signs nothing, and this command writes the bundle and talks to no server, so the two are
// two processes. The answers have the same words in both. The bytes of a key that only a server has come from publish in a
// file, which holds public keys and nothing else.

// flagLost, flagUnused and flagMine are what a person says about a day-to-day key, in revoke and in keys publish. flagFound
// gives the file that keys publish --save wrote for the keys of --mine.
const (
	flagLost   = "lost"
	flagUnused = "unused"
	flagMine   = "mine"
	flagFound  = "found"
)

// namedKeyFlags are the flags of revoke that name day-to-day keys, or give their file.
var namedKeyFlags = []string{flagMine, flagFound, flagLost, flagUnused}

// The words of the usage errors of revoke --mine, --lost and --unused.
const (
	revokeKeysAlone      = "revoke --mine, --lost and --unused name day-to-day keys, and take no main key, no --card, --reason, --material or --removal: the flag says what is done"
	revokeKeysTwice      = "one key is given with --lost and with --unused: give it once"
	revokeKeysNoTerminal = "revoke --mine, --lost and --unused show a plan to confirm at a terminal, and to end a key they ask for a PIN or a passphrase there; standard input is not a terminal: run it at a terminal"
	revokeKeysNeedKeyDir = "these keys belong to the main key that you brought along, which signs with its key file: give --key-dir DIR, the key directory of the adoption"
	revokeKeysNoKeyDir   = "these keys belong to the published key, which signs on its root card and opens no key file: leave --key-dir out"
	revokeKeysNoSigning  = "adding keys signs nothing and opens no key file: leave --key-dir out"
	revokeMineFound      = "--mine and --found go together: --mine names a key that you made, and --found gives the file that ritueel keys publish --find-older --mine FINGERPRINT --save FILE wrote"
	revokeFoundUnread    = "the file of --found cannot be read: give the file that ritueel keys publish --find-older and --save wrote, a regular file"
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

// namedKeysOfFlags are the keys that the flags name, without the content of the file of --found.
func namedKeysOfFlags(c *Call) (keys ceremony.NamedKeys, err error) {
	switch {
	case c.FlagSet(flagMine) != c.FlagSet(flagFound) || c.FlagSet(flagFound) && c.FlagString(flagFound) == "":
		return keys, UsageError{Msg: revokeMineFound}
	case c.FlagCount(flagFound) > 1:
		return keys, UsageError{Msg: "--" + flagFound + " is given once"}
	}
	if c.FlagSet(flagMine) {
		for _, typed := range c.FlagStrings(flagMine) {
			fp, err := readFingerprint(typed)
			if err != nil {
				return keys, UsageError{Msg: "--" + flagMine + " " + err.Error()}
			}
			if !slices.Contains(keys.Add, fp) {
				keys.Add = append(keys.Add, fp)
			}
		}
	}
	keys.End, err = endKeysOfFlags(c)
	return keys, err
}

// runRevokeKeys is revoke --mine, --lost and --unused: it judges the named keys, protects the process, and runs the
// ceremony, as revoke --card does.
func runRevokeKeys(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 || slices.ContainsFunc([]string{flagCard, flagReason, flagMaterial, flagRemoval}, c.FlagSet) {
		return nil, UsageError{Msg: revokeKeysAlone}
	}
	keys, err := namedKeysOfFlags(c)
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
	if len(keys.Add) > 0 {
		if keys.Found, err = readStoredUpTo(c.FlagString(flagFound), revokeFoundUnread, openpgp.MaxServedBytes); err != nil {
			return nil, Refusal{Reasons: []string{ceremony.ReasonFoundFile}, Msg: err.Error() + "; nothing was written"}
		}
	}
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return nil, applyError(err)
	}
	// Judged before anything is asked: whether the keys can be added and ended, and which main key signs.
	judged, err := ceremony.JudgeNamedKeys(ctx, w.FS, keys, c.Env.Now())
	if err != nil {
		_ = w.Close() // nothing was written, and the refusal is what counts
		return nil, applyError(err)
	}
	return runSubkeyRevocation(ctx, c, subkeyRevocation{
		writer: w, dir: dir, terminal: terminal, judged: judged,
		in:        ceremony.RunIn{Keys: keys},
		needsKeys: revokeKeysNeedKeyDir, noKeys: revokeKeysNoKeyDir,
	})
}
