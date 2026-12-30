package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/openpgp"
)

// SigningService makes the client of a signing key in a Region of the cloud key service, with the caller's own
// credentials.
type SigningService func(ctx context.Context, region string) (cloudkms.SigningAPI, error)

const (
	flagSigningKey = "signing-key"
	flagKMSKey     = "kms-key"
	flagReplace    = "replace"
	// signatureEnding is added to the name of the file when --out is not given.
	signatureEnding = ".asc"
)

// The reason codes of sign release that no other package has.
const (
	reasonReleaseFile = "release-file"
	reasonOutputFile  = "output-file"
	reasonKMSDenied   = "kms-access-denied"
)

// signSpec is the word sign. It signs with a signing key and never with a root key or a main key (record 0031).
var signSpec = spec{
	name:  "sign",
	usage: "sign with a signing key that a main key has bound",
	subs: []spec{{
		name:      "release",
		usage:     "sign one file with a signing key in AWS KMS and write a detached OpenPGP signature",
		argsUsage: "FILE --public PUBLIC --signing-key FINGERPRINT --kms-key ARN [--out FILE] [--replace]",
		flags:     signReleaseFlags,
		run:       runSignRelease,
		secrets:   opensNothing, // the key stays in the service
	}},
}

func signReleaseFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagPublic, Usage: "the public key file `PUBLIC`, with the main key and the signing key; needed"},
		&ucli.StringFlag{Name: flagSigningKey, Usage: "the `FINGERPRINT` of the signing key, 40 hexadecimal digits; needed"},
		&ucli.StringFlag{Name: flagKMSKey, Usage: "the `ARN` of the signing key in AWS KMS, and no alias; needed"},
		&ucli.StringFlag{Name: flagOut, Usage: "write the signature to `FILE`; without it, the name of the signed file and " + signatureEnding},
		&ucli.BoolFlag{Name: flagReplace, Usage: "replace the signature file when it is there"},
	}
}

// signRequest is the command line of sign release.
type signRequest struct {
	file, public, fingerprint, kmsKey, region, out string
	replace                                        bool
}

func signRequestOf(c *Call) (*signRequest, error) {
	usage := func(format string, args ...any) error { return UsageError{Msg: fmt.Sprintf(format, args...)} }
	if len(c.Args) != 1 {
		return nil, usage("sign release takes exactly one FILE, the file to sign")
	}
	if c.FlagSet("dir") {
		return nil, usage("sign release uses no bundle: leave --dir out")
	}
	for _, name := range []string{flagPublic, flagSigningKey, flagKMSKey} {
		if c.FlagString(name) == "" {
			return nil, usage("sign release needs --%s", name)
		}
	}
	for _, name := range []string{flagPublic, flagSigningKey, flagKMSKey, flagOut} {
		if c.FlagCount(name) > 1 {
			return nil, usage("--%s is given once", name)
		}
	}
	r := &signRequest{
		file: c.Args[0], public: c.FlagString(flagPublic), fingerprint: strings.ToLower(c.FlagString(flagSigningKey)),
		kmsKey: c.FlagString(flagKMSKey), out: c.FlagString(flagOut), replace: c.FlagBool(flagReplace),
	}
	if raw, err := hex.DecodeString(r.fingerprint); err != nil || len(raw) != 20 {
		return nil, usage("--%s needs a whole fingerprint, 40 hexadecimal digits with no spaces", flagSigningKey)
	}
	switch {
	case !c.FlagSet(flagOut):
		r.out = r.file + signatureEnding
	case r.out == "":
		return nil, usage("--%s needs a file name", flagOut)
	}
	return r, nil
}

// runSignRelease signs one file. The order is: the command line, the public key file and what it says about the key,
// the files, and only then the service. The signature is written after it was verified. It asks nothing.
func runSignRelease(ctx context.Context, c *Call) (*Result, error) {
	req, err := signRequestOf(c)
	if err != nil {
		return nil, err
	}
	if req.region, err = cloudkms.SigningRegion(req.kmsKey); err != nil {
		return nil, signFault(err)
	}
	public, key, err := readSigningKey(c, req)
	if err != nil {
		return nil, err
	}
	in, err := nameFile(req.file)
	if err != nil {
		return nil, err
	}
	defer in.close()
	file, info, err := in.open()
	if err != nil {
		return nil, fileFault("the file to sign", reasonReleaseFile, err)
	}
	defer func() { _ = file.Close() }() // it was only read
	out, err := nameFile(req.out)
	if err != nil {
		return nil, err
	}
	defer out.close()
	if err := out.free(req, info); err != nil {
		return nil, err
	}

	sum := sha256.New()
	sig, err := signWithService(ctx, c, req, key, io.TeeReader(file, sum))
	if err != nil {
		return nil, signFault(err)
	}
	if err := out.write(sig, req.replace); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, errTaken(out.name)
		}
		return nil, fmt.Errorf("the signature could not be written: %w", err)
	}
	return signResult(req, key, []CheckedFile{
		{Name: in.name, SHA256: hex.EncodeToString(sum.Sum(nil))},
		{Name: filepath.Base(req.public), SHA256: digest(public)},
	}, digest(sig)), nil
}

// readSigningKey reads the public key file and finds the key that may sign now.
func readSigningKey(c *Call, req *signRequest) ([]byte, *openpgp.SigningKey, error) {
	public, wrong, err := readInput(req.public)
	switch {
	case wrong != "":
		return nil, nil, Refusal{Reasons: []string{string(openpgp.CodePublicKeyFile)}, Msg: wrong}
	case err != nil:
		return nil, nil, fmt.Errorf("the public key file cannot be read: %w", err)
	}
	key, err := openpgp.ReadSigningKey(public, req.fingerprint, c.Env.Now())
	if err != nil {
		return nil, nil, signFault(err)
	}
	return public, key, nil
}

// free says whether the signature may get its name. The look is early, so that nothing is signed in vain; the write
// looks again.
func (f *namedFile) free(req *signRequest, signed fs.FileInfo) error {
	there, err := f.root.Lstat(f.name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("the place of the signature cannot be read: %w", err)
	case !req.replace:
		return errTaken(f.name)
	case !there.Mode().IsRegular():
		return Refusal{Reasons: []string{reasonOutputFile}, Msg: f.name + " is not a regular file, and it is not replaced"}
	}
	public, err := os.Stat(req.public)
	if err != nil {
		return fmt.Errorf("the public key file cannot be read: %w", err)
	}
	if os.SameFile(there, signed) || os.SameFile(there, public) {
		return Refusal{Reasons: []string{reasonOutputFile}, Msg: f.name + " is a file that this run reads, and it is not replaced"}
	}
	return nil
}

func errTaken(name string) error {
	return Refusal{Reasons: []string{reasonOutputFile}, Msg: name + " is there already; give --" + flagReplace + " to replace it"}
}

func fileFault(what, reason string, err error) error {
	if errors.Is(err, errNotPlain) {
		return Refusal{Reasons: []string{reason}, Msg: what + " is refused: " + err.Error()}
	}
	return fmt.Errorf("%s cannot be read: %w", what, err)
}

func signWithService(ctx context.Context, c *Call, req *signRequest, key *openpgp.SigningKey, file io.Reader) ([]byte, error) {
	connect := c.Env.SigningService
	if connect == nil {
		connect = cloudkms.ConnectSigning
	}
	api, err := connect(ctx, req.region)
	if err != nil {
		return nil, err
	}
	remote, err := cloudkms.OpenSigningKey(ctx, api, req.kmsKey, key.PublicKey())
	if err != nil {
		return nil, err
	}
	defer remote.Close()
	return openpgp.SignFile(file, remote, key)
}

// signFault gives an error its exit code: 3 for a check, 4 for a refusal of the service or for another address in its
// place, 2 for a name that is no key, and 1 for everything else.
func signFault(err error) error {
	var key *openpgp.SigningKeyRefusal
	var check *cloudkms.Refusal
	var call *cloudkms.CallError
	var address *cloudkms.AddressError
	switch {
	case errors.As(err, &address):
		return BackendRefusal{Reasons: []string{string(cloudkms.CodeAddress)}, Msg: address.Error()}
	case errors.Is(err, cloudkms.ErrKeyName):
		return UsageError{Msg: "--" + flagKMSKey + " needs the ARN of one key, and no alias and no id"}
	case errors.As(err, &key):
		return Refusal{Reasons: []string{string(key.Code)}, Msg: "refused: " + string(key.Code) + " (" + key.Detail + ")"}
	case errors.As(err, &check) && check.Code == cloudkms.CodeState:
		return BackendRefusal{Reasons: []string{string(check.Code)}, Msg: "refused: " + string(check.Code) + " (" + check.Detail + ")"}
	case errors.As(err, &check):
		return Refusal{Reasons: []string{string(check.Code)}, Msg: "refused: " + string(check.Code) + " (" + check.Detail + ")"}
	case errors.Is(err, cloudkms.ErrDenied):
		return BackendRefusal{Reasons: []string{reasonKMSDenied}, Msg: "refused: " + reasonKMSDenied + " (" + err.Error() + ")"}
	case errors.As(err, &call) && (call.Code == "DisabledException" || call.Code == "KMSInvalidStateException"):
		return BackendRefusal{Reasons: []string{string(cloudkms.CodeState)}, Msg: "refused: " + string(cloudkms.CodeState) + " (the key is not enabled)"}
	}
	return fmt.Errorf("nothing was signed: %w", err)
}

func signResult(req *signRequest, key *openpgp.SigningKey, checked []CheckedFile, sum string) *Result {
	var text strings.Builder
	fmt.Fprintf(&text, "signed: %s\nsigning key: %s\nmain key: %s\n", checked[0].Name, key.Fingerprint(), key.MainKey())
	for _, f := range checked {
		fmt.Fprintf(&text, "%s  %s\n", f.SHA256, f.Name)
	}
	fmt.Fprintf(&text, "%s  %s\n", sum, filepath.Base(req.out))
	return &Result{
		Checked: checked, Artifacts: []ArtifactRef{{Path: req.out, SHA256: sum}}, Fingerprint: key.Fingerprint(), Text: text.String(),
	}
}
