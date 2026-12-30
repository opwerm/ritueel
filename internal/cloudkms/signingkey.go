package cloudkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"atoom.id/common/call"
	"atoom.id/key/awskms"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/signer"
	"atoom.id/socket"

	keyname "ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// This file is the way of a signing key: a key that signs files, below a main key. It is apart from the way of a root
// key ([Ceremony]) and shares no check with it, so nothing here can loosen a rule of a root. A signing key is a single
// key in one Region, it is used by a workflow with no person there, and its role can read the key and sign and nothing
// else. So the policy, the tags and the grants are not read here: the role has no right to them, and the page of the
// workflow role says so.

// SigningAPI are the calls that sign with a signing key, and all that its role may do. A *kms.Client of one Region has
// them.
type SigningAPI interface {
	DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error)
}

// The codes of a signing key that a root key has not.
const (
	// CodeMultiRegion is a key of many Regions. That is how ritueel makes the keys of a cloud root.
	CodeMultiRegion Code = "kms-multi-region"
	// CodeSignature is an answer that is not a signature of the key.
	CodeSignature Code = "kms-signature"
)

// ErrKeyName marks a name that is not the ARN of one key. An alias is one: it can be pointed at another key.
var ErrKeyName = errors.New("cloudkms: a signing key is named by the ARN of one key, not by an alias or an id")

const (
	signingCheck   = "signing-key"
	signingPurpose = "release"
	// multiRegionID starts the id of every key of many Regions.
	multiRegionID = "mrk-"
)

func refuseSigning(code Code, detail string) *Refusal {
	return &Refusal{Check: signingCheck, Code: code, Detail: detail}
}

// SigningRegion is the Region of the key that the ARN names. The error is an [ErrKeyName], or a [Refusal] with
// [CodeMultiRegion]. No call is made.
func SigningRegion(arn string) (string, error) {
	name, err := keyname.ParseKeyARN(arn)
	if err != nil {
		return "", ErrKeyName
	}
	if strings.HasPrefix(name.ID, multiRegionID) {
		return "", errMultiRegion
	}
	return name.Region, nil
}

var errMultiRegion = refuseSigning(CodeMultiRegion, "the key in the service is a key of many Regions, as a root key is; a signing key is a single key")

// SigningKey is a signing key that signs digests.
type SigningKey struct {
	ctx    context.Context
	pub    *ecdsa.PublicKey
	calls  *signingCalls
	signer *signer.Signer

	mu   sync.Mutex
	stop func() // nil after Close
}

var _ crypto.Signer = (*SigningKey)(nil)

// OpenSigningKey opens the key with the ARN. It is refused when it is not a single, enabled P-384 key for signing that
// was born in the service, or when its public key is not pub, which the caller has from the public key file.
//
// ctx ends every signature. The signer is atom's driver, linked in process, with the making of keys off.
func OpenSigningKey(ctx context.Context, api SigningAPI, arn string, pub *ecdsa.PublicKey) (*SigningKey, error) {
	if ctx == nil || api == nil || pub == nil {
		return nil, errors.New("cloudkms: a signing key needs a context, a client and the public key")
	}
	if _, err := SigningRegion(arn); err != nil {
		return nil, err
	}
	calls := &signingCalls{api: api, arn: arn}
	svc, err := awskms.New(awskms.Options{
		KMS:        calls,
		Purposes:   []purpose.Declaration{{Name: signingPurpose, Algorithm: purpose.ES384, Operations: []purpose.Operation{purpose.Sign}}},
		KeyIDs:     map[string]string{signingPurpose: arn},
		CreateKeys: false,
		Logger:     slog.New(slog.DiscardHandler), // the driver logs the text of an error, which names principals
	})
	if err != nil {
		return nil, fmt.Errorf("cloudkms: the key driver cannot start: %w", err)
	}
	path, h := svc.Handler()
	hc, stop := socket.InProcess(path, h)
	client := keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...)
	s, err := signer.New(ctx, client, signingPurpose, signer.WithTimeout(callTimeout))
	if err != nil {
		stop()
		return nil, calls.why(ctx, "GetPublicKey", err)
	}
	if !pub.Equal(s.Public()) {
		stop()
		return nil, refuseSigning(CodeKeyMismatch, "the public key in the service is not the one of the signing key in the public key file")
	}
	return &SigningKey{ctx: ctx, pub: pub, calls: calls, signer: s, stop: stop}, nil
}

// Public returns the public key.
func (k *SigningKey) Public() crypto.PublicKey { return k.pub }

// Sign signs a SHA-384 digest. The random source is not used: the service has its own. The signature is verified with
// the public key before it is returned.
func (k *SigningKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != sha512.Size384 {
		return nil, ErrNotADigest
	}
	digest = bytes.Clone(digest)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stop == nil {
		return nil, ErrClosed
	}
	sig, err := k.signer.Sign(rand, digest, crypto.SHA384)
	if err != nil {
		return nil, k.calls.why(k.ctx, "Sign", err)
	}
	if !ecdsa.VerifyASN1(k.pub, digest, sig) {
		return nil, errNotSigned
	}
	return sig, nil
}

var errNotSigned = refuseSigning(CodeSignature, "the answer of the service is not a signature of the signing key")

// Close ends the use of the key. A second Close does nothing.
func (k *SigningKey) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stop != nil {
		k.stop()
		k.stop = nil
	}
}

// signingCalls is the client that atom's driver gets: the three calls about one key, and Sign for a SHA-384 digest
// only. It refuses every other call before anything is sent.
//
// The driver gives its own words to what goes wrong, without the code of the service. So the last fault is kept here.
type signingCalls struct {
	noOtherCall
	api SigningAPI
	arn string

	mu   sync.Mutex
	last error
}

var _ awskms.API = (*signingCalls)(nil)

func (c *signingCalls) keep(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = err
	return err
}

// why is the reason for a fault of the driver: what the service or this client said, or the end of the context.
func (c *signingCalls) why(ctx context.Context, name string, err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.last != nil:
		return c.last
	case ctx.Err() != nil:
		return &CallError{Call: name, ended: ctx.Err()}
	case errors.Is(err, signer.ErrVerify) || name == "Sign":
		return errNotSigned // the service answered with no error, and the driver or the signer did not take the answer
	}
	return refuseSigning(CodeKeySpec, "the key in the service is not one that the key driver takes")
}

func (c *signingCalls) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if text(in.KeyId) != c.arn || len(in.GrantTokens) > 0 {
		return nil, errNoSuchCall
	}
	out, err := answered(ctx, "DescribeKey", func(ctx context.Context) (*kms.DescribeKeyOutput, error) {
		return c.api.DescribeKey(ctx, in, opts...)
	})
	if err != nil {
		return nil, c.keep(err)
	}
	if out.KeyMetadata == nil {
		return nil, c.keep(&CallError{Call: "DescribeKey"})
	}
	if r := judgeSigningKey(out.KeyMetadata, c.arn); r != nil {
		return nil, c.keep(r)
	}
	return out, nil
}

// judgeSigningKey returns the first reason to refuse the key, or nil.
func judgeSigningKey(m *types.KeyMetadata, arn string) error {
	for _, r := range []struct {
		ok    bool
		why   Code
		words string
	}{
		{text(m.Arn) == arn, CodeAccount, "the service describes another key than the one that was asked for"},
		{(m.MultiRegion == nil || !*m.MultiRegion) && m.MultiRegionConfiguration == nil, CodeMultiRegion, errMultiRegion.Detail},
		{m.KeySpec == types.KeySpecEccNistP384, CodeKeySpec, "the key is not of the spec ECC_NIST_P384"},
		{m.KeyUsage == types.KeyUsageTypeSignVerify, CodeKeySpec, "the key is not for SIGN_VERIFY"},
		{m.Origin == types.OriginTypeAwsKms, CodeKeySpec, "the key was not born in the service (its origin is not AWS_KMS)"},
		{m.KeyManager == types.KeyManagerTypeCustomer, CodeKeySpec, "the key is not managed by the holder"},
		{m.KeyState == types.KeyStateEnabled, CodeState, "the key is not enabled"},
	} {
		if !r.ok {
			return refuseSigning(r.why, r.words)
		}
	}
	return nil
}

func (c *signingCalls) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if text(in.KeyId) != c.arn || len(in.GrantTokens) > 0 {
		return nil, errNoSuchCall
	}
	out, err := answered(ctx, "GetPublicKey", func(ctx context.Context) (*kms.GetPublicKeyOutput, error) {
		return c.api.GetPublicKey(ctx, in, opts...)
	})
	if err != nil {
		return nil, c.keep(err)
	}
	return out, nil
}

func (c *signingCalls) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	if text(in.KeyId) != c.arn || in.MessageType != types.MessageTypeDigest || in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha384 ||
		len(in.Message) != sha512.Size384 || len(in.GrantTokens) > 0 {
		return nil, errNoSuchCall
	}
	out, err := answered(ctx, "Sign", func(ctx context.Context) (*kms.SignOutput, error) {
		return c.api.Sign(ctx, in, opts...)
	})
	if err != nil {
		return nil, c.keep(err)
	}
	return out, nil
}

// noOtherCall refuses the calls of the driver that a signing key has no use for.
type noOtherCall struct{}

func (noOtherCall) CreateKey(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) CreateAlias(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) DeriveSharedSecret(context.Context, *kms.DeriveSharedSecretInput, ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) Encrypt(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) GenerateDataKeyPairWithoutPlaintext(context.Context, *kms.GenerateDataKeyPairWithoutPlaintextInput, ...func(*kms.Options)) (*kms.GenerateDataKeyPairWithoutPlaintextOutput, error) {
	return nil, errNoSuchCall
}

func (noOtherCall) ScheduleKeyDeletion(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	return nil, errNoSuchCall
}
