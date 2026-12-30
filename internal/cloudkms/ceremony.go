package cloudkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"atoom.id/common/call"
	"atoom.id/key/awskms"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/purpose"
	"atoom.id/key/signer"
	"atoom.id/socket"

	"ritueel.id/ritueel/internal/keystore"
)

// Kind is a key in AWS KMS: the store aws-kms.
const Kind keystore.Kind = "aws-kms"

// signTimeout is the time that the checks and one signature have together.
const signTimeout = 2 * time.Minute

var (
	// ErrNotChecked marks a report that opens no key: it is not from this ceremony, or a check refused or did not run.
	ErrNotChecked = errors.New("cloudkms: the key was not checked by this ceremony")
	// ErrNotADigest marks something that is not a SHA-384 digest. It never reaches the service.
	ErrNotADigest = errors.New("cloudkms: a cloud root key signs a SHA-384 digest and nothing else")
	// ErrClosed marks a key that was closed.
	ErrClosed = errors.New("cloudkms: the key is closed")
)

// Ceremony is a session of the ceremony role: it reads a key and signs with it. The clients are of two Regions: Key
// of Settings.Region and Replica of Settings.ReplicaRegion. Nothing signs in the replica Region.
type Ceremony struct {
	Settings Settings
	Key      CeremonyAPI
	Replica  ReadAPI
	Identity IdentityAPI
}

// Check runs all nine checks of the page: the eight of [Reader.Check], and that the credentials are a session of the
// ceremony role.
func (c *Ceremony) Check(ctx context.Context, want Want) (*Report, error) {
	if c.Identity == nil || c.Key == nil {
		return nil, errors.New("cloudkms: a ceremony needs the client that says whose session it is")
	}
	rep, err := Reader{Settings: c.Settings, Key: c.Key, Replica: c.Replica}.Check(ctx, want)
	if err != nil {
		return nil, err
	}
	name, err := session(ctx, c.Identity, c.Settings.CeremonyRole, c.Settings.Account)
	if errors.Is(err, errSession) {
		rep.add("9", []finding{{CodeSession, "the credentials are not a live session of the ceremony role: take a session of the ceremony role again"}})
	} else {
		rep.add("9", nil, err)
	}
	rep.Session = name
	rep.ceremony = c
	return rep, nil
}

// Session runs check 9 alone and returns the ARN of the session. A birth asks it before it makes a key, so that a wrong
// or an expired session costs no key. It is no check of a key: [Ceremony.Open] needs a report of all nine.
func (c *Ceremony) Session(ctx context.Context) (string, error) {
	if ctx == nil || c == nil || c.Identity == nil {
		return "", errors.New("cloudkms: a ceremony needs the client that says whose session it is")
	}
	name, err := session(ctx, c.Identity, c.Settings.CeremonyRole, c.Settings.Account)
	if err != nil {
		return "", sessionRefusal(err, "the credentials are not a live session of the ceremony role: take a session of the ceremony role again")
	}
	return name, nil
}

// Open returns the key that signs, for a report of this ceremony in which every check passed. When the policy changed
// since the last ceremony, a person must have confirmed it with [Report.Confirm].
//
// ctx ends every signature of the key. The signer is atom's driver, linked in process, with the making of keys off.
// The driver gets a client that has two reads and Sign for this one key, and refuses every other call.
func (c *Ceremony) Open(ctx context.Context, rep *Report) (*Key, error) {
	if ctx == nil || rep == nil || rep.ceremony != c {
		return nil, ErrNotChecked
	}
	if err := rep.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotChecked, err)
	}
	if rep.Changed() && !rep.confirmed {
		return nil, ErrPolicyChanged
	}
	// From here on the policies are the ones that the person saw. Another one, at any signature, stops it.
	want := rep.want
	want.PolicySHA256, want.ReplicaPolicySHA256 = rep.PolicySHA256, rep.ReplicaPolicySHA256

	name := want.Tags.Purpose
	svc, err := awskms.New(awskms.Options{
		KMS:        &onlySign{api: c.Key, arn: want.KeyARN},
		Purposes:   []purpose.Declaration{{Name: name, Algorithm: purpose.ES384, Operations: []purpose.Operation{purpose.Sign}}},
		KeyIDs:     map[string]string{name: want.KeyARN},
		CreateKeys: false,
		Logger:     slog.New(slog.DiscardHandler), // the driver logs the text of an error, which names principals
	})
	if err != nil {
		return nil, fmt.Errorf("cloudkms: the key driver cannot start: %w", err)
	}
	path, h := svc.Handler()
	hc, stop := socket.InProcess(path, h)
	client := keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...)
	s, err := signer.New(ctx, client, name, signer.WithTimeout(callTimeout))
	if err != nil {
		stop()
		return nil, fmt.Errorf("cloudkms: the key cannot be opened: %w", err)
	}
	if !want.PublicKey.Equal(s.Public()) {
		stop()
		return nil, &Refusal{Check: "2", Code: CodeKeyMismatch, Detail: "the public key is not the one in the bundle"}
	}
	return &Key{ctx: ctx, ceremony: c, want: want, signer: s, stop: stop}, nil
}

// Key is a key of a cloud root that signs. Before each signature all nine checks run again (record 0004, rule 7).
type Key struct {
	ctx      context.Context
	ceremony *Ceremony
	want     Want
	signer   *signer.Signer

	mu   sync.Mutex
	stop func() // nil after Close
}

var _ keystore.Key = (*Key)(nil)

// Public returns the public key of the bundle, which the service gave too.
func (k *Key) Public() crypto.PublicKey { return k.want.PublicKey }

// Sign signs a SHA-384 digest, after the nine checks passed once more. The random source is not used: the service has
// its own. atom's signer verifies the signature with the public key before it is returned.
//
// Between the last check and the signature someone with the admin role can still change the policy. Nothing in AWS
// closes that gap; the audit trail shows it.
func (k *Key) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != sha512.Size384 {
		return nil, ErrNotADigest
	}
	digest = bytes.Clone(digest)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stop == nil {
		return nil, ErrClosed
	}
	ctx, cancel := context.WithTimeout(k.ctx, signTimeout)
	defer cancel()
	rep, err := k.ceremony.Check(ctx, k.want)
	if err != nil {
		return nil, err
	}
	if err := rep.Err(); err != nil {
		return nil, err
	}
	if rep.Changed() {
		return nil, ErrPolicyChanged
	}
	sig, err := k.signer.WithContext(ctx).Sign(rand, digest, crypto.SHA384)
	if err != nil {
		if ended := ctx.Err(); ended != nil {
			return nil, &CallError{Call: "Sign", ended: ended}
		}
		return nil, fmt.Errorf("cloudkms: the key did not sign: %w", err)
	}
	return sig, nil
}

// Kind is aws-kms.
func (k *Key) Kind() keystore.Kind { return Kind }

// Copyable is false: the service never gives the private half. A replica is the same key, not a copy that someone holds.
func (k *Key) Copyable() bool { return false }

// Warnings is empty.
func (k *Key) Warnings() []string { return nil }

// Close ends the use of the key. A second Close does nothing.
func (k *Key) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stop != nil {
		k.stop()
		k.stop = nil
	}
	return nil
}

// errNoSuchCall is the answer to every call of the driver that a ceremony has no use for.
var errNoSuchCall = errors.New("cloudkms: a ceremony reads one key and signs with it, and makes no other call")

// onlySign is the client that atom's driver gets: DescribeKey, GetPublicKey and Sign for one key, and Sign for a
// SHA-384 digest only. The key policy asks the service for the same; this asks before anything is sent.
type onlySign struct {
	api CeremonyAPI
	arn string
}

var _ awskms.API = (*onlySign)(nil)

func (o *onlySign) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if text(in.KeyId) != o.arn {
		return nil, errNoSuchCall
	}
	return o.api.DescribeKey(ctx, in, opts...)
}

func (o *onlySign) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if text(in.KeyId) != o.arn {
		return nil, errNoSuchCall
	}
	return o.api.GetPublicKey(ctx, in, opts...)
}

func (o *onlySign) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	if text(in.KeyId) != o.arn || in.MessageType != types.MessageTypeDigest || in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha384 ||
		len(in.Message) != sha512.Size384 || len(in.GrantTokens) > 0 {
		return nil, errNoSuchCall
	}
	return o.api.Sign(ctx, in, opts...)
}

func (o *onlySign) CreateKey(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) CreateAlias(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) DeriveSharedSecret(context.Context, *kms.DeriveSharedSecretInput, ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) Encrypt(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) GenerateDataKeyPairWithoutPlaintext(context.Context, *kms.GenerateDataKeyPairWithoutPlaintextInput, ...func(*kms.Options)) (*kms.GenerateDataKeyPairWithoutPlaintextOutput, error) {
	return nil, errNoSuchCall
}

func (o *onlySign) ScheduleKeyDeletion(context.Context, *kms.ScheduleKeyDeletionInput, ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	return nil, errNoSuchCall
}
