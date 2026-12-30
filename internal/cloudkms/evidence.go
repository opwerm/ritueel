package cloudkms

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// This file is the reader of a key that a service holds, for check 7 of the hand-off contract
// (docs/reference/hand-off-contract.md, "aws-kms"). It reads and does nothing else: the client it uses is seen
// through [evidenceKMS], which has the three calls of [evidence.API], and the one other call is AssumeRole.

// evidenceKMS is all that the reader asks of the key service.
type evidenceKMS interface {
	DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	GetKeyPolicy(ctx context.Context, in *kms.GetKeyPolicyInput, opts ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
}

// assumeAPI is all that the reader asks of the token service.
type assumeAPI interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, opts ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

const (
	// evidenceAttempts is the most times that one call is made. The time of all calls together is the verifier's.
	evidenceAttempts = 3
	// evidenceSession names the session of the read role in the requester's audit trail.
	evidenceSession = "ritueel-check-request"
	// evidenceSeconds is how long the session of the read role lasts: the shortest that AWS gives.
	evidenceSeconds = 900
)

// EvidenceConnector opens the reader of a service's key. Nothing is loaded and nothing connects until the first
// call of a reader, so a run that meets no key of the store aws-kms reads no AWS configuration.
type EvidenceConnector struct {
	// connect makes the client of one Region for one role; "" is the caller's own credentials.
	connect func(ctx context.Context, region, role string) (evidenceKMS, error)
}

var _ evidence.Connector = (*EvidenceConnector)(nil)

// NewEvidenceConnector makes the connector of the program: the caller's own credentials from the standard places
// of AWS.
func NewEvidenceConnector() *EvidenceConnector { return &EvidenceConnector{connect: connectEvidence} }

// Open returns the reader for roleARN; "" is the caller's own credentials. The Region of each call is the one
// that the ARN of the key names.
func (c *EvidenceConnector) Open(_ context.Context, roleARN string) (evidence.API, error) {
	return &evidenceReader{connect: c.connect, role: roleARN, clients: map[string]evidenceKMS{}}, nil
}

// evidenceReader is one opened reader. It has the three methods of [evidence.API] and no other.
type evidenceReader struct {
	connect func(ctx context.Context, region, role string) (evidenceKMS, error)
	role    string

	mu      sync.Mutex
	clients map[string]evidenceKMS
}

func (r *evidenceReader) client(ctx context.Context, keyARN string) (evidenceKMS, error) {
	arn, err := evidence.ParseKeyARN(keyARN)
	if err != nil {
		return nil, &evidence.APIError{Code: "InvalidArnException"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.clients[arn.Region]; c != nil {
		return c, nil
	}
	c, err := r.connect(ctx, arn.Region, r.role)
	if err != nil {
		return nil, evidenceError(err, r.role)
	}
	r.clients[arn.Region] = c
	return c, nil
}

// DescribeKey reads the description of the key.
func (r *evidenceReader) DescribeKey(ctx context.Context, keyARN string) (*evidence.KeyDescription, error) {
	c, err := r.client(ctx, keyARN)
	if err != nil {
		return nil, err
	}
	out, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &keyARN})
	if err != nil {
		return nil, evidenceError(err, r.role)
	}
	if out == nil || out.KeyMetadata == nil {
		return nil, noAnswer()
	}
	m := out.KeyMetadata
	d := &evidence.KeyDescription{
		ARN: text(m.Arn), KeyID: text(m.KeyId), KeySpec: string(m.KeySpec), KeyUsage: string(m.KeyUsage),
		KeyState: string(m.KeyState), Origin: string(m.Origin), KeyManager: string(m.KeyManager),
		MultiRegion: m.MultiRegion != nil && *m.MultiRegion,
	}
	for _, a := range m.SigningAlgorithms {
		d.SigningAlgorithms = append(d.SigningAlgorithms, string(a))
	}
	return d, nil
}

// GetPublicKey reads the public key.
func (r *evidenceReader) GetPublicKey(ctx context.Context, keyARN string) (*evidence.PublicKeyAnswer, error) {
	c, err := r.client(ctx, keyARN)
	if err != nil {
		return nil, err
	}
	out, err := c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyARN})
	if err != nil {
		return nil, evidenceError(err, r.role)
	}
	if out == nil {
		return nil, noAnswer()
	}
	return &evidence.PublicKeyAnswer{KeyID: text(out.KeyId), KeySpec: string(out.KeySpec), PublicKey: slices.Clone(out.PublicKey)}, nil
}

// GetKeyPolicy reads the text of the key policy.
func (r *evidenceReader) GetKeyPolicy(ctx context.Context, keyARN, policyName string) (string, error) {
	c, err := r.client(ctx, keyARN)
	if err != nil {
		return "", err
	}
	out, err := c.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: &keyARN, PolicyName: &policyName})
	if err != nil {
		return "", evidenceError(err, r.role)
	}
	if out == nil || out.Policy == nil {
		return "", noAnswer()
	}
	return *out.Policy, nil
}

// assumeFailed marks an error of AssumeRole, so that the advice can speak of the role.
type assumeFailed struct{ err error }

func (e assumeFailed) Error() string { return "cloudkms: AssumeRole failed" }
func (e assumeFailed) Unwrap() error { return e.err }

// assumeReadRole takes a session of the read role and returns its credentials, held in memory for this run.
func assumeReadRole(ctx context.Context, api assumeAPI, role string) (aws.CredentialsProvider, error) {
	session, seconds := evidenceSession, int32(evidenceSeconds)
	out, err := api.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: &role, RoleSessionName: &session, DurationSeconds: &seconds})
	if err != nil {
		return nil, assumeFailed{err}
	}
	if out == nil || out.Credentials == nil || out.Credentials.AccessKeyId == nil || out.Credentials.SecretAccessKey == nil || out.Credentials.SessionToken == nil {
		return nil, assumeFailed{errors.New("no credentials")}
	}
	c := aws.Credentials{AccessKeyID: *out.Credentials.AccessKeyId, SecretAccessKey: *out.Credentials.SecretAccessKey, SessionToken: *out.Credentials.SessionToken}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil }), nil
}

// The advice of each failure. Each is fixed words: no name of an account, a role or a key, and nothing that the
// service or the library said.
const (
	adviceSignIn   = "this computer has no AWS credentials that can be used: sign in to AWS or choose the profile with AWS_PROFILE, then run again"
	adviceAddress  = "a setting of this computer sends the calls to an address that is not the one of AWS, so nothing was asked: take AWS_ENDPOINT_URL and endpoint_url away, or set AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true for this run"
	adviceSession  = "your AWS session is not valid or has ended: sign in again"
	adviceRole     = "your credentials may not take the read role that the delegation names: sign in as the certifier, or ask the owner of the role to trust you"
	adviceRolePerm = "the read role may not read this key: ask its owner to allow DescribeKey, GetPublicKey and GetKeyPolicy"
	advicePerm     = "your credentials may not read this key: check that you are signed in to the right account, or name its read role in the delegation"
	adviceGone     = "the service knows no key with this ARN: it was deleted, or the ARN names another account or Region"
	adviceSlow     = "the service asked to slow down: run again in a minute"
	adviceNetwork  = "the service did not answer: check the network, then run again"
	adviceOther    = "the service did not do the call: run again later"
)

func noAnswer() error { return &evidence.APIError{Advice: adviceNetwork} }

// evidenceError turns an error of a connection or a call into an [evidence.APIError] with plain words. An ended
// context is returned as it is. Nothing of the error's text goes on: it can hold an ARN, an account or a path.
func evidenceError(err error, role string) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, ErrNoCredentials), errors.Is(err, errTestService):
		return &evidence.APIError{Advice: adviceSignIn}
	}
	var address *AddressError
	if errors.As(err, &address) {
		return &evidence.APIError{Advice: adviceAddress}
	}
	var api smithy.APIError
	if !errors.As(err, &api) {
		return noAnswer()
	}
	out := &evidence.APIError{Code: plainCode(api.ErrorCode()), Advice: adviceOther}
	var assume assumeFailed
	switch out.Code {
	case "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "UnrecognizedClientException", "MissingAuthenticationToken":
		out.Advice = adviceSession
	case codeDenied, "AccessDenied":
		switch {
		case errors.As(err, &assume):
			out.Advice = adviceRole
		case role != "":
			out.Advice = adviceRolePerm
		default:
			out.Advice = advicePerm
		}
	case codeNotFound:
		out.Advice = adviceGone
	case "ThrottlingException", "Throttling", "LimitExceededException":
		out.Advice = adviceSlow
	}
	return out
}
