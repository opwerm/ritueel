package kmstest

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"

	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// Evidence is the reader of a requester's key, as one principal of the account. It takes no other role.
type Evidence struct {
	World     *World
	Principal string
}

var _ evidence.Connector = Evidence{}

// Open returns the reader.
func (e Evidence) Open(_ context.Context, roleARN string) (evidence.API, error) {
	if roleARN != "" {
		return nil, &evidence.APIError{Code: "AccessDenied"}
	}
	return e, nil
}

func (e Evidence) client(keyARN string) (*Client, error) {
	arn, err := evidence.ParseKeyARN(keyARN)
	if err != nil {
		return nil, &evidence.APIError{Code: "InvalidArnException"}
	}
	return e.World.Client(arn.Region, e.Principal), nil
}

func evidenceError(err error) error {
	out := &evidence.APIError{}
	var api smithy.APIError
	if errors.As(err, &api) {
		out.Code = api.ErrorCode()
	}
	return out
}

// DescribeKey describes the key.
func (e Evidence) DescribeKey(ctx context.Context, keyARN string) (*evidence.KeyDescription, error) {
	c, err := e.client(keyARN)
	if err != nil {
		return nil, err
	}
	out, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &keyARN})
	if err != nil {
		return nil, evidenceError(err)
	}
	m := out.KeyMetadata
	return &evidence.KeyDescription{ARN: text(m.Arn), KeyID: text(m.KeyId), KeySpec: string(m.KeySpec), KeyUsage: string(m.KeyUsage),
		KeyState: string(m.KeyState), Origin: string(m.Origin), KeyManager: string(m.KeyManager), MultiRegion: *m.MultiRegion}, nil
}

// GetPublicKey returns the public key.
func (e Evidence) GetPublicKey(ctx context.Context, keyARN string) (*evidence.PublicKeyAnswer, error) {
	c, err := e.client(keyARN)
	if err != nil {
		return nil, err
	}
	out, err := c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyARN})
	if err != nil {
		return nil, evidenceError(err)
	}
	return &evidence.PublicKeyAnswer{KeyID: text(out.KeyId), KeySpec: string(out.KeySpec), PublicKey: out.PublicKey}, nil
}

// GetKeyPolicy returns the policy.
func (e Evidence) GetKeyPolicy(ctx context.Context, keyARN, policyName string) (string, error) {
	c, err := e.client(keyARN)
	if err != nil {
		return "", err
	}
	out, err := c.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: &keyARN, PolicyName: &policyName})
	if err != nil {
		return "", evidenceError(err)
	}
	return text(out.Policy), nil
}
