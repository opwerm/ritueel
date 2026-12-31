package kmstest

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// Lying is a session that answers two calls with something else than the account holds, or changes the account behind the caller.
type Lying struct {
	*Client
	// Public changes the public key (DER) of an answer of GetPublicKey, when it is not nil.
	Public func(der []byte) []byte
	// AfterPolicy runs after a PutKeyPolicy that worked, when it is not nil.
	AfterPolicy func()
}

// GetPublicKey is that of [Client], with another public key.
func (l Lying) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	out, err := l.Client.GetPublicKey(ctx, in, opts...)
	if err == nil && l.Public != nil {
		out.PublicKey = l.Public(out.PublicKey)
	}
	return out, err
}

// PutKeyPolicy is that of [Client], and then AfterPolicy.
func (l Lying) PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error) {
	out, err := l.Client.PutKeyPolicy(ctx, in, opts...)
	if err == nil && l.AfterPolicy != nil {
		l.AfterPolicy()
	}
	return out, err
}
