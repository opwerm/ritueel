package cloudkms

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// This file is the one place that takes the caller's credentials and makes a client that can connect. The guard of
// this package lets no other file do either.

var (
	// ErrNoCredentials says that the caller's own chain gave no credentials. It holds nothing of the reason, because
	// the text of the library can hold the name of a role, a path or a part of an answer.
	ErrNoCredentials = errors.New("cloudkms: this run has no AWS credentials that can be used: ritueel takes them from the standard places of AWS, and a workflow gets them when it takes its role")
	errTestService   = errors.New("cloudkms: a test does not connect to the service")
)

// load reads the caller's own configuration and credentials for one Region, from the standard places of AWS. It keeps
// nothing. A test binary gets an error.
func load(ctx context.Context, region string) (aws.Config, error) {
	if testing.Testing() {
		return aws.Config{}, errTestService
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil || cfg.Credentials == nil {
		return aws.Config{}, ErrNoCredentials
	}
	// Asked for here, so that a run without credentials says so, and not that the service did not answer.
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		return aws.Config{}, ErrNoCredentials
	}
	return cfg, nil
}

// ConnectSigning makes the client of a signing key in the Region. No call to the key service is made.
func ConnectSigning(ctx context.Context, region string) (SigningAPI, error) {
	cfg, err := load(ctx, region)
	if err != nil {
		return nil, err
	}
	return kms.NewFromConfig(cfg), nil
}

// connectEvidence makes the client that reads a requester's key in the Region, as the caller or, when a role is
// named, as that role. The only call it makes is the one that assumes the role.
func connectEvidence(ctx context.Context, region, role string) (evidenceKMS, error) {
	cfg, err := load(ctx, region)
	if err != nil {
		return nil, err
	}
	if role != "" {
		creds, err := assumeReadRole(ctx, sts.NewFromConfig(cfg, func(o *sts.Options) { o.RetryMaxAttempts = evidenceAttempts }), role)
		if err != nil {
			return nil, err
		}
		cfg.Credentials = creds
	}
	return kms.NewFromConfig(cfg, func(o *kms.Options) { o.RetryMaxAttempts = evidenceAttempts }), nil
}
