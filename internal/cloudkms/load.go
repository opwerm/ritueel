package cloudkms

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"ritueel.id/ritueel/internal/jsonset"
)

// This file is the one place that takes the caller's credentials and makes a client that can connect. The guard of
// this package lets no other file do either.

var (
	// ErrNoCredentials says that the caller's own chain gave no credentials. It holds nothing of the reason, because
	// the text of the library can hold the name of a role, a path or a part of an answer.
	ErrNoCredentials = errors.New("cloudkms: this run has no AWS credentials that can be used: ritueel takes them from the standard places of AWS, and a workflow gets them when it takes its role")
	errTestService   = errors.New("cloudkms: a test does not connect to the service")
)

// CodeAddress is the code of an [AddressError].
const CodeAddress Code = "kms-address"

// AddressError says that the caller's AWS configuration sends the calls for a key, or for whose session it is, to an
// address that is not the service's own. Whoever answers there could give a key of their own as the root, or a false
// policy, so no call is made. It names the setting and not the address.
type AddressError struct {
	// Where is the setting, in words.
	Where string
}

func (e *AddressError) Error() string {
	return "cloudkms: refused (" + string(CodeAddress) + "): " + e.Where + " sends the calls of the AWS library to an address that is not the one of AWS; " +
		"take the setting away, or set AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true for this run; the service was not asked anything"
}

// load reads the caller's own configuration and credentials for one Region, from the standard places of AWS. Every client
// that can connect is made from what it gives, so [AddressError] holds for each of them. It keeps nothing. A test binary
// gets an error.
func load(ctx context.Context, region string, with ...func(*config.LoadOptions) error) (aws.Config, error) {
	if testing.Testing() {
		return aws.Config{}, errTestService
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	cfg, err := read(ctx, region, with...)
	if err != nil {
		return aws.Config{}, err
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

// read reads the configuration and refuses an address that is not the service's own. It makes no call: the credentials
// are asked for after it, because that can be a call too. A test must name the files that are read, so none reads those
// of the machine.
func read(ctx context.Context, region string, with ...func(*config.LoadOptions) error) (aws.Config, error) {
	if testing.Testing() {
		var o config.LoadOptions
		for _, f := range with {
			if err := f(&o); err != nil {
				return aws.Config{}, err
			}
		}
		if o.SharedConfigFiles == nil || o.SharedCredentialsFiles == nil {
			return aws.Config{}, errTestService
		}
	}
	cfg, err := config.LoadDefaultConfig(ctx, append([]func(*config.LoadOptions) error{config.WithRegion(region)}, with...)...)
	if err != nil || cfg.Credentials == nil {
		return aws.Config{}, ErrNoCredentials
	}
	return cfg, ownAddress(ctx, cfg)
}

// ownAddress refuses a configuration under which the library would call the key service or the token service at another
// address than their own. It asks the clients themselves, so a new way to set an address is found too. The library sets
// none when the caller says that it ignores such settings.
func ownAddress(ctx context.Context, cfg aws.Config) error {
	k, t := kms.NewFromConfig(cfg).Options(), sts.NewFromConfig(cfg).Options()
	if k.BaseEndpoint == nil && t.BaseEndpoint == nil {
		return nil
	}
	return &AddressError{Where: addressSetting(ctx, cfg.ConfigSources)}
}

// addressSetting says where the address stands: the first place in the order in which the library looks.
func addressSetting(ctx context.Context, sources []any) string {
	for _, source := range sources {
		switch s := source.(type) {
		case config.EnvConfig:
			for _, id := range []string{"KMS", "STS"} {
				if _, found, _ := s.GetServiceBaseEndpoint(ctx, id); found {
					return "the environment variable AWS_ENDPOINT_URL_" + id
				}
			}
			if s.BaseEndpoint != "" {
				return "the environment variable AWS_ENDPOINT_URL"
			}
		case config.SharedConfig:
			profile := "the AWS profile " + jsonset.EscapeExact(s.Profile)
			for _, id := range []string{"KMS", "STS"} {
				if _, found, _ := s.GetServiceBaseEndpoint(ctx, id); found {
					return "endpoint_url for " + id + " in the services section of " + profile
				}
			}
			if s.BaseEndpoint != "" {
				return "endpoint_url in " + profile
			}
		}
	}
	return "a setting of the AWS library"
}

// clients are those of one session: of the two Regions, and the one that says whose session it is.
type clients struct {
	key, replica *kms.Client
	identity     *sts.Client
}

// loadProfile is load with the credentials of a profile of the caller's AWS configuration, or of the caller's standard
// chain when the profile is empty.
func loadProfile(ctx context.Context, region, profile string) (aws.Config, error) {
	if profile == "" {
		return load(ctx, region)
	}
	cfg, err := load(ctx, region, config.WithSharedConfigProfile(profile))
	if errors.Is(err, ErrNoCredentials) {
		return aws.Config{}, fmt.Errorf("%w; the AWS profile that was asked for is %s", err, jsonset.EscapeExact(profile))
	}
	return cfg, err
}

// ConnectSigningAdmin is [ConnectAdmin] for the admin role of a signing key, in the one Region of that key.
func ConnectSigningAdmin(ctx context.Context, s SigningSettings, profile string) (SigningAdmin, error) {
	if err := s.Check(); err != nil {
		return SigningAdmin{}, err
	}
	cfg, err := loadProfile(ctx, s.Region, profile)
	if err != nil {
		return SigningAdmin{}, err
	}
	return SigningAdmin{Settings: s, Key: kms.NewFromConfig(cfg), Identity: sts.NewFromConfig(cfg)}, nil
}

// connect makes the clients of a cloud root with the credentials of a profile of the caller's AWS configuration, or of
// the caller's standard chain when the profile is empty. It makes no call to the key service.
func connect(ctx context.Context, s Settings, profile string) (*clients, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	cfg, err := loadProfile(ctx, s.Region, profile)
	if err != nil {
		return nil, err
	}
	other := cfg.Copy()
	other.Region = s.ReplicaRegion
	return &clients{key: kms.NewFromConfig(cfg), replica: kms.NewFromConfig(other), identity: sts.NewFromConfig(cfg)}, nil
}

// ConnectAdmin makes the clients of the admin role. profile names a profile of the caller's AWS configuration whose
// session is one of that role; empty is the caller's standard chain. The birth itself checks whose session it is.
func ConnectAdmin(ctx context.Context, s Settings, profile string) (Admin, error) {
	c, err := connect(ctx, s, profile)
	if err != nil {
		return Admin{}, err
	}
	return Admin{Settings: s, Key: c.key, Replica: c.replica, Identity: c.identity}, nil
}

// ConnectRealRun makes the clients of one role of a run with test keys ([RealRun]). [RealRun.Sessions] says whose session
// it is.
func ConnectRealRun(ctx context.Context, s Settings, profile string) (RealRunRole, error) {
	c, err := connect(ctx, s, profile)
	if err != nil {
		return RealRunRole{}, err
	}
	return RealRunRole{Key: c.key, Replica: c.replica, Identity: c.identity}, nil
}

// ConnectCeremony is [ConnectAdmin] for the ceremony role. Check 9 says whose session it is.
func ConnectCeremony(ctx context.Context, s Settings, profile string) (*Ceremony, error) {
	c, err := connect(ctx, s, profile)
	if err != nil {
		return nil, err
	}
	return &Ceremony{Settings: s, Key: c.key, Replica: c.replica, Identity: c.identity}, nil
}
