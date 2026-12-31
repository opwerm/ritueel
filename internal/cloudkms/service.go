package cloudkms

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// ReadAPI are the calls that read a key. The key policy allows them to the admin role and the ceremony role.
// A *kms.Client of one Region has them all.
type ReadAPI interface {
	DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	GetKeyPolicy(ctx context.Context, in *kms.GetKeyPolicyInput, opts ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
	ListResourceTags(ctx context.Context, in *kms.ListResourceTagsInput, opts ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error)
	ListGrants(ctx context.Context, in *kms.ListGrantsInput, opts ...func(*kms.Options)) (*kms.ListGrantsOutput, error)
}

// AdminAPI are the calls of the admin role: those of [ReadAPI], and the three that make a key.
type AdminAPI interface {
	ReadAPI
	CreateKey(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error)
	ReplicateKey(ctx context.Context, in *kms.ReplicateKeyInput, opts ...func(*kms.Options)) (*kms.ReplicateKeyOutput, error)
	PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error)
}

// ReplicaAPI is the one call of the break-glass role that is used here.
type ReplicaAPI interface {
	ReplicateKey(ctx context.Context, in *kms.ReplicateKeyInput, opts ...func(*kms.Options)) (*kms.ReplicateKeyOutput, error)
}

// CeremonyAPI are the calls of the ceremony role: those of [ReadAPI], and Sign.
type CeremonyAPI interface {
	ReadAPI
	Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error)
}

// DeletionAPI is the one call of the deletion role.
type DeletionAPI interface {
	ScheduleKeyDeletion(ctx context.Context, in *kms.ScheduleKeyDeletionInput, opts ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error)
}

// IdentityAPI says whose session the credentials are. A *sts.Client has it. AWS asks no permission for it.
type IdentityAPI interface {
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, opts ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

var (
	_ AdminAPI    = (*kms.Client)(nil)
	_ CeremonyAPI = (*kms.Client)(nil)
	_ DeletionAPI = (*kms.Client)(nil)
	_ IdentityAPI = (*sts.Client)(nil)
)

// callTimeout is the time that one call has.
const callTimeout = time.Minute

// CallError says that the service refused a call or did not answer it. It holds the name of the call and the
// service's code for the error, and nothing else of the answer: the message of AWS names principals and keys.
type CallError struct {
	// Call is the name of the call, for example "DescribeKey".
	Call string
	// Code is the service's code, for example "AccessDeniedException", or empty when there was no answer.
	Code string
	// ended is the context's error, when the context ended the call.
	ended error
}

// ErrDenied marks a call that the service denied to these credentials. A [CallError] is one when its code says so. It
// says nothing about whether the key is there or good.
var ErrDenied = errors.New("cloudkms: access denied")

// Is makes a denied call an [ErrDenied].
func (e *CallError) Is(target error) bool { return target == ErrDenied && e.Code == codeDenied }

func (e *CallError) Error() string {
	switch {
	case e.ended != nil:
		return "cloudkms: " + e.Call + ": " + e.ended.Error()
	case e.Code == codeDenied:
		return "cloudkms: " + e.Call + ": access denied: the key policy or the role's own policy does not allow this call to these credentials"
	case e.Code == "":
		return "cloudkms: " + e.Call + ": the service did not answer"
	}
	return "cloudkms: " + e.Call + ": the service answered " + e.Code
}

// Unwrap returns the context's error, when the context ended the call.
func (e *CallError) Unwrap() error { return e.ended }

// callError turns the error of a call into a [CallError].
func callError(call string, err error) *CallError {
	e := &CallError{Call: call}
	switch {
	case errors.Is(err, context.Canceled):
		e.ended = context.Canceled
		return e
	case errors.Is(err, context.DeadlineExceeded):
		e.ended = context.DeadlineExceeded
		return e
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		e.Code = plainCode(api.ErrorCode())
	}
	return e
}

// unknownCode stands for a code that is not plain.
const unknownCode = "an unknown code"

// plainCode returns a code of letters and digits as it is, and fixed words for anything else.
func plainCode(code string) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	if code == "" || len(code) > 64 || strings.Trim(code, letters) != "" {
		return unknownCode
	}
	return code
}

// answered makes one call with the time of one call, and turns its error into a *CallError. An answer of nil with no
// error is an error too.
func answered[T any](ctx context.Context, call string, f func(context.Context) (*T, error)) (*T, error) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := f(cctx)
	if err != nil {
		return nil, callError(call, err)
	}
	if out == nil {
		return nil, &CallError{Call: call}
	}
	return out, nil
}

// hasCode reports whether err is the service's answer with one of the codes.
func hasCode(err error, codes ...string) bool {
	var e *CallError
	if !errors.As(err, &e) {
		return false
	}
	for _, c := range codes {
		if e.Code == c {
			return true
		}
	}
	return false
}

// The codes of the service that this package tells apart.
const (
	codeDenied       = "AccessDeniedException"
	codeNotFound     = "NotFoundException"
	codeInvalidState = "KMSInvalidStateException"
	codeThrottled    = "ThrottlingException"
	codeInternal     = "KMSInternalException"
	// codeDryRun is the answer to a call with DryRun that would have worked.
	codeDryRun = "DryRunOperationException"
)

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func ptr[T any](v T) *T { return &v }

func describe(ctx context.Context, api ReadAPI, arn string) (*types.KeyMetadata, error) {
	out, err := answered(ctx, "DescribeKey", func(ctx context.Context) (*kms.DescribeKeyOutput, error) {
		return api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &arn})
	})
	if err != nil {
		return nil, err
	}
	if out.KeyMetadata == nil {
		return nil, &CallError{Call: "DescribeKey"}
	}
	return out.KeyMetadata, nil
}

// The limits of the lists that are read. A key of a root has a handful of tags and no grant.
const (
	maxPages = 20
	// AWS allows 50 tags on a resource; a longer list is not read.
	maxTags = 50
)

var errTooLong = errors.New("cloudkms: the service's list is longer than the limit")

// readTags reads all tags of a key.
func readTags(ctx context.Context, api ReadAPI, arn string) (map[string]string, error) {
	tags := map[string]string{}
	var marker *string
	for range maxPages {
		out, err := answered(ctx, "ListResourceTags", func(ctx context.Context) (*kms.ListResourceTagsOutput, error) {
			return api.ListResourceTags(ctx, &kms.ListResourceTagsInput{KeyId: &arn, Marker: marker})
		})
		if err != nil {
			return nil, err
		}
		for _, t := range out.Tags {
			tags[text(t.TagKey)] = text(t.TagValue)
		}
		if len(tags) > maxTags {
			return nil, errTooLong
		}
		if !out.Truncated {
			return tags, nil
		}
		if marker = out.NextMarker; marker == nil {
			break
		}
	}
	return nil, errTooLong
}

// hasGrant reports whether the key has a grant. A page may be empty and still not be the last one.
func hasGrant(ctx context.Context, api ReadAPI, arn string) (bool, error) {
	var marker *string
	for range maxPages {
		out, err := answered(ctx, "ListGrants", func(ctx context.Context) (*kms.ListGrantsOutput, error) {
			return api.ListGrants(ctx, &kms.ListGrantsInput{KeyId: &arn, Marker: marker})
		})
		if err != nil {
			return false, err
		}
		if len(out.Grants) > 0 {
			return true, nil
		}
		if !out.Truncated {
			return false, nil
		}
		if marker = out.NextMarker; marker == nil {
			break
		}
	}
	return false, errTooLong
}

// The names of the key policies that a key can have (GetKeyPolicy, PolicyName).
const (
	policyDefault = "default"
	// policyShared is written by AWS Resource Access Manager when the key is shared, and never by PutKeyPolicy. AWS
	// applies both policies together, so a second one can allow kms:Sign to another account.
	policyShared = "AWS_RAM"
)

func readPolicy(ctx context.Context, api ReadAPI, arn, name string) (string, error) {
	out, err := answered(ctx, "GetKeyPolicy", func(ctx context.Context) (*kms.GetKeyPolicyOutput, error) {
		return api.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: &arn, PolicyName: &name})
	})
	if err != nil {
		return "", err
	}
	return text(out.Policy), nil
}

// isShared reports whether the key has the second policy. GetKeyPolicy answers NotFoundException when it has none.
// The caller must know from another call that the key itself is there.
func isShared(ctx context.Context, api ReadAPI, arn string) (bool, error) {
	_, err := readPolicy(ctx, api, arn, policyShared)
	if hasCode(err, codeNotFound) {
		return false, nil
	}
	return err == nil, err
}

// errSession marks credentials that are not a session of the role that is needed.
var errSession = errors.New("cloudkms: the credentials are not a session of the role")

// session asks whose credentials the client has and returns the ARN of the session, when it is a session of the
// role. A session names its role without the path; a role name is unique in its account. The error is an errSession for
// another identity and for credentials that the service does not take, such as an expired session, and a *CallError
// when the question got no answer.
func session(ctx context.Context, api IdentityAPI, role, account string) (string, error) {
	out, err := answered(ctx, "GetCallerIdentity", func(ctx context.Context) (*sts.GetCallerIdentityOutput, error) {
		return api.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	})
	if err != nil {
		if hasCode(err, "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "UnrecognizedClientException", "MissingAuthenticationToken") {
			return "", errSession
		}
		return "", err
	}
	want := "arn:" + partitionOf(role) + ":sts::" + account + ":assumed-role/" + roleName(role) + "/"
	name, ok := strings.CutPrefix(text(out.Arn), want)
	if !ok || text(out.Account) != account || !plainSession(name) {
		return "", errSession
	}
	return want + name, nil
}

// plainSession reports whether s is a role session name: 2 to 64 letters, digits and + = , . @ _ - (AssumeRole).
func plainSession(s string) bool {
	return len(s) >= 2 && len(s) <= 64 &&
		strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+=,.@_-") == ""
}
