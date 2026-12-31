package cloudkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha512"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// This file is what the script of a run with test keys on the real service needs: tools/kmsrun, whose page is
// docs/contributing/kms-run.md. No command of ritueel uses it, and the guard of this package lets nothing else do so. Every
// key that it makes has the tag ritueel-test=true from its first moment, and [RealRun.End] ends no key without it.

// RealRunAPI are the calls of all roles of such a run together. Each role is allowed its own part.
type RealRunAPI interface {
	AdminAPI
	CeremonyAPI
	DeletionAPI
	ListKeys(ctx context.Context, in *kms.ListKeysInput, opts ...func(*kms.Options)) (*kms.ListKeysOutput, error)
}

var _ RealRunAPI = (*kms.Client)(nil)

// RealRunRole is a session of one role, with the clients of the two Regions.
type RealRunRole struct {
	Key, Replica RealRunAPI
	Identity     IdentityAPI
}

// RealRun has the sessions of the five roles.
type RealRun struct {
	Settings Settings
	// ReaderRole is the ARN of a fifth role, which no key policy of ritueel names.
	ReaderRole string

	Admin, Ceremony, Reader, BreakGlass, Deletion RealRunRole

	// WaitDays is the waiting period of a deletion, 7 to 30. Zero is 30.
	WaitDays int
	// Pause is [Admin.Pause].
	Pause func(context.Context, time.Duration) error
}

// purposeSigning is the purpose in the tag of the single key of the run.
const purposeSigning = "release-signing"

func (r RealRun) admin() Admin {
	return Admin{Settings: r.Settings, Key: r.Admin.Key, Replica: r.Admin.Replica, Identity: r.Admin.Identity, Pause: r.Pause}
}

func (r RealRun) ceremony() *Ceremony {
	return &Ceremony{Settings: r.Settings, Key: r.Ceremony.Key, Replica: r.Ceremony.Replica, Identity: r.Ceremony.Identity}
}

// Sessions says whether each session is one of its role. It asks the token service alone, which needs no permission.
func (r RealRun) Sessions(ctx context.Context) error {
	if err := r.Settings.Check(); err != nil {
		return err
	}
	for _, x := range []struct {
		what, arn string
		role      RealRunRole
	}{
		{"admin", r.Settings.AdminRole, r.Admin}, {"ceremony", r.Settings.CeremonyRole, r.Ceremony}, {"reader", r.ReaderRole, r.Reader},
		{"break-glass", r.Settings.BreakGlassRole, r.BreakGlass}, {"deletion", r.Settings.DeletionRole, r.Deletion},
	} {
		if account, err := evidence.ParseRoleARN(x.arn); err != nil || account != r.Settings.Account {
			return errors.New("cloudkms: the " + x.what + " role is not a role of the account")
		}
		if _, err := session(ctx, x.role.Identity, x.arn, r.Settings.Account); err != nil {
			return sessionRefusal(err, "the credentials are not a live session of the "+x.what+" role")
		}
	}
	return nil
}

// TestKey is a key of the account with the tag of a test key. A key and its replica are one.
type TestKey struct {
	// ID is the last part of the ARN, the same in both Regions.
	ID string
	// ARNs are where it was seen, the Region of the primary keys first.
	ARNs []string
	// Root is the label in its tag.
	Root string
	// Waits is true when each part waits for its deletion.
	Waits bool
}

// TestKeys lists the test keys of the account in both Regions, by the names and the tags that the service gives to the
// admin role. unread is how many keys did not show their tags to that role: by their own policy they are not ours.
func (r RealRun) TestKeys(ctx context.Context) (keys []TestKey, unread int, err error) {
	for _, api := range []RealRunAPI{r.Admin.Key, r.Admin.Replica} {
		arns, err := listKeys(ctx, api)
		if err != nil {
			return nil, 0, err
		}
		for _, arn := range arns {
			tags, err := readTags(ctx, api, arn)
			switch {
			case errors.Is(err, ErrDenied):
				unread++
				continue
			case hasCode(err, codeNotFound):
				continue // it went away between the two calls
			case err != nil:
				return nil, 0, err
			case tags[TagTest] != testValue:
				continue
			}
			m, err := describe(ctx, api, arn)
			if err != nil {
				return nil, 0, err
			}
			waits := waitsForDeletion(m.KeyState)
			id := arn[strings.LastIndexByte(arn, '/')+1:]
			if i := slices.IndexFunc(keys, func(k TestKey) bool { return k.ID == id }); i >= 0 {
				keys[i].ARNs, keys[i].Waits = append(keys[i].ARNs, arn), keys[i].Waits && waits
				continue
			}
			keys = append(keys, TestKey{ID: id, ARNs: []string{arn}, Root: tags[TagRoot], Waits: waits})
		}
	}
	return keys, unread, nil
}

func listKeys(ctx context.Context, api RealRunAPI) ([]string, error) {
	var arns []string
	var marker *string
	for range maxPages {
		out, err := answered(ctx, "ListKeys", func(ctx context.Context) (*kms.ListKeysOutput, error) {
			return api.ListKeys(ctx, &kms.ListKeysInput{Marker: marker, Limit: ptr(int32(1000))})
		})
		if err != nil {
			return nil, err
		}
		for _, k := range out.Keys {
			arns = append(arns, text(k.KeyArn))
		}
		if !out.Truncated {
			return arns, nil
		}
		if marker = out.NextMarker; marker == nil {
			break
		}
	}
	return nil, errTooLong
}

// MakeProbe makes one key of a test root whose replica is made by the break-glass role, and reads it back.
func (r RealRun) MakeProbe(ctx context.Context, tags Tags, made func(arn string) error) (*Born, error) {
	tags.Test = true
	return r.admin().Birth(ctx, Making{Tags: tags, Made: made, BreakGlass: &BreakGlass{Key: r.BreakGlass.Key, Identity: r.BreakGlass.Identity}})
}

// Check runs the nine checks of the ceremony role on a key that the run made.
func (r RealRun) Check(ctx context.Context, arn string, tags Tags) (*Report, error) {
	tags.Test = true
	pub, err := publicKey(ctx, r.Ceremony.Key, arn)
	if err != nil {
		return nil, err
	}
	return r.ceremony().Check(ctx, Want{KeyARN: arn, PublicKey: pub, Tags: tags})
}

// MakeSigningKey makes a single key in the Region of the primary keys, which is not a key of a root, with the final key
// policy. An error after the call that makes it is a *[BirthError].
func (r RealRun) MakeSigningKey(ctx context.Context, label string, made func(arn string) error) (string, *ecdsa.PublicKey, error) {
	policy, err := r.Settings.Policy()
	if err != nil {
		return "", nil, err
	}
	a := r.admin()
	b := &birth{Admin: a, made: made}
	stop := func(step string, err error) (string, *ecdsa.PublicKey, error) {
		return "", nil, &BirthError{Step: step, Left: b.left, Unknown: b.unknown, Cause: err}
	}
	out, err := answered(ctx, "CreateKey", func(ctx context.Context) (*kms.CreateKeyOutput, error) {
		return a.Key.CreateKey(ctx, &kms.CreateKeyInput{
			KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeSignVerify, Origin: types.OriginTypeAwsKms, Policy: &policy,
			Tags: Tags{Root: label, Purpose: purposeSigning, Test: true}.list(), Description: ptr("a test key of ritueel: " + purposeSigning),
		}, once)
	})
	if err != nil {
		b.unknown = lostAnswer(err)
		return stop("making the key", err)
	}
	if out.KeyMetadata == nil {
		b.unknown = true
		return stop("making the key", &CallError{Call: "CreateKey"})
	}
	arn := text(out.KeyMetadata.Arn)
	if err := b.note(arn); err != nil {
		return stop("making the key", err)
	}
	if err := a.until(ctx, a.Key, arn, enabled); err != nil {
		return stop("waiting for the key", err)
	}
	if err := a.showsPolicy(ctx, a.Key, arn, policy); err != nil {
		return stop("reading the key back", err)
	}
	pub, err := publicKey(ctx, a.Key, arn)
	if err != nil {
		return stop("reading the key back", err)
	}
	return arn, pub, nil
}

// OpenSigningKey opens the key of [RealRun.MakeSigningKey] with the ceremony role.
func (r RealRun) OpenSigningKey(ctx context.Context, arn string) (*SigningKey, error) {
	pub, err := publicKey(ctx, r.Ceremony.Key, arn)
	if err != nil {
		return nil, err
	}
	return OpenSigningKey(ctx, r.Ceremony.Key, arn, pub)
}

// End ends a test key, as [Admin.EndTestKey] does.
func (r RealRun) End(ctx context.Context, arn string) ([]Ended, error) {
	return r.admin().EndTestKey(ctx, Deletion{Key: r.Deletion.Key, Replica: r.Deletion.Replica, Identity: r.Deletion.Identity, WaitDays: r.WaitDays}, arn)
}

// Attempt is a call that the service was asked for to see what it says.
type Attempt struct {
	// What is the call, in words.
	What string
	// WantRefused is true for a call that has to be refused.
	WantRefused bool
	// Answer is what the service said, in fixed words.
	Answer string
	// Refused is true when the service did not do it.
	Refused bool
}

// Good reports whether the service answered as it has to.
func (a Attempt) Good() bool { return a.Refused == a.WantRefused }

// Attempts asks for one signature that has to work, and then for everything that the key policy has to refuse. arn is a key
// of the run with its replica and the final policy, which is of no use to anybody: should a call work that must not, a test
// key was signed with, or waits for its deletion.
//
// The answer of a refused call says which policy refused it. A role whose own policy forbids the call too shows nothing
// about the key policy, and the words say so.
func (r RealRun) Attempts(ctx context.Context, arn string) ([]Attempt, error) {
	digest := sha512.Sum384([]byte("ritueel: a run with test keys"))
	sign := func(who RealRunRole, set func(*kms.SignInput)) func(context.Context) error {
		in := &kms.SignInput{KeyId: &arn, Message: digest[:], MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384}
		if set != nil {
			set(in)
		}
		return func(ctx context.Context) error { _, err := who.Key.Sign(ctx, in); return err }
	}
	policy, err := r.Settings.Policy()
	if err != nil {
		return nil, err
	}
	replicate := func(who RealRunRole) func(context.Context) error {
		// The replica is there already, so a call that is let through makes no key.
		return func(ctx context.Context) error {
			_, err := who.Key.ReplicateKey(ctx, &kms.ReplicateKeyInput{KeyId: &arn, ReplicaRegion: ptr(r.Settings.ReplicaRegion), Policy: &policy,
				Tags: []types.Tag{{TagKey: ptr(TagTest), TagValue: ptr(testValue)}}}, once)
			return err
		}
	}
	var out []Attempt
	for _, x := range []struct {
		what    string
		refused bool
		call    func(context.Context) error
	}{
		{"the ceremony role signs a SHA-384 digest", false, sign(r.Ceremony, nil)},
		{"the ceremony role signs with ECDSA_SHA_256", true, sign(r.Ceremony, func(in *kms.SignInput) {
			in.Message, in.SigningAlgorithm = digest[:32], types.SigningAlgorithmSpecEcdsaSha256
		})},
		{"the ceremony role signs a raw message", true, sign(r.Ceremony, func(in *kms.SignInput) { in.MessageType = types.MessageTypeRaw })},
		{"the ceremony role signs and names no message type", true, sign(r.Ceremony, func(in *kms.SignInput) { in.MessageType = "" })},
		{"the admin role signs", true, sign(r.Admin, nil)},
		{"the reader role signs", true, sign(r.Reader, nil)},
		{"the break-glass role signs", true, sign(r.BreakGlass, nil)},
		{"the deletion role signs", true, sign(r.Deletion, nil)},
		{"the admin role replicates the key", true, replicate(r.Admin)},
		{"the ceremony role replicates the key", true, replicate(r.Ceremony)},
		{"the ceremony role writes the key policy", true, func(ctx context.Context) error {
			_, err := r.Ceremony.Key.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: &arn, PolicyName: ptr(policyDefault), Policy: &policy})
			return err
		}},
		{"the ceremony role schedules the deletion", true, func(ctx context.Context) error { return schedule(ctx, r.Ceremony.Key, arn, waitDays) }},
		{"the admin role schedules the deletion", true, func(ctx context.Context) error { return schedule(ctx, r.Admin.Key, arn, waitDays) }},
	} {
		call := x.call
		if !x.refused { // the policy that allows it may show late
			call = func(ctx context.Context) error { return r.admin().whileDenied(ctx, denies(x.call)) }
		}
		a, err := try(ctx, x.what, x.refused, call)
		if err != nil {
			return out, err
		}
		out = append(out, a)
	}
	return out, nil
}

// SignWaiting asks for a signature of a key that waits for its deletion.
func (r RealRun) SignWaiting(ctx context.Context, arn string) (Attempt, error) {
	digest := sha512.Sum384([]byte("ritueel: a run with test keys"))
	return try(ctx, "the ceremony role signs with a key that waits for its deletion", true, func(ctx context.Context) error {
		_, err := r.Ceremony.Key.Sign(ctx, &kms.SignInput{KeyId: &arn, Message: digest[:], MessageType: types.MessageTypeDigest,
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384})
		return err
	})
}

// denies gives a call the error that a wait looks for.
func denies(call func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, callTimeout)
		defer cancel()
		if err := call(ctx); err != nil {
			return callError("Sign", err)
		}
		return nil
	}
}

// showsNothing reports whether a failed call says nothing about who may do what: no answer came, or one that says that the service was not able to look.
// This is not [lostAnswer], which asks whether a key may have been made: here a code that is on no list is a refusal, and it is shown.
func showsNothing(err error) bool {
	return hasCode(err, "", unknownCode, "KMSInternalException", "DependencyTimeoutException", "InternalFailure", "ServiceUnavailable", "ThrottlingException", "Throttling")
}

// try makes one call. Its error says that no answer came, which shows nothing.
func try(ctx context.Context, what string, refused bool, call func(context.Context) error) (Attempt, error) {
	if refused {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, callTimeout)
		defer cancel()
	}
	a := Attempt{What: what, WantRefused: refused}
	err := call(ctx)
	if err == nil {
		a.Answer = "done"
		return a, nil
	}
	ce := &CallError{}
	if !errors.As(err, &ce) {
		ce = callError(what, err)
	}
	switch {
	case ce.ended != nil || showsNothing(ce):
		return a, ce
	case errors.Is(ce, ErrDenied):
		a.Answer = "denied, " + whichPolicy(err)
	default:
		a.Answer = "refused, " + ce.Code
	}
	a.Refused = true
	return a, nil
}

// The parts of the message of a denied call that say which policy denied it (IAM User Guide, "Troubleshoot access denied
// error messages", read on 2026-12-30). The message itself names principals and keys and is not shown.
var whichPolicyWords = []struct{ in, out string }{
	{"with an explicit deny in a resource-based policy", "by a denial of the key policy"},
	{"because no resource-based policy allows", "because the key policy does not allow it"},
	{"with an explicit deny in an identity-based policy", "by a denial of the role's own policy, so this shows nothing about the key policy"},
	{"because no identity-based policy allows", "because neither the role's own policy nor the key policy allows it"},
	{"service control policy", "by a policy of the organisation, so this shows nothing about the key policy"},
	{"resource control policy", "by a policy of the organisation, so this shows nothing about the key policy"},
	{"permissions boundary", "by the boundary of the role, so this shows nothing about the key policy"},
	{"session policy", "by the policy of the session, so this shows nothing about the key policy"},
}

func whichPolicy(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		for _, w := range whichPolicyWords {
			if strings.Contains(api.ErrorMessage(), w.in) {
				return w.out
			}
		}
	}
	return "and the service did not say by which policy"
}
