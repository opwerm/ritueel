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
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// This file is the birth of a signing key below a main GPG key (record 0032, rules 3 and 4): a single key in one Region, whose one signer afterwards is
// a role that a program takes. It is apart from the birth of a root key ([Admin.Birth]) in one point that no root has: the role that makes the key signs
// with it, while the key is made and never later. That signature says that the key belongs to the main key.

// PurposeSigning is the purpose of a signing key, as its tag says it.
const PurposeSigning = "openpgp-sign"

// SigningSettings say where a signing key lives and who may do what with it: an entry of signing_keys in ritueel.yaml.
type SigningSettings struct {
	// Account is the 12-digit account id, and Region the one Region of the key.
	Account, Region string
	// AdminRole makes the key and signs with it at its birth, SigningRole is the only one that signs afterwards, and DeletionRole may schedule its
	// deletion.
	AdminRole, SigningRole, DeletionRole string
}

// Check says whether the settings can be used: a Region, and three different roles of the one account. The error is an [ErrSettings].
func (s SigningSettings) Check() error {
	partition, err := checkRoles(s.Account, []namedRole{{"admin role", s.AdminRole}, {"signing role", s.SigningRole}, {"deletion role", s.DeletionRole}})
	if err != nil {
		return err
	}
	return checkRegion(partition, "Region", s.Region, s.Account)
}

// Policy returns the text of the key policy that a signing key has after its birth, the same bytes for the same settings.
func (s SigningSettings) Policy() (string, error) {
	return s.policy("ritueel-signing-key", s.SigningRole)
}

// birthPolicy is the policy between the making of the key and the final one: the final policy with the admin role as the signer. It names the signing
// role too, and AWS refuses a policy with a role that does not exist: so a wrong name is found before there is a key.
func (s SigningSettings) birthPolicy() (string, error) {
	return s.policy("ritueel-signing-key-birth", s.AdminRole)
}

func (s SigningSettings) policy(id, signer string) (string, error) {
	if err := s.Check(); err != nil {
		return "", err
	}
	admin := Settings{AdminRole: s.AdminRole, DeletionRole: s.DeletionRole}
	list := []statement{
		allow("Read", []string{s.AdminRole}, "kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:ListGrants"),
		allow("ReadToSign", []string{s.SigningRole}, "kms:DescribeKey", "kms:GetPublicKey"),
		signOnly(signer),
		admin.manage(),
	}
	return write(id, append(append(list, admin.deletion()...), denyGrants()))
}

// SigningAdminAPI are the calls of the admin role of a signing key.
type SigningAdminAPI interface {
	ReadAPI
	CreateKey(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error)
	PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error)
	Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error)
}

var _ SigningAdminAPI = (*kms.Client)(nil)

// SigningAdmin is a session of the admin role of a signing key.
type SigningAdmin struct {
	Settings SigningSettings
	Key      SigningAdminAPI
	Identity IdentityAPI

	// Pause and now are those of [Admin].
	Pause pauseFunc
	now   func() time.Time
}

// Session returns the ARN of the session, which must be one of the admin role.
func (a SigningAdmin) Session(ctx context.Context) (string, error) {
	return Admin{Settings: Settings{Account: a.Settings.Account, AdminRole: a.Settings.AdminRole}, Identity: a.Identity}.Session(ctx)
}

// Evidence is the connector with which the checks of the hand-off contract read the key through this session, and through no other.
func (a SigningAdmin) Evidence() *EvidenceConnector {
	return &EvidenceConnector{connect: func(_ context.Context, region, role string) (evidenceKMS, error) {
		if role != "" || region != a.Settings.Region || a.Key == nil {
			return nil, ErrNoCredentials
		}
		return a.Key, nil
	}}
}

// SigningMaking is what the birth of a signing key is asked for.
type SigningMaking struct {
	// Name is the name of the signing key, which the description of the key says.
	Name string
	// Tags have the purpose [PurposeSigning] and the OpenPGP creation time. They are given in the call that makes the key.
	Tags Tags
	// Asks is called right before the call that makes the key, and Made gets the ARN at once, before the next call. The birth journal writes both. An
	// error of either stops the birth.
	Asks func() error
	Made func(arn string) error
	// Born gets the key once, while the admin role may sign with it. It signs what binds the key to its main key. When it returns, that right ends. Its
	// error stops the birth.
	Born func(key crypto.Signer) error
}

// SigningBorn is a signing key that was made and read back under its final policy.
type SigningBorn struct {
	KeyARN    string
	PublicKey *ecdsa.PublicKey
	// PolicySHA256 is the digest of the policy as the service returned it.
	PolicySHA256 string
}

// Birth makes one signing key: a single P-384 key in one Region, born in the service. The order is that of record 0032: the key, with a policy under
// which only the admin role signs; what Born signs; the final policy, under which only the signing role signs; trials until the service refused the admin
// role several times in a row; and then all of it is read back.
//
// The call that makes the key is made once. Every failure from there on is a *[BirthError], and the key that it names is not used.
func (a SigningAdmin) Birth(ctx context.Context, m SigningMaking) (*SigningBorn, error) {
	if ctx == nil || a.Key == nil || a.Identity == nil || m.Asks == nil || m.Made == nil || m.Born == nil || m.Name == "" {
		return nil, errors.New("cloudkms: the birth of a signing key needs a context, the two clients, a name, a journal and what is signed")
	}
	if err := m.Tags.checkPurpose(PurposeSigning); err != nil {
		return nil, err
	}
	final, err := a.Settings.Policy()
	if err != nil {
		return nil, err
	}
	first, err := a.Settings.birthPolicy()
	if err != nil {
		return nil, err
	}
	if _, err := a.Session(ctx); err != nil {
		return nil, err
	}
	if err := m.Asks(); err != nil {
		return nil, errJournalAsks
	}
	b := &signingBirth{SigningAdmin: a, making: m, final: final}
	born, step, err := b.run(ctx, first)
	if err != nil {
		return nil, &BirthError{Step: step, Left: b.left, Unknown: b.unknown, Cause: err}
	}
	return born, nil
}

// signingBirth is one birth on its way.
type signingBirth struct {
	SigningAdmin
	making  SigningMaking
	final   string
	left    []string
	unknown bool
}

func (b *signingBirth) run(ctx context.Context, first string) (born *SigningBorn, step string, err error) {
	step = "making the key"
	arn, err := b.create(ctx, first)
	if err != nil {
		return nil, step, err
	}

	step = "waiting for the key"
	var pub *ecdsa.PublicKey
	if err := b.waiter().until(ctx, b.Key, arn, func(ctx context.Context, api ReadAPI, arn string) (bool, error) {
		meta, err := describe(ctx, api, arn)
		if err != nil {
			return false, err
		}
		if meta.KeyState != types.KeyStateEnabled {
			return false, nil
		}
		// What the key is does not change, so a key that is not right now is never right.
		if err := judgeSigningKey(meta, arn); err != nil {
			return false, err
		}
		pub, err = publicKey(ctx, api, arn)
		return err == nil, err
	}); err != nil {
		return nil, step, err
	}

	step = "signing with the new key"
	signer := &birthSigner{ctx: ctx, birth: b, arn: arn, pub: pub}
	err = b.making.Born(signer)
	signer.ended = true
	if err != nil {
		return nil, step, err
	}

	step = stepFinal
	if err := b.waiter().setPolicy(ctx, b.Key, arn, b.final); err != nil {
		return nil, step, err
	}

	step = "waiting until the admin role signs no more"
	if err := b.signsNoMore(ctx, arn); err != nil {
		return nil, step, err
	}

	step = "reading the key back"
	policy, err := b.readBack(ctx, arn, pub)
	if err != nil {
		return nil, step, err
	}
	return &SigningBorn{KeyARN: arn, PublicKey: pub, PolicySHA256: policy}, step, nil
}

// waiter has the waits of [Admin] with the pause and the clock of this session.
func (a SigningAdmin) waiter() Admin { return Admin{Pause: a.Pause, now: a.now} }

// create makes the key, once, and gives its ARN to the journal.
func (b *signingBirth) create(ctx context.Context, first string) (string, error) {
	out, err := answered(ctx, "CreateKey", func(ctx context.Context) (*kms.CreateKeyOutput, error) {
		return b.Key.CreateKey(ctx, &kms.CreateKeyInput{
			KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeSignVerify, Origin: types.OriginTypeAwsKms,
			MultiRegion: ptr(false), Policy: &first, Tags: b.making.Tags.list(),
			Description: ptr("a signing key of ritueel: " + b.making.Name),
		}, once)
	})
	if err != nil {
		b.unknown = lostAnswer(err)
		return "", err
	}
	if out.KeyMetadata == nil {
		b.unknown = true
		return "", &CallError{Call: "CreateKey"}
	}
	arn := text(out.KeyMetadata.Arn)
	if wrong := b.Settings.keyARN(arn); wrong != "" {
		b.unknown = true
		return "", errors.New("cloudkms: CreateKey: " + wrong)
	}
	b.left = append(b.left, arn)
	if err := b.making.Made(arn); err != nil {
		return "", errJournalMade
	}
	return arn, nil
}

// trialText is what the trials of [signingBirth.signsNoMore] ask a signature for. It is no message of any program.
const trialText = "ritueel: does the admin role still sign?"

// TrialsRefused is how many trials the service must refuse in a row, and trialsOver how long a time these take at least. A changed policy reaches the
// servers one after the other, so one refusal is the word of one server. No number of refusals proves that every server has the policy.
const (
	TrialsRefused = 5
	trialsOver    = 10 * time.Second
)

// signsNoMore asks with DryRun whether this session may still sign, until the service refused it several times in a row. A policy that is written and shown
// is not at once the one that judges a call, and until it is, whoever has a session of the admin role can sign as the software. A trial makes no signature.
func (b *signingBirth) signsNoMore(ctx context.Context, arn string) error {
	trial := sha512.Sum384([]byte(trialText))
	refusals, first, last := 0, time.Duration(0), error(nil)
	err := b.waiter().waitTimed(ctx, func(ctx context.Context, passed func() time.Duration) (bool, error) {
		at := passed()
		_, err := answered(ctx, "Sign", func(ctx context.Context) (*kms.SignOutput, error) {
			return b.Key.Sign(ctx, &kms.SignInput{
				KeyId: &arn, Message: trial[:], MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384, DryRun: ptr(true),
			})
		})
		last = err
		switch {
		case errors.Is(err, ErrDenied):
			if refusals++; refusals == 1 {
				first = passed()
			}
			return refusals >= TrialsRefused && at-first >= trialsOver, nil
		case hasCode(err, codeDryRun, codeThrottled, codeInternal, codeNotFound, codeInvalidState): // it would have worked, or the answer shows nothing
			refusals = 0
			return false, nil
		case err == nil:
			return false, refuseSigning(CodeExtraSigner, "the service signed a trial that asked for no signature")
		}
		return false, err
	})
	var answer *CallError
	switch {
	case !errors.Is(err, errWaited) || !errors.As(last, &answer):
		return err
	case answer.Code == codeDryRun:
		return refuseSigning(CodeExtraSigner, "the admin role still signs with the key, five minutes after the final key policy was written")
	}
	return refuseSigning(CodeExtraSigner, fmt.Sprintf("it could not be established within five minutes that the admin role signs no more: "+
		"the service did not refuse it %d times in a row, and the last answer was %s", TrialsRefused, answer.Code))
}

// readBack reads the key until every check of [SigningAdmin.Check] passes, for at most the time of a wait: a read may still show what was before. What
// refuses to the end is a real refusal.
func (b *signingBirth) readBack(ctx context.Context, arn string, pub *ecdsa.PublicKey) (policy string, err error) {
	var last error
	err = b.waiter().wait(ctx, func(ctx context.Context) (bool, error) {
		policy, last = b.Check(ctx, arn, pub, b.making.Tags)
		var refused *Refusal
		if last == nil || errors.As(last, &refused) || hasCode(last, codeNotFound, codeInvalidState) {
			return last == nil, nil
		}
		return false, last
	})
	if errors.Is(err, errWaited) {
		return "", last
	}
	return policy, err
}

// Check reads the key with the ARN and refuses it unless it is as its birth left it: a single, enabled P-384 key for signing that was born in the
// service, with this public key, these tags, no grant, no second policy, and the key policy that ritueel writes for a signing key. It returns the digest
// of the policy as the service returned it.
func (a SigningAdmin) Check(ctx context.Context, arn string, pub *ecdsa.PublicKey, tags Tags) (string, error) {
	if ctx == nil || a.Key == nil || pub == nil {
		return "", errors.New("cloudkms: the check of a signing key needs a context, a client and the public key")
	}
	if err := tags.checkPurpose(PurposeSigning); err != nil {
		return "", err
	}
	want, err := a.Settings.Policy()
	if err != nil {
		return "", err
	}
	if _, err := SigningRegion(arn); err != nil {
		return "", err
	}
	if wrong := a.Settings.keyARN(arn); wrong != "" {
		return "", refuseSigning(CodeAccount, wrong)
	}
	l := lookAt(ctx, a.Key, arn)
	if l.metaErr != nil {
		return "", l.metaErr
	}
	if err := judgeSigningKey(l.meta, arn); err != nil {
		return "", err
	}
	got, err := readTags(ctx, a.Key, arn)
	for _, e := range []error{l.keyErr, l.policyErr, l.sharedErr, l.grantErr, err} {
		if e != nil {
			return "", e
		}
	}
	if !pub.Equal(l.key) {
		return "", refuseSigning(CodeKeyMismatch, "the public key in the service is not the one of the signing key")
	}
	if err := a.judgePolicy(l.policy, want); err != nil {
		return "", err
	}
	switch {
	case l.shared:
		return "", refuseSigning(CodeExtraSigner, "the key is shared through AWS Resource Access Manager and has a second key policy")
	case l.grant:
		return "", refuseSigning(CodeGrants, "the key has a grant")
	}
	if found := tags.judge(got, false); len(found) > 0 {
		return "", refuseSigning(found[0].Code, found[0].Detail)
	}
	return digest(l.policy), nil
}

// judgePolicy says why a policy is not the one that ritueel writes. Who may sign comes first, since that is what a changed policy is mostly about.
func (a SigningAdmin) judgePolicy(got, want string) error {
	signers, err := evidence.SignPrincipals(got)
	if err != nil {
		return refuseSigning(CodePolicySign, "the key policy cannot be read")
	}
	for _, p := range signers {
		if p.ARN != a.Settings.SigningRole {
			return refuseSigning(CodeExtraSigner, "a principal other than the signing role may sign")
		}
	}
	if !samePolicy(got, want) {
		return refuseSigning(CodePolicySign, "the key policy is not the one that ritueel writes for a signing key")
	}
	return nil
}

// keyARN says what is wrong with the ARN of a key of these settings, or nothing.
func (s SigningSettings) keyARN(arn string) string {
	_, wrong := Settings{Account: s.Account, AdminRole: s.AdminRole}.keyARN(arn, s.Region)
	return wrong
}

// birthSigner signs with the new key until the end of the birth's own step.
type birthSigner struct {
	ctx   context.Context
	birth *signingBirth
	arn   string
	pub   *ecdsa.PublicKey
	ended bool
}

var _ crypto.Signer = (*birthSigner)(nil)

// Public returns the public key that the service gave.
func (s *birthSigner) Public() crypto.PublicKey { return s.pub }

// Sign signs a SHA-384 digest and verifies the answer. The random source is not used.
func (s *birthSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != sha512.Size384 {
		return nil, ErrNotADigest
	}
	if s.ended {
		return nil, ErrClosed
	}
	digest = bytes.Clone(digest)
	var out *kms.SignOutput
	// A key that is not there yet for this call made no signature, so the call is made again. After any other failure a signature may have been made, and
	// neither this loop nor the library asks for a second one.
	err := s.birth.waiter().until(s.ctx, s.birth.Key, s.arn, func(ctx context.Context, _ ReadAPI, arn string) (_ bool, err error) {
		out, err = answered(ctx, "Sign", func(ctx context.Context) (*kms.SignOutput, error) {
			return s.birth.Key.Sign(ctx, &kms.SignInput{
				KeyId: &arn, Message: digest, MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384,
			}, once)
		})
		return err == nil, err
	})
	if err != nil {
		return nil, err
	}
	if text(out.KeyId) != s.arn || !ecdsa.VerifyASN1(s.pub, digest, out.Signature) {
		return nil, errNotSigned
	}
	return out.Signature, nil
}
