package cloudkms

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"

	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// Outcome is how one check ended.
type Outcome string

// The outcomes. Changed is of check 8 alone: the policy is not the one that the last ceremony recorded, and a person
// must confirm it. NotRun stops a ceremony like Refused does. So does Denied: the check did not run because the service
// denied the read to these credentials. It is never a pass. Only the birth of a test key goes on after one, and only
// for the read of the grants: [Born.NotChecked] names it.
const (
	Passed  Outcome = "passed"
	Refused Outcome = "refused"
	NotRun  Outcome = "not-run"
	Denied  Outcome = "not-checked-access-denied"
	Changed Outcome = "changed"
)

// Result is one check of the page and how it ended.
type Result struct {
	// Check is the number on the page: "1", "2", "3", "3a", "3b", "4" to "9".
	Check   string
	Outcome Outcome
	// Refusals are the reasons, when the check refuses the key.
	Refusals []Refusal
	// Cause is why the check did not run.
	Cause error
}

// Refusal is one reason to refuse the key. It is the error of [Report.Err].
type Refusal struct {
	Check  string
	Code   Code
	Detail string
}

func (r *Refusal) Error() string {
	return "cloudkms: check " + r.Check + " refuses the key (" + string(r.Code) + "): " + r.Detail
}

// NotRunError says that a check could not run. It never means that the key is bad, and never that it is good.
type NotRunError struct {
	Check string
	Cause error
}

func (e *NotRunError) Error() string {
	if errors.Is(e.Cause, ErrDenied) {
		return "cloudkms: check " + e.Check + " was not checked, access denied: " + e.Cause.Error()
	}
	return "cloudkms: check " + e.Check + " could not run: " + e.Cause.Error()
}

func (e *NotRunError) Unwrap() error { return e.Cause }

// ErrPolicyChanged says that the key policy is not the one that was recorded or confirmed.
var ErrPolicyChanged = errors.New("cloudkms: the key policy is another one than before")

// Want is what the bundle says about a key.
type Want struct {
	// KeyARN names the primary key.
	KeyARN string
	// PublicKey is the key in the bundle.
	PublicKey *ecdsa.PublicKey
	// Adopted is true for a key that ritueel did not make.
	Adopted bool
	// Tags are the values that the tags must have.
	Tags Tags
	// PolicySHA256 and ReplicaPolicySHA256 are the digests that the last ceremony recorded, or empty before the first.
	PolicySHA256, ReplicaPolicySHA256 string
}

// KeyFacts are the words of the service for what a key is. The checks 1 and 2 judge them.
type KeyFacts struct {
	Spec, Usage, Origin, State string
	MultiRegion                bool
}

// Report is what the checks found.
type Report struct {
	Results []Result
	// KeyARN and ReplicaARN are the ARNs of the key and of its replica.
	KeyARN, ReplicaARN string
	// Policy and ReplicaPolicy are the policy texts as the service returned them, and the digests are the SHA-256 of
	// those bytes in lower-case hexadecimal. They are empty when the policy could not be read.
	Policy, ReplicaPolicy             string
	PolicySHA256, ReplicaPolicySHA256 string
	// Tags are the tags of the key.
	Tags map[string]string
	// Session is the ARN of the session of check 9, or empty when that check was not asked for.
	Session string
	// Key is what the service said of the key itself. It is empty when the key could not be read.
	Key KeyFacts

	want      Want
	ceremony  *Ceremony // set by Ceremony.Check alone
	confirmed bool
}

// Err is nil when every check ran and none refused the key. It is a *[Refusal] for the first check that refused, and
// a *[NotRunError] when none refused and one did not run. A changed policy is no error here: see [Report.Changed].
func (r *Report) Err() error { return r.errBut(nil) }

// errBut is Err without the checks of the list.
func (r *Report) errBut(but []string) error {
	for _, res := range r.Results {
		if len(res.Refusals) > 0 {
			return &res.Refusals[0]
		}
	}
	for _, res := range r.Results {
		if (res.Outcome == NotRun || res.Outcome == Denied) && !slices.Contains(but, res.Check) {
			return &NotRunError{Check: res.Check, Cause: res.Cause}
		}
	}
	return nil
}

// grantsDenied lists the checks that lack nothing but the read of the grants, which the service denied. The grants of
// the replica are the last thing that check 6 reads, so a cause from there means that the rest of it ran.
func (r *Report) grantsDenied() []string {
	var out []string
	for _, res := range r.Results {
		var call *CallError
		if res.Outcome == Denied && errors.As(res.Cause, &call) && call.Call == "ListGrants" {
			out = append(out, res.Check)
		}
	}
	return out
}

// Changed reports whether check 8 found another policy than the recorded one, on the key or on the replica.
func (r *Report) Changed() bool {
	return slices.ContainsFunc(r.Results, func(res Result) bool { return res.Outcome == Changed })
}

// Confirm says that a person saw both digests of a changed policy and confirmed the change. The digests are the
// ones that the person saw; others are refused.
func (r *Report) Confirm(policySHA256, replicaPolicySHA256 string) error {
	if policySHA256 == "" || policySHA256 != r.PolicySHA256 || replicaPolicySHA256 != r.ReplicaPolicySHA256 {
		return ErrPolicyChanged
	}
	r.confirmed = true
	return nil
}

func (r *Report) add(check string, found []finding, causes ...error) {
	res := Result{Check: check, Outcome: Passed}
	for _, f := range found {
		res.Outcome = Refused
		res.Refusals = append(res.Refusals, Refusal{Check: check, Code: f.Code, Detail: f.Detail})
	}
	for _, c := range causes {
		if c != nil && res.Cause == nil {
			res.Cause = c
			switch {
			case res.Outcome != Passed:
			case errors.Is(c, ErrDenied):
				res.Outcome = Denied
			default:
				res.Outcome = NotRun
			}
		}
	}
	r.Results = append(r.Results, res)
}

// Reader reads a key and its replica back and checks them. The clients are of two Regions: Key of Settings.Region and
// Replica of Settings.ReplicaRegion.
type Reader struct {
	Settings     Settings
	Key, Replica ReadAPI
}

// Check runs the checks 1 to 8 of docs/reference/kms-root.md on the key and its replica, reading everything from the
// service. Every check runs, also after one refused, so that a person sees all that is wrong at once. The error is
// for a caller's mistake: settings, tags or a public key that cannot be used. What the checks found is in the report.
func (r Reader) Check(ctx context.Context, want Want) (*Report, error) {
	if ctx == nil || r.Key == nil || r.Replica == nil {
		return nil, errors.New("cloudkms: a check needs a context and the clients of both Regions")
	}
	if err := r.Settings.Check(); err != nil {
		return nil, err
	}
	if err := want.Tags.check(); err != nil {
		return nil, err
	}
	if want.PublicKey == nil || want.PublicKey.Curve != elliptic.P384() {
		return nil, errors.New("cloudkms: a check needs the P-384 public key of the bundle")
	}
	der, err := x509.MarshalPKIXPublicKey(want.PublicKey)
	if err != nil {
		return nil, errors.New("cloudkms: the public key of the bundle cannot be written")
	}
	rep := &Report{KeyARN: want.KeyARN, want: want}
	name, wrong := r.Settings.keyARN(want.KeyARN, r.Settings.Region)
	if wrong != "" {
		// The key of another account or Region is not read at all, and nothing about it is known.
		rep.add("1", []finding{{CodeAccount, wrong}})
		for _, check := range []string{"2", "3", "3a", "3b", "4", "5", "6", "7", "8"} {
			rep.add(check, nil, errNotRead)
		}
		return rep, nil
	}

	key := lookAt(ctx, r.Key, want.KeyARN)
	key.report(rep, r.Settings, types.MultiRegionKeyTypePrimary, der)
	rep.Policy, rep.PolicySHA256 = key.policy, digest(key.policy)
	if m := key.meta; m != nil {
		rep.Key = KeyFacts{Spec: string(m.KeySpec), Usage: string(m.KeyUsage), Origin: string(m.Origin), State: string(m.KeyState),
			MultiRegion: m.MultiRegion != nil && *m.MultiRegion}
	}

	// Check 6. The replica has the id of its primary and lives in the one declared Region.
	name.Region = r.Settings.ReplicaRegion
	rep.ReplicaARN = name.String()
	replica := lookAt(ctx, r.Replica, rep.ReplicaARN)
	r.replica(rep, key, replica, der)
	rep.ReplicaPolicy, rep.ReplicaPolicySHA256 = replica.policy, digest(replica.policy)

	tags, err := readTags(ctx, r.Key, want.KeyARN)
	if err != nil {
		rep.add("7", nil, err)
	} else {
		rep.Tags = tags
		rep.add("7", want.Tags.judge(tags, want.Adopted))
	}

	rep.add("8", nil, key.policyErr, replica.policyErr)
	if last := &rep.Results[len(rep.Results)-1]; last.Outcome == Passed &&
		(differs(want.PolicySHA256, rep.PolicySHA256) || differs(want.ReplicaPolicySHA256, rep.ReplicaPolicySHA256)) {
		last.Outcome = Changed
	}
	return rep, nil
}

// errNotRead is the cause of a check that did not run because an earlier one stopped the read.
var errNotRead = errors.New("cloudkms: the key was not read")

func differs(recorded, now string) bool { return recorded != "" && recorded != now }

func digest(policy string) string {
	if policy == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(policy))
	return hex.EncodeToString(sum[:])
}

// PublicKey reads the public key of a key that is to be adopted. It checks the ARN and that the answer is a P-384 key,
// and nothing else: the caller puts the key into [Want] and runs [Reader.Check].
func (r Reader) PublicKey(ctx context.Context, keyARN string) (*ecdsa.PublicKey, error) {
	if err := r.Settings.Check(); err != nil {
		return nil, err
	}
	if _, wrong := r.Settings.keyARN(keyARN, r.Settings.Region); wrong != "" {
		return nil, &Refusal{Check: "1", Code: CodeAccount, Detail: wrong}
	}
	return publicKey(ctx, r.Key, keyARN)
}

func publicKey(ctx context.Context, api ReadAPI, arn string) (*ecdsa.PublicKey, error) {
	out, err := answered(ctx, "GetPublicKey", func(ctx context.Context) (*awskms.GetPublicKeyOutput, error) {
		return api.GetPublicKey(ctx, &awskms.GetPublicKeyInput{KeyId: &arn})
	})
	if err != nil {
		return nil, err
	}
	if text(out.KeyId) != arn {
		return nil, &Refusal{Check: "2", Code: CodeKeyMismatch, Detail: "the public key is the answer for another key"}
	}
	if len(out.PublicKey) > kms.MaxPublicKey {
		return nil, errNoP384
	}
	parsed, err := x509.ParsePKIXPublicKey(out.PublicKey)
	key, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || key.Curve != elliptic.P384() {
		return nil, errNoP384
	}
	if back, err := x509.MarshalPKIXPublicKey(key); err != nil || !bytes.Equal(back, out.PublicKey) {
		return nil, errNoP384
	}
	return key, nil
}

var errNoP384 = &Refusal{Check: "2", Code: CodeKeySpec, Detail: "the public key is not a P-384 key in its one spelling"}

// look is everything that is read of one key in one Region, each with its own error.
type look struct {
	arn       string
	meta      *types.KeyMetadata
	metaErr   error
	key       *ecdsa.PublicKey
	keyErr    error
	policy    string
	policyErr error
	shared    bool
	sharedErr error
	grant     bool
	grantErr  error
}

func lookAt(ctx context.Context, api ReadAPI, arn string) look {
	l := look{arn: arn}
	l.meta, l.metaErr = describe(ctx, api, arn)
	l.key, l.keyErr = publicKey(ctx, api, arn)
	l.policy, l.policyErr = readPolicy(ctx, api, arn, policyDefault)
	l.shared, l.sharedErr = isShared(ctx, api, arn)
	l.grant, l.grantErr = hasGrant(ctx, api, arn)
	return l
}

// report adds the checks 1 to 5 of one key.
func (l look) report(rep *Report, s Settings, kind types.MultiRegionKeyType, der []byte) {
	var state, spec []finding
	if l.meta != nil {
		if text(l.meta.Arn) != l.arn || (l.meta.AWSAccountId != nil && *l.meta.AWSAccountId != s.Account) {
			state = append(state, finding{CodeAccount, "the service describes another key than the one that was asked for"})
		}
		if l.meta.KeyState != types.KeyStateEnabled {
			state = append(state, finding{CodeState, "the key is not enabled"})
		}
		spec = judgeSpec(l.meta, kind)
	}
	rep.add("1", state, l.metaErr)

	keyErr := l.keyErr
	var refused *Refusal
	switch {
	case errors.As(keyErr, &refused):
		spec, keyErr = append(spec, finding{refused.Code, refused.Detail}), nil
	case l.key != nil:
		if got, err := x509.MarshalPKIXPublicKey(l.key); err != nil || !bytes.Equal(got, der) {
			spec = append(spec, finding{CodeKeyMismatch, "the public key is not the one in the bundle"})
		}
	}
	rep.add("2", spec, l.metaErr, keyErr)

	var found []finding
	if l.policyErr == nil {
		found = judge(s, l.arn, l.policy)
	}
	of := func(c Code) (out []finding) {
		for _, f := range found {
			if f.Code == c {
				out = append(out, f)
			}
		}
		return out
	}
	extra := of(CodeExtraSigner)
	if l.shared {
		extra = append(extra, finding{CodeExtraSigner, "the key is shared through AWS Resource Access Manager and has a second key policy"})
	}
	rep.add("3", of(CodePolicySign), l.policyErr)
	rep.add("3a", extra, l.policyErr, l.sharedErr)
	rep.add("3b", of(CodePolicyReplica), l.policyErr)
	rep.add("4", of(CodePolicyAdmin), l.policyErr)

	var grants []finding
	if l.grant {
		grants = []finding{{CodeGrants, "the key has a grant"}}
	}
	rep.add("5", grants, l.grantErr)
}

func judgeSpec(m *types.KeyMetadata, kind types.MultiRegionKeyType) []finding {
	var out []finding
	for _, r := range []struct {
		ok    bool
		words string
	}{
		{m.KeySpec == types.KeySpecEccNistP384, "the key is not of the spec ECC_NIST_P384"},
		{m.KeyUsage == types.KeyUsageTypeSignVerify, "the key is not for SIGN_VERIFY"},
		{m.Origin == types.OriginTypeAwsKms, "the key was not born in the service (its origin is not AWS_KMS)"},
		{m.KeyManager == types.KeyManagerTypeCustomer, "the key is not managed by the holder"},
		{m.MultiRegion != nil && *m.MultiRegion && m.MultiRegionConfiguration != nil &&
			m.MultiRegionConfiguration.MultiRegionKeyType == kind, "the key is not the multi-Region key that it should be (" + string(kind) + ")"},
	} {
		if !r.ok {
			out = append(out, finding{CodeKeySpec, r.words})
		}
	}
	return out
}

// replica is check 6: one replica, in the declared Region, that passes the checks 1 to 5 on its own. A replica in any
// other Region is a copy of the key where nobody looks, and is refused too.
func (r Reader) replica(rep *Report, key, replica look, der []byte) {
	if key.meta == nil {
		rep.add("6", nil, key.metaErr)
		return
	}
	var found []finding
	var listed []types.MultiRegionKey
	if c := key.meta.MultiRegionConfiguration; c != nil {
		listed = c.ReplicaKeys
	}
	at := func(k types.MultiRegionKey) bool {
		return text(k.Arn) == replica.arn && text(k.Region) == r.Settings.ReplicaRegion
	}
	switch {
	case !slices.ContainsFunc(listed, at):
		rep.add("6", []finding{{CodeReplica, "the key has no replica in the replica Region"}})
		return
	case len(listed) != 1:
		found = append(found, finding{CodeReplica, "the key has a replica in a Region that is not declared"})
	}
	own := &Report{}
	replica.report(own, r.Settings, types.MultiRegionKeyTypeReplica, der)
	if m := replica.meta; m != nil && m.MultiRegionConfiguration != nil &&
		(m.MultiRegionConfiguration.PrimaryKey == nil || text(m.MultiRegionConfiguration.PrimaryKey.Arn) != key.arn) {
		found = append(found, finding{CodeReplica, "the replica is of another primary key"})
	}
	var cause error
	for _, res := range own.Results {
		for _, f := range res.Refusals {
			found = append(found, finding{CodeReplica, "the replica (" + string(f.Code) + "): " + f.Detail})
		}
		if res.Cause != nil && cause == nil {
			cause = res.Cause
		}
	}
	rep.add("6", found, cause)
}
