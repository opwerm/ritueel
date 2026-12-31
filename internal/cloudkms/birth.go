package cloudkms

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/strictjson"
)

// Admin is a session of the admin role: it makes keys and reads them. The clients are of two Regions: Key of
// Settings.Region and Replica of Settings.ReplicaRegion.
type Admin struct {
	Settings     Settings
	Key, Replica AdminAPI
	Identity     IdentityAPI

	// Pause waits between two reads of a change that the service shows late. nil is the clock; a test puts its own here.
	Pause pauseFunc
	// now is the clock that times the calls of a wait, nil for the real one.
	now func() time.Time
}

type pauseFunc = func(context.Context, time.Duration) error

// Reader returns the reader of the same clients.
func (a Admin) Reader() Reader { return Reader{Settings: a.Settings, Key: a.Key, Replica: a.Replica} }

// Session returns the ARN of the session, which must be one of the admin role. [Admin.Birth] asks it too: a caller asks
// it earlier, before a person confirms anything.
func (a Admin) Session(ctx context.Context) (string, error) {
	if ctx == nil || a.Identity == nil {
		return "", errors.New("cloudkms: a birth needs the client that says whose session it is")
	}
	name, err := session(ctx, a.Identity, a.Settings.AdminRole, a.Settings.Account)
	if err != nil {
		return "", sessionRefusal(err, "the credentials are not a session of the admin role")
	}
	return name, nil
}

// How long a change may take until every read shows it. AWS writes: "typically takes less than a few seconds", "in some
// cases it can take several minutes".
const (
	waitLimit = 5 * time.Minute
	waitFirst = 500 * time.Millisecond
	waitMost  = 10 * time.Second
)

// Born is a key that was made, with its replica, and read back.
type Born struct {
	KeyARN, ReplicaARN string
	PublicKey          *ecdsa.PublicKey
	// PolicySHA256 and ReplicaPolicySHA256 are the digests of the policies as the service returned them.
	PolicySHA256, ReplicaPolicySHA256 string
	// NotChecked are the checks that ended as [Denied], because the admin role may not read the grants. It is empty for
	// every key but a test key.
	NotChecked []string
}

// BirthError says at which step a birth stopped and what it left. ritueel does not delete a key: the holder schedules
// the deletion of what Left names, with the deletion role.
type BirthError struct {
	// Step is what was tried, in a few words.
	Step string
	// Left are the ARNs of the keys that were made, and of a replica whose making got no answer.
	Left []string
	// Unknown is true when the service may have made one more key whose ARN is not known: a call that makes a key ended
	// without an answer. The holder finds it by its tags.
	Unknown bool
	// Cause is why.
	Cause error
}

func (e *BirthError) Error() string {
	s := "cloudkms: the birth of the key stopped (" + e.Step + "): " + e.Cause.Error()
	if len(e.Left) > 0 {
		s += "; these keys were made, or may have been, and are not used: " + strings.Join(e.Left, ", ")
	}
	if e.Unknown {
		s += "; a key may have been made that is not known here: look for its tags"
	}
	return s
}

func (e *BirthError) Unwrap() error { return e.Cause }

// Making is what a birth is asked for.
type Making struct {
	// Tags are given in the call that makes the key and in the call that makes the replica, so that neither exists
	// without them for a moment.
	Tags Tags
	// FirstPolicy is the key policy between the making of the key and the final policy. Empty is ritueel's own, under
	// which nobody can sign. A caller's own must let the admin role read the key, replicate it and write its policy,
	// and may keep a statement of the account until the final policy replaces it. The policy of a key that is not a
	// test key must let nobody sign: a signature of that time would verify for ever, and no later check sees it.
	FirstPolicy string
	// BreakGlass, when it is set, makes the replica in place of the admin role. That role may not write a key policy, so
	// AWS refuses the final policy from it, and the replica has the default policy of AWS until the admin role writes the
	// final one. Under the default policy the account's own policies say who signs, so this is for a test key only, and
	// the admin role needs DescribeKey, GetKeyPolicy and PutKeyPolicy in its own policy for that time.
	BreakGlass *BreakGlass
	// Asks, when it is set, is called right before the call that makes the key, so that the birth journal says that a key
	// may exist even when no name ever comes back. Its error stops the birth, and no key was made.
	Asks func() error
	// Made gets each ARN at once, before the next call to the service, so that the birth journal has it whatever
	// happens after. Its error stops the birth.
	Made func(arn string) error
}

// BreakGlass is a session of the break-glass role in Settings.Region.
type BreakGlass struct {
	Key      ReplicaAPI
	Identity IdentityAPI
}

// ErrBreakGlass marks a birth of a root key that asks the break-glass role for the replica.
var ErrBreakGlass = errors.New("cloudkms: at a birth, the break-glass role makes the replica of a test key only")

// ErrFirstPolicy marks a first policy that cannot be read, or that lets someone sign with a key that is not a test key.
var ErrFirstPolicy = errors.New("cloudkms: the first key policy cannot be read, or it lets someone sign before the final policy")

func (m Making) firstPolicy(s Settings) (string, error) {
	if m.FirstPolicy == "" {
		return s.birthPolicy()
	}
	signers, err := evidence.SignPrincipals(m.FirstPolicy)
	if err != nil || (len(signers) > 0 && !m.Tags.Test) {
		return "", ErrFirstPolicy
	}
	return m.FirstPolicy, nil
}

// Birth makes one key of a root: a multi-Region P-384 key born in the service, its replica, the final policy on both,
// and the tags. The order is in the package comment.
//
// No call that makes a key is repeated: a second try after a lost answer could make a second key. The one exception is
// a call of the break-glass role that the service denied, because the policy that allows it may show late, and a denied
// call makes nothing. What the service shows late is read again, for at most five minutes. Every failure from the
// first key on is a *[BirthError].
func (a Admin) Birth(ctx context.Context, m Making) (*Born, error) {
	if ctx == nil || a.Key == nil || a.Replica == nil || a.Identity == nil || m.Made == nil {
		return nil, errors.New("cloudkms: a birth needs a context, the three clients and a journal")
	}
	if err := m.Tags.check(); err != nil {
		return nil, err
	}
	final, err := a.Settings.Policy()
	if err != nil {
		return nil, err
	}
	first, err := m.firstPolicy(a.Settings)
	if err != nil {
		return nil, err
	}
	if _, err := a.Session(ctx); err != nil {
		return nil, err
	}
	if g := m.BreakGlass; g != nil {
		switch {
		case !m.Tags.Test:
			return nil, ErrBreakGlass
		case g.Key == nil || g.Identity == nil:
			return nil, errors.New("cloudkms: the break-glass role needs its two clients")
		}
		if _, err := session(ctx, g.Identity, a.Settings.BreakGlassRole, a.Settings.Account); err != nil {
			return nil, sessionRefusal(err, "the credentials are not a session of the break-glass role")
		}
	}
	if m.Asks != nil {
		if err := m.Asks(); err != nil {
			return nil, errJournalAsks
		}
	}
	b := &birth{Admin: a, tags: m.Tags, final: final, made: m.Made, glass: m.BreakGlass}
	born, step, err := b.run(ctx, first)
	if err != nil {
		return nil, &BirthError{Step: step, Left: b.left, Unknown: b.unknown, Cause: err}
	}
	return born, nil
}

// The faults of the caller's birth journal. What the caller said is not in them.
var (
	errJournalAsks = errors.New("cloudkms: the journal did not take the line that comes before the key, so no key was asked for")
	errJournalMade = errors.New("cloudkms: the journal did not take the name of the key")
)

// birth is one birth on its way.
type birth struct {
	Admin
	tags    Tags
	final   string
	made    func(string) error
	glass   *BreakGlass
	left    []string
	unknown bool
}

const stepFinal = "writing the final key policy"

func (b *birth) run(ctx context.Context, first string) (born *Born, step string, err error) {
	s := b.Settings
	step = "making the key"
	out, err := answered(ctx, "CreateKey", func(ctx context.Context) (*kms.CreateKeyOutput, error) {
		return b.Key.CreateKey(ctx, &kms.CreateKeyInput{
			KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeSignVerify, Origin: types.OriginTypeAwsKms,
			MultiRegion: ptr(true), Policy: &first, Tags: b.tags.list(),
			Description: ptr("a root key of ritueel: " + b.tags.Purpose),
		}, once)
	})
	if err != nil {
		b.unknown = lostAnswer(err)
		return nil, step, err
	}
	if out.KeyMetadata == nil {
		b.unknown = true
		return nil, step, &CallError{Call: "CreateKey"}
	}
	arn := text(out.KeyMetadata.Arn)
	name, wrong := s.keyARN(arn, s.Region)
	if wrong != "" {
		b.unknown = true
		return nil, step, errors.New("cloudkms: CreateKey: " + wrong)
	}
	if err := b.note(arn); err != nil {
		return nil, step, err
	}

	step = "waiting for the key"
	if err := b.until(ctx, b.Key, arn, enabled); err != nil {
		return nil, step, err
	}

	// The final policy is what allows the break-glass role to replicate, so it comes first for that role.
	if b.glass != nil {
		step = stepFinal
		if err := b.setPolicy(ctx, b.Key, arn, b.final); err != nil {
			return nil, step, err
		}
	}

	step = "making the replica"
	name.Region = s.ReplicaRegion
	replica := name.String()
	rout, err := b.replicate(ctx, arn)
	switch {
	case err != nil && !lostAnswer(err):
		return nil, step, err
	case err != nil:
		// The answer was lost. The ARN of a replica is known, so it goes into the journal all the same.
		if nerr := b.note(replica); nerr != nil {
			return nil, step, nerr
		}
		return nil, step, err
	case rout.ReplicaKeyMetadata == nil || text(rout.ReplicaKeyMetadata.Arn) != replica:
		b.unknown = true
		return nil, step, errors.New("cloudkms: ReplicateKey: the replica is not the key of the primary in the replica Region")
	}
	if err := b.note(replica); err != nil {
		return nil, step, err
	}

	step = "waiting for the replica"
	if err := b.until(ctx, b.Replica, replica, enabled); err != nil {
		return nil, step, err
	}

	// Whichever of the two does not have the final policy yet gets it.
	step = stepFinal
	last, lastARN := b.Key, arn
	if b.glass != nil {
		last, lastARN = b.Replica, replica
	}
	if err := b.setPolicy(ctx, last, lastARN, b.final); err != nil {
		return nil, step, err
	}

	step = "reading the key back"
	born, err = b.readBack(ctx, arn, replica)
	return born, step, err
}

// replicate makes the replica: the admin role with the final policy, the break-glass role with no policy.
func (b *birth) replicate(ctx context.Context, arn string) (*kms.ReplicateKeyOutput, error) {
	in := &kms.ReplicateKeyInput{
		KeyId: &arn, ReplicaRegion: ptr(b.Settings.ReplicaRegion), Tags: b.tags.list(),
		Description: ptr("a root key of ritueel: " + b.tags.Purpose),
	}
	var api ReplicaAPI = b.Key
	if b.glass != nil {
		api = b.glass.Key
	} else {
		in.Policy = &b.final
	}
	call := func(ctx context.Context) (*kms.ReplicateKeyOutput, error) {
		return answered(ctx, "ReplicateKey", func(ctx context.Context) (*kms.ReplicateKeyOutput, error) { return api.ReplicateKey(ctx, in, once) })
	}
	if b.glass == nil {
		return call(ctx)
	}
	var out *kms.ReplicateKeyOutput
	err := b.whileDenied(ctx, func(ctx context.Context) (err error) { out, err = call(ctx); return err })
	return out, err
}

// policyAPI writes a key policy and reads it.
type policyAPI interface {
	ReadAPI
	PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error)
}

// setPolicy writes a policy and reads it until the service shows it.
func (a Admin) setPolicy(ctx context.Context, api policyAPI, arn, policy string) error {
	if _, err := answered(ctx, "PutKeyPolicy", func(ctx context.Context) (*kms.PutKeyPolicyOutput, error) {
		return api.PutKeyPolicy(ctx, &kms.PutKeyPolicyInput{KeyId: &arn, PolicyName: ptr(policyDefault), Policy: &policy})
	}); err != nil {
		return err
	}
	return a.showsPolicy(ctx, api, arn, policy)
}

func (a Admin) showsPolicy(ctx context.Context, api ReadAPI, arn, policy string) error {
	return a.until(ctx, api, arn, func(ctx context.Context, api ReadAPI, arn string) (bool, error) {
		got, err := readPolicy(ctx, api, arn, policyDefault)
		return err == nil && samePolicy(got, policy), err
	})
}

// whileDenied repeats a call that the service denies, for at most the time of a wait. A denied call did nothing.
func (a Admin) whileDenied(ctx context.Context, call func(context.Context) error) error {
	var last error
	err := a.wait(ctx, func(ctx context.Context) (bool, error) {
		last = call(ctx)
		if errors.Is(last, ErrDenied) {
			return false, nil
		}
		return last == nil, last
	})
	if errors.Is(err, errWaited) {
		return last
	}
	return err
}

// readBack reads both policies until they are the final one, reads the public key, and then runs the checks 1 to 8.
func (b *birth) readBack(ctx context.Context, arn, replica string) (*Born, error) {
	if err := b.showsPolicy(ctx, b.Key, arn, b.final); err != nil {
		return nil, err
	}
	if err := b.showsPolicy(ctx, b.Replica, replica, b.final); err != nil {
		return nil, err
	}
	key, err := publicKey(ctx, b.Key, arn)
	if err != nil {
		return nil, err
	}
	// A read of the primary may still show no replica, or a list with no tags. So the checks have the same time. What
	// refuses to the end is a real refusal.
	var rep *Report
	var denied []string
	err = b.wait(ctx, func(ctx context.Context) (bool, error) {
		if rep, err = b.Reader().Check(ctx, Want{KeyARN: arn, PublicKey: key, Tags: b.tags}); err != nil {
			return false, err
		}
		if b.tags.Test {
			denied = rep.grantsDenied()
		}
		return rep.errBut(denied) == nil, nil
	})
	if errors.Is(err, errWaited) {
		return nil, rep.errBut(denied)
	}
	if err != nil {
		return nil, err
	}
	// The replica was checked for the same public key by check 6, and for its tags here.
	if err := b.until(ctx, b.Replica, replica, func(ctx context.Context, api ReadAPI, arn string) (bool, error) {
		got, err := readTags(ctx, api, arn)
		return err == nil && len(b.tags.judge(got, false)) == 0, err
	}); err != nil {
		return nil, err
	}
	return &Born{
		KeyARN: arn, ReplicaARN: replica, PublicKey: key,
		PolicySHA256: rep.PolicySHA256, ReplicaPolicySHA256: rep.ReplicaPolicySHA256, NotChecked: denied,
	}, nil
}

// note gives an ARN to the journal.
func (b *birth) note(arn string) error {
	b.left = append(b.left, arn)
	if err := b.made(arn); err != nil {
		return errJournalMade
	}
	return nil
}

func enabled(ctx context.Context, api ReadAPI, arn string) (bool, error) {
	m, err := describe(ctx, api, arn)
	return err == nil && m.KeyState == types.KeyStateEnabled, err
}

// until asks about one key until the answer is yes. A key that is not there yet and a state that does not fit yet are
// answers of "not yet"; any other error ends the wait.
func (a Admin) until(ctx context.Context, api ReadAPI, arn string, ask func(context.Context, ReadAPI, string) (bool, error)) error {
	return a.wait(ctx, func(ctx context.Context) (bool, error) {
		yes, err := ask(ctx, api, arn)
		if hasCode(err, codeNotFound, codeInvalidState) {
			return false, nil
		}
		return yes, err
	})
}

var errWaited = errors.New("cloudkms: the service did not show the change within five minutes")

func (a Admin) wait(ctx context.Context, ask func(context.Context) (bool, error)) error {
	return a.waitTimed(ctx, func(ctx context.Context, _ func() time.Duration) (bool, error) { return ask(ctx) })
}

// waitTimed is wait for an ask that needs to know how long the wait has taken. The time is that of the pauses and of the
// calls: a slow service does not make the wait longer than its limit by more than one call and one pause.
func (a Admin) waitTimed(ctx context.Context, ask func(ctx context.Context, passed func() time.Duration) (bool, error)) error {
	pause, now := a.Pause, a.now
	if pause == nil {
		pause = sleep
	}
	if now == nil {
		now = time.Now
	}
	next, spent := waitFirst, time.Duration(0)
	for {
		began, before := now(), spent
		yes, err := ask(ctx, func() time.Duration { return before + now().Sub(began) })
		if err != nil || yes {
			return err
		}
		if spent += now().Sub(began); spent >= waitLimit {
			return errWaited
		}
		if err := pause(ctx, next); err != nil {
			return err
		}
		spent += next
		next = min(2*next, waitMost)
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// once turns the library's own retries off for a call that makes a key, or the one signature of the birth of a signing
// key: these calls have no token that would make a second try the same request.
func once(o *kms.Options) { o.Retryer = aws.NopRetryer{} }

// plainRefusals are the codes with which the service says that it did not do what a call asked: the caller may not, the
// request is wrong, a limit is reached, or a key that the call names is not there or not in the state for it. They are
// the errors of CreateKey and ReplicateKey in the API reference that say so, and those that every AWS call can have.
var plainRefusals = []string{
	codeDenied, "ExpiredTokenException", "UnrecognizedClientException", "InvalidSignatureException", "ThrottlingException",
	"ValidationException", "MalformedPolicyDocumentException", "TagException", "UnsupportedOperationException", "LimitExceededException",
	codeNotFound, codeInvalidState, "DisabledException", "InvalidArnException",
}

// lostAnswer reports whether the call may have worked although it failed here. That is so after every failure but a
// plain refusal: no answer came, the service failed inside, or it answered something that is not on the list. A holder
// may then look for a key that is not there. One who is not told of a key that stands pays for it and never ends it.
// An error that is not of a call, such as the end of a wait in which every call was denied, made nothing.
func lostAnswer(err error) bool {
	var e *CallError
	return errors.As(err, &e) && !hasCode(err, plainRefusals...)
}

// samePolicy reports whether two policy texts say the same: AWS does not promise to return the bytes that it was
// given. A list of one is its element, and the order of a list has no meaning.
func samePolicy(a, b string) bool {
	x, okx := plainPolicy(a)
	y, oky := plainPolicy(b)
	return okx && oky && reflect.DeepEqual(x, y)
}

func plainPolicy(policy string) (any, bool) {
	var doc map[string]any
	if err := strictjson.Unmarshal([]byte(policy), &doc, strictjson.Options{MaxBytes: 64 << 10}); err != nil {
		return nil, false
	}
	return plain(doc), true
}

func plain(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = plain(e)
		}
		return out
	case []any:
		if len(x) == 1 {
			return plain(x[0])
		}
		if list, ok := texts(x); ok {
			slices.Sort(list)
			return list
		}
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plain(e)
		}
		return out
	}
	return v
}

// sessionRefusal gives the error of a wrong session its code.
func sessionRefusal(err error, words string) error {
	if errors.Is(err, errSession) {
		return &Refusal{Check: "9", Code: CodeSession, Detail: words}
	}
	return err
}
