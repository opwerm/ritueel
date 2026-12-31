// Package kmstest is a made-up AWS KMS for tests, in memory: an account with keys in several Regions. No program
// file imports it, and it opens no connection.
//
// The keys are real P-384 keys and the signatures verify. A key policy is really applied to the caller, with its
// principals, wildcards, conditions and denials, by code that shares nothing with the checks of package cloudkms, so
// that a test can compare the two. A multi-Region key has replicas with policies, tags and grants of their own.
//
// What it does follows the AWS documentation that was read on 2026-12-30: the API reference of each call, the
// tables of key states and of permissions, the condition keys, and the evaluation of a policy. It is not proof of what
// AWS does. In particular these are guesses that only a real account can settle: that a Sign with no MessageType has no
// kms:MessageType for the policy; what a policy text looks like when it comes back; how long a change stays unseen; and
// that a Sign with DryRun is judged by the same policy, at the same moment, as one without.
package kmstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
)

// Key is a key in one Region. A test may change it with [World.Change].
type Key struct {
	ID, Region string
	Private    *ecdsa.PrivateKey
	Spec       types.KeySpec
	Usage      types.KeyUsageType
	Origin     types.OriginType
	State      types.KeyState
	// Kind is PRIMARY or REPLICA, or empty for a key of one Region.
	Kind types.MultiRegionKeyType
	// Policy is the policy "default". Shared is the policy "AWS_RAM", or empty.
	Policy, Shared string
	Tags           map[string]string
	// Grants are the principals that a grant lets sign.
	Grants []string
	// DeletionDays is the waiting period of a scheduled deletion.
	DeletionDays int

	unseen, creating, stale int    // how many reads still see the state before
	late                    int    // how many signatures are still judged by the policy before
	before                  string // the policy that a stale read sees
}

// Call is one call that reached the service.
type Call struct {
	Region, Principal, KeyARN string
	// Action is the name of the call. A Sign with DryRun has the name [SignDryRun], here and in a [Fault].
	Action string
	// Denied is true when the policies did not allow it.
	Denied bool
}

// Fault makes calls fail.
type Fault struct {
	// Action is the name of the call, for example "Sign". Region is empty for every Region.
	Action, Region string
	// Code is the service's code, or empty for a connection that breaks.
	Code string
	// After is true when the service does what was asked and only the answer is lost.
	After bool
	// Skip is how many such calls work first, and Times how many fail then; 0 is all of them.
	Skip, Times int
}

// World is an account and its keys.
type World struct {
	// Respell makes GetKeyPolicy answer with the same policy in other bytes.
	Respell bool
	// PageSize is the longest list in one answer; 0 is no limit.
	PageSize int
	// Lag is how many reads do not see a change yet.
	Lag Lag
	// MustTag is the name of a tag without which the account lets nobody make a key or a replica. Its value is "true".
	MustTag string

	mu       sync.Mutex
	account  string
	keys     map[string]*Key     // by ARN
	identity map[string][]string // the action patterns that the identity policy of a role or user allows
	denied   map[string][]string // the ones that it denies
	expired  map[string]bool
	faults   []*Fault
	calls    []Call
	parsed   map[string]*policy // the policies that were read last, by text
}

// Lag is how many reads of a key see what was before.
type Lag struct {
	// Unseen is for a new key: NotFoundException.
	Unseen int
	// Creating is for a new replica: the state Creating.
	Creating int
	// Policy is for a policy that was written.
	Policy int
	// Effect is for the same policy where it judges: how many signatures, trials too, are still judged by the policy before.
	Effect int
}

// SignDryRun is the action of a Sign that only asks whether it would work.
const SignDryRun = "SignDryRun"

// New returns an account with no key.
func New(account string) *World {
	return &World{
		account: account, keys: map[string]*Key{}, identity: map[string][]string{}, denied: map[string][]string{},
		expired: map[string]bool{}, parsed: map[string]*policy{},
	}
}

// Principal makes a role or a user, by ARN, with an identity policy that allows the actions, which may have
// wildcards. It may be of another account.
func (w *World) Principal(arn string, actions ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.identity[arn] = actions
}

// Deny puts a denial of the actions into the identity policy of a principal. It wins over every key policy.
func (w *World) Deny(arn string, actions ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.denied[arn] = append(w.denied[arn], actions...)
}

// Expire ends the sessions of a principal.
func (w *World) Expire(arn string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.expired[arn] = true
}

// Fail adds a fault.
func (w *World) Fail(f Fault) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.faults = append(w.faults, &f)
}

// Calls returns every call so far.
func (w *World) Calls() []Call {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.calls)
}

// Count returns how many calls of the action were made.
func (w *World) Count(action string) int {
	n := 0
	for _, c := range w.Calls() {
		if c.Action == action {
			n++
		}
	}
	return n
}

// arn returns the ARN of the key.
func (w *World) arn(k *Key) string {
	return "arn:aws:kms:" + k.Region + ":" + w.account + ":key/" + k.ID
}

// Add puts a key into the account, as if it had been there before, and returns its ARN. What is not set is as for a
// key of a root, except the policy.
func (w *World) Add(k Key) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.add(&k)
}

func (w *World) add(k *Key) string {
	if k.ID == "" {
		id := make([]byte, 16)
		_, _ = rand.Read(id) // it never fails (crypto/rand)
		k.ID = "mrk-" + hex.EncodeToString(id)
	}
	if k.Private == nil {
		k.Private = NewPrivate()
	}
	for _, d := range []struct {
		set bool
		do  func()
	}{
		{k.Spec == "", func() { k.Spec = types.KeySpecEccNistP384 }},
		{k.Usage == "", func() { k.Usage = types.KeyUsageTypeSignVerify }},
		{k.Origin == "", func() { k.Origin = types.OriginTypeAwsKms }},
		{k.State == "", func() { k.State = types.KeyStateEnabled }},
		{k.Tags == nil, func() { k.Tags = map[string]string{} }},
	} {
		if d.set {
			d.do()
		}
	}
	w.keys[w.arn(k)] = k
	return w.arn(k)
}

// NewPrivate makes a P-384 key.
func NewPrivate() *ecdsa.PrivateKey {
	p, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return p
}

// Change changes a key behind the back of every caller. It panics when there is no such key.
func (w *World) Change(arn string, change func(*Key)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	change(w.keys[arn])
}

// Remove takes a key away, as the end of its waiting period does.
func (w *World) Remove(arn string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.keys, arn)
}

// Get returns a copy of a key, and false when there is none.
func (w *World) Get(arn string) (Key, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, ok := w.keys[arn]
	if !ok {
		return Key{}, false
	}
	return *k, true
}

// ARNs returns the ARNs of all keys, sorted.
func (w *World) ARNs() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for arn := range w.keys {
		out = append(out, arn)
	}
	slices.Sort(out)
	return out
}

// Can says whether the policies of the key let the principal make the call "kms:NAME" with these condition keys.
func (w *World) Can(keyARN, principal, action string, context map[string]string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.can(w.keys[keyARN], principal, action, context)
}

func (w *World) can(k *Key, principal, action string, context map[string]string) bool {
	return w.canUnder([]string{k.Policy, k.Shared}, k, principal, action, context)
}

func (w *World) canUnder(policies []string, k *Key, principal, action string, context map[string]string) bool {
	r := request{role: principal, account: accountOf(principal), action: action, key: w.arn(k), context: map[string]string{
		"aws:PrincipalArn": principal, "kms:CallerAccount": accountOf(principal),
	}}
	for name, v := range context {
		r.context[name] = v
	}
	var sum answer
	for _, text := range policies {
		if text == "" {
			continue
		}
		p, err := w.parse(text)
		if err != nil {
			return false
		}
		a := p.ask(r)
		sum = answer{sum.deny || a.deny, sum.allow || a.allow, sum.delegated || a.delegated}
	}
	if action == "kms:Sign" && slices.Contains(k.Grants, principal) {
		sum.allow = true
	}
	byIdentity := w.identityAllows(principal, action)
	switch {
	case sum.deny || w.identityDenies(principal, action):
		return false
	case r.account != w.account: // another account must allow it on its own side too
		return (sum.allow || sum.delegated) && byIdentity
	}
	return sum.allow || sum.delegated && byIdentity
}

func (w *World) identityAllows(principal, action string) bool {
	return !w.identityDenies(principal, action) && slices.ContainsFunc(w.identity[principal], func(p string) bool { return like(p, action) })
}

func (w *World) identityDenies(principal, action string) bool {
	return slices.ContainsFunc(w.denied[principal], func(p string) bool { return like(p, action) })
}

// refuse is an error of the service. Its text names the caller and a key, as the texts of AWS do, so that a test can
// see that none of it is shown.
func refuse(code, about string) error {
	const words = " with an explicit text of the service about "
	switch code {
	case "NotFoundException":
		return &types.NotFoundException{Message: ptr("not found" + words + about)}
	case "KMSInvalidStateException":
		return &types.KMSInvalidStateException{Message: ptr("state" + words + about)}
	case "MalformedPolicyDocumentException":
		return &types.MalformedPolicyDocumentException{Message: ptr("policy" + words + about)}
	}
	return &smithy.GenericAPIError{Code: code, Message: "refused" + words + about, Fault: smithy.FaultClient}
}

// Client is a session of one principal in one Region.
type Client struct {
	w                 *World
	region, principal string
}

// Client returns a session of a principal that exists.
func (w *World) Client(region, principal string) *Client {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.identity[principal]; !ok {
		panic("kmstest: no such principal")
	}
	return &Client{w: w, region: region, principal: principal}
}

// fault finds the fault that the call meets, if any.
func (c *Client) fault(action string) *Fault {
	for _, f := range c.w.faults {
		if f.Action != action || (f.Region != "" && f.Region != c.region) {
			continue
		}
		if f.Skip > 0 {
			f.Skip--
			continue
		}
		if f.Times == 0 {
			return f
		}
		if f.Times > 0 {
			if f.Times--; f.Times == 0 {
				f.Times = -1 // used up
			}
			return f
		}
	}
	return nil
}

func (f *Fault) error(about string) error {
	if f.Code == "" {
		return errors.New("read tcp: connection reset while asking about " + about)
	}
	return refuse(f.Code, about)
}

// on runs one call on a key: the log, a fault, whether the key can be seen, the policies, and then the call itself.
func (c *Client) on(action string, id *string, context map[string]string, do func(k *Key) error) error {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	arn := ""
	if id != nil {
		arn = *id
	}
	c.w.calls = append(c.w.calls, Call{Region: c.region, Principal: c.principal, Action: action, KeyARN: arn})
	entry := len(c.w.calls) - 1
	about := c.principal + " and " + arn
	run := func() error {
		if c.w.expired[c.principal] {
			return refuse("ExpiredTokenException", about)
		}
		k := c.w.keys[arn]
		if k == nil || k.Region != c.region {
			return refuse("NotFoundException", about)
		}
		if k.unseen > 0 {
			k.unseen--
			return refuse("NotFoundException", about)
		}
		right, policy := action, k.Policy
		if action == SignDryRun { // a trial needs the right that it tries
			right = "Sign"
		}
		if right == "Sign" && k.late > 0 {
			k.late--
			policy = k.before
		}
		if !c.w.canUnder([]string{policy, k.Shared}, k, c.principal, "kms:"+right, context) {
			c.w.calls[entry].Denied = true
			return refuse("AccessDeniedException", about)
		}
		return do(k)
	}
	return c.wrap(action, about, run)
}

// wrap applies a fault to a call and wraps its error as the library does.
func (c *Client) wrap(action, about string, run func() error) error {
	f := c.fault(action)
	if f != nil && !f.After {
		return &smithy.OperationError{ServiceID: "KMS", OperationName: action, Err: f.error(about)}
	}
	if err := run(); err != nil {
		return &smithy.OperationError{ServiceID: "KMS", OperationName: action, Err: err}
	}
	if f != nil {
		return &smithy.OperationError{ServiceID: "KMS", OperationName: action, Err: f.error(about)}
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// region returns the ARN of the same key in another Region.
func inRegion(arn, region string) string {
	parts := strings.Split(arn, ":")
	parts[3] = region
	return strings.Join(parts, ":")
}
