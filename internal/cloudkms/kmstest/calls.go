package kmstest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"atoom.id/key/awskms"
)

var _ awskms.API = (*Client)(nil)

// inState refuses a call that the key's state does not allow ("Key states of AWS KMS keys", the table).
func inState(k *Key, allowed ...types.KeyState) error {
	if slices.Contains(allowed, k.State) {
		return nil
	}
	if k.State == types.KeyStateDisabled {
		return refuse("DisabledException", k.ID)
	}
	return refuse("KMSInvalidStateException", k.ID)
}

func (c *Client) metadata(k *Key) *types.KeyMetadata {
	w := c.w
	m := &types.KeyMetadata{
		KeyId: ptr(k.ID), Arn: ptr(w.arn(k)), AWSAccountId: ptr(w.account), KeySpec: k.Spec, KeyUsage: k.Usage, Origin: k.Origin,
		KeyManager: types.KeyManagerTypeCustomer, KeyState: k.State, Enabled: k.State == types.KeyStateEnabled, MultiRegion: ptr(k.Kind != ""),
	}
	if k.Kind != "" {
		m.MultiRegionConfiguration = &types.MultiRegionConfiguration{MultiRegionKeyType: k.Kind}
		for _, arn := range slices.Sorted(maps.Keys(w.keys)) {
			other := w.keys[arn]
			if other.ID != k.ID {
				continue
			}
			at := types.MultiRegionKey{Arn: ptr(arn), Region: ptr(other.Region)}
			if other.Kind == types.MultiRegionKeyTypePrimary {
				m.MultiRegionConfiguration.PrimaryKey = &at
			} else {
				m.MultiRegionConfiguration.ReplicaKeys = append(m.MultiRegionConfiguration.ReplicaKeys, at)
			}
		}
	}
	return m
}

func tagMap(tags []types.Tag) map[string]string {
	m := map[string]string{}
	for _, t := range tags {
		m[text(t.TagKey)] = text(t.TagValue)
	}
	return m
}

// mayMake says whether an identity policy lets the caller make a key with these tags.
func (c *Client) mayMake(tags []types.Tag) bool {
	return c.w.identityAllows(c.principal, "kms:CreateKey") && (len(tags) == 0 || c.w.identityAllows(c.principal, "kms:TagResource")) &&
		(c.w.MustTag == "" || tagMap(tags)[c.w.MustTag] == "true")
}

// take checks a policy that a caller writes: its form, and that it does not lock the caller out. A key made with no
// policy gets the default one, and the second check is not made for it. The account lets nobody bypass that check.
func (c *Client) take(k *Key, policy *string, bypass bool) error {
	switch {
	case bypass:
		return refuse("AccessDeniedException", c.principal)
	case policy == nil:
		return nil
	case len(text(policy)) > 32768:
		return refuse("LimitExceededException", c.principal)
	case !c.w.wellFormed(text(policy)):
		return refuse("MalformedPolicyDocumentException", c.principal)
	case !c.w.canUnder([]string{*policy}, k, c.principal, "kms:PutKeyPolicy", nil):
		return refuse("MalformedPolicyDocumentException", c.principal)
	}
	return nil
}

// defaultPolicy is what a key gets when the caller gives none.
func (c *Client) defaultPolicy() *string {
	return ptr(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + rootOf(c.w.account)[1] + `"},"Action":"kms:*","Resource":"*"}]}`)
}

// singleID is the id of a key of one Region: a UUID.
func singleID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // it never fails (crypto/rand)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// CreateKey makes a key. An identity policy allows it, and the tags need kms:TagResource there too.
func (c *Client) CreateKey(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	c.w.calls = append(c.w.calls, Call{Region: c.region, Principal: c.principal, Action: "CreateKey"})
	entry := len(c.w.calls) - 1
	var out *kms.CreateKeyOutput
	err := c.wrap("CreateKey", c.principal, func() error {
		if !c.mayMake(in.Tags) {
			c.w.calls[entry].Denied = true
			return refuse("AccessDeniedException", c.principal)
		}
		if in.KeySpec != types.KeySpecEccNistP384 || in.KeyUsage != types.KeyUsageTypeSignVerify {
			return refuse("UnsupportedOperationException", c.principal) // the made-up service makes no other key
		}
		k := &Key{Region: c.region, Origin: in.Origin, Tags: tagMap(in.Tags), unseen: c.w.Lag.Unseen}
		if in.MultiRegion != nil && *in.MultiRegion {
			k.Kind = types.MultiRegionKeyTypePrimary
		}
		k.ID = "mrk-new"
		if err := c.take(k, in.Policy, in.BypassPolicyLockoutSafetyCheck); err != nil {
			return err
		}
		policy := in.Policy
		if policy == nil {
			policy = c.defaultPolicy()
		}
		k.ID, k.Policy = "", *policy
		if k.Kind == "" {
			k.ID = singleID()
		}
		c.w.add(k)
		out = &kms.CreateKeyOutput{KeyMetadata: c.metadata(k)}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReplicateKey makes a replica in another Region, with a policy and tags of its own.
func (c *Client) ReplicateKey(ctx context.Context, in *kms.ReplicateKeyInput, opts ...func(*kms.Options)) (*kms.ReplicateKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out *kms.ReplicateKeyOutput
	err := c.on("ReplicateKey", in.KeyId, map[string]string{"kms:ReplicaRegion": text(in.ReplicaRegion)}, func(k *Key) error {
		if err := inState(k, types.KeyStateEnabled); err != nil {
			return err
		}
		if !c.mayMake(in.Tags) {
			return refuse("AccessDeniedException", c.principal)
		}
		if k.Kind != types.MultiRegionKeyTypePrimary || text(in.ReplicaRegion) == k.Region {
			return refuse("UnsupportedOperationException", c.principal)
		}
		if _, there := c.w.keys[inRegion(c.w.arn(k), text(in.ReplicaRegion))]; there {
			return refuse("AlreadyExistsException", c.principal)
		}
		r := &Key{
			ID: k.ID, Region: text(in.ReplicaRegion), Private: k.Private, Spec: k.Spec, Usage: k.Usage, Origin: k.Origin, Kind: types.MultiRegionKeyTypeReplica,
			Tags: tagMap(in.Tags), unseen: c.w.Lag.Unseen, creating: c.w.Lag.Creating,
		}
		if r.creating > 0 {
			r.State = types.KeyStateCreating
		}
		if err := c.take(r, in.Policy, in.BypassPolicyLockoutSafetyCheck); err != nil {
			return err
		}
		policy := in.Policy
		if policy == nil {
			policy = c.defaultPolicy()
		}
		r.Policy = *policy
		c.w.add(r)
		out = &kms.ReplicateKeyOutput{ReplicaKeyMetadata: c.metadata(r), ReplicaPolicy: policy, ReplicaTags: in.Tags}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// PutKeyPolicy writes the policy "default".
func (c *Client) PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := c.on("PutKeyPolicy", in.KeyId, nil, func(k *Key) error {
		if in.PolicyName != nil && *in.PolicyName != "default" {
			return refuse("ValidationException", c.principal)
		}
		if err := c.take(k, in.Policy, in.BypassPolicyLockoutSafetyCheck); err != nil {
			return err
		}
		k.before, k.stale, k.late = k.Policy, c.w.Lag.Policy, c.w.Lag.Effect
		k.Policy = *in.Policy
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &kms.PutKeyPolicyOutput{}, nil
}

// DescribeKey describes a key in any state.
func (c *Client) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out *kms.DescribeKeyOutput
	err := c.on("DescribeKey", in.KeyId, nil, func(k *Key) error {
		out = &kms.DescribeKeyOutput{KeyMetadata: c.metadata(k)}
		if k.creating > 0 {
			if k.creating--; k.creating == 0 {
				k.State = types.KeyStateEnabled
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetPublicKey returns the public key of a key that is not deleted.
func (c *Client) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out *kms.GetPublicKeyOutput
	err := c.on("GetPublicKey", in.KeyId, nil, func(k *Key) error {
		if err := inState(k, types.KeyStateEnabled, types.KeyStateDisabled, types.KeyStateUpdating); err != nil {
			return err
		}
		der, err := x509.MarshalPKIXPublicKey(&k.Private.PublicKey)
		if err != nil {
			return err
		}
		out = &kms.GetPublicKeyOutput{KeyId: ptr(c.w.arn(k)), KeySpec: k.Spec, KeyUsage: k.Usage, PublicKey: der}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetKeyPolicy returns the policy "default" or "AWS_RAM".
func (c *Client) GetKeyPolicy(ctx context.Context, in *kms.GetKeyPolicyInput, opts ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := "default"
	if in.PolicyName != nil {
		name = *in.PolicyName
	}
	var out *kms.GetKeyPolicyOutput
	err := c.on("GetKeyPolicy", in.KeyId, map[string]string{"kms:PolicyName": name}, func(k *Key) error {
		text := k.Policy
		switch {
		case name == "AWS_RAM":
			if text = k.Shared; text == "" {
				return refuse("NotFoundException", c.principal)
			}
		case name != "default":
			return refuse("NotFoundException", c.principal)
		case k.stale > 0:
			k.stale--
			text = k.before
		}
		if c.w.Respell {
			text = respell(text)
		}
		out = &kms.GetKeyPolicyOutput{Policy: &text, PolicyName: &name}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// respell writes the same policy in other bytes: on one line, with every list of one as its element.
func respell(policy string) string {
	var doc any
	if json.Unmarshal([]byte(policy), &doc) != nil {
		return policy
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				x[k] = walk(e)
			}
		case []any:
			if len(x) == 1 {
				return walk(x[0])
			}
			for i, e := range x {
				x[i] = walk(e)
			}
		}
		return v
	}
	out, err := json.Marshal(walk(doc))
	if err != nil {
		return policy
	}
	return string(out)
}

// page returns the part of a list of n that the marker asks for, and the next marker when it is not the last.
func (w *World) page(n int, marker *string) (from, to int, next *string) {
	from, _ = strconv.Atoi(text(marker))
	to = n
	if w.PageSize > 0 && from+w.PageSize < n {
		to = from + w.PageSize
		next = ptr(strconv.Itoa(to))
	}
	return from, to, next
}

// ListResourceTags lists the tags.
func (c *Client) ListResourceTags(ctx context.Context, in *kms.ListResourceTagsInput, opts ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out *kms.ListResourceTagsOutput
	err := c.on("ListResourceTags", in.KeyId, nil, func(k *Key) error {
		names := slices.Sorted(maps.Keys(k.Tags))
		from, to, next := c.w.page(len(names), in.Marker)
		out = &kms.ListResourceTagsOutput{NextMarker: next, Truncated: next != nil}
		for _, name := range names[from:to] {
			out.Tags = append(out.Tags, types.Tag{TagKey: ptr(name), TagValue: ptr(k.Tags[name])})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListGrants lists the grants. With a page size, an empty first page comes before them.
func (c *Client) ListGrants(ctx context.Context, in *kms.ListGrantsInput, opts ...func(*kms.Options)) (*kms.ListGrantsOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out *kms.ListGrantsOutput
	err := c.on("ListGrants", in.KeyId, nil, func(k *Key) error {
		out = &kms.ListGrantsOutput{}
		if c.w.PageSize > 0 && in.Marker == nil {
			out.Truncated, out.NextMarker = true, ptr("0")
			return nil
		}
		for _, g := range k.Grants {
			out.Grants = append(out.Grants, types.GrantListEntry{GranteePrincipal: ptr(g), Operations: []types.GrantOperation{types.GrantOperationSign}})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Sign signs with the real key. A message type that is not given is RAW for the signature and is missing for the policy. With DryRun it signs nothing,
// and a call that would work ends with a DryRunOperationException.
func (c *Client) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conditions := map[string]string{"kms:SigningAlgorithm": string(in.SigningAlgorithm)}
	if in.MessageType != "" {
		conditions["kms:MessageType"] = string(in.MessageType)
	}
	action, trial := "Sign", in.DryRun != nil && *in.DryRun
	if trial {
		action = SignDryRun
	}
	var out *kms.SignOutput
	err := c.on(action, in.KeyId, conditions, func(k *Key) error {
		if err := inState(k, types.KeyStateEnabled, types.KeyStateUpdating); err != nil {
			return err
		}
		digest := in.Message
		switch {
		case in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha384 && in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha256:
			return refuse("InvalidKeyUsageException", c.principal)
		case in.MessageType != types.MessageTypeDigest && in.SigningAlgorithm == types.SigningAlgorithmSpecEcdsaSha256:
			sum := sha256.Sum256(in.Message)
			digest = sum[:]
		case in.MessageType != types.MessageTypeDigest:
			sum := sha512.Sum384(in.Message)
			digest = sum[:]
		case in.SigningAlgorithm == types.SigningAlgorithmSpecEcdsaSha384 && len(digest) != sha512.Size384:
			return refuse("ValidationException", c.principal)
		}
		if trial {
			return refuse("DryRunOperationException", c.principal)
		}
		sig, err := k.Private.Sign(rand.Reader, digest, nil)
		if err != nil {
			return err
		}
		out = &kms.SignOutput{KeyId: ptr(c.w.arn(k)), Signature: sig, SigningAlgorithm: in.SigningAlgorithm}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ScheduleKeyDeletion starts the waiting period of 7 to 30 days. A primary that still has a replica waits for it.
func (c *Client) ScheduleKeyDeletion(ctx context.Context, in *kms.ScheduleKeyDeletionInput, opts ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	days := int32(30)
	if in.PendingWindowInDays != nil {
		days = *in.PendingWindowInDays
	}
	var out *kms.ScheduleKeyDeletionOutput
	err := c.on("ScheduleKeyDeletion", in.KeyId, map[string]string{"kms:ScheduleKeyDeletionPendingWindowInDays": strconv.Itoa(int(days))}, func(k *Key) error {
		if err := inState(k, types.KeyStateEnabled, types.KeyStateDisabled, types.KeyStateCreating, types.KeyStatePendingImport); err != nil {
			return err
		}
		if days < 7 || days > 30 {
			return refuse("ValidationException", c.principal)
		}
		k.State, k.DeletionDays = types.KeyStatePendingDeletion, int(days)
		if c := c.metadata(k).MultiRegionConfiguration; c != nil && k.Kind == types.MultiRegionKeyTypePrimary && len(c.ReplicaKeys) > 0 {
			k.State = types.KeyStatePendingReplicaDeletion
		}
		out = &kms.ScheduleKeyDeletionOutput{KeyId: ptr(c.w.arn(k)), KeyState: k.State, PendingWindowInDays: ptr(days)}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListKeys lists the keys of the Region, whatever their policies say. An identity policy allows it.
func (c *Client) ListKeys(ctx context.Context, in *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	c.w.calls = append(c.w.calls, Call{Region: c.region, Principal: c.principal, Action: "ListKeys"})
	entry := len(c.w.calls) - 1
	var out *kms.ListKeysOutput
	err := c.wrap("ListKeys", c.principal, func() error {
		if !c.w.identityAllows(c.principal, "kms:ListKeys") {
			c.w.calls[entry].Denied = true
			return refuse("AccessDeniedException", c.principal)
		}
		var arns []string
		for _, arn := range slices.Sorted(maps.Keys(c.w.keys)) {
			if c.w.keys[arn].Region == c.region {
				arns = append(arns, arn)
			}
		}
		from, to, next := c.w.page(len(arns), in.Marker)
		out = &kms.ListKeysOutput{NextMarker: next, Truncated: next != nil}
		for _, arn := range arns[from:to] {
			out.Keys = append(out.Keys, types.KeyListEntry{KeyArn: ptr(arn), KeyId: ptr(c.w.keys[arn].ID)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetCallerIdentity says whose session it is. It needs no permission.
func (c *Client) GetCallerIdentity(ctx context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	c.w.calls = append(c.w.calls, Call{Region: c.region, Principal: c.principal, Action: "GetCallerIdentity"})
	err := c.wrap("GetCallerIdentity", c.principal, func() error {
		if c.w.expired[c.principal] {
			return refuse("ExpiredToken", c.principal)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &sts.GetCallerIdentityOutput{Account: ptr(accountOf(c.principal)), Arn: ptr(session(c.principal)), UserId: ptr("AROAEXAMPLE:test-session")}, nil
}

// errNotHere answers the calls of awskms.API that no root key has a use for. That interface asks for them.
var errNotHere = errors.New("kmstest: the made-up service has no such call")

// CreateAlias is not here.
func (c *Client) CreateAlias(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	return nil, errNotHere
}

// DeriveSharedSecret is not here.
func (c *Client) DeriveSharedSecret(context.Context, *kms.DeriveSharedSecretInput, ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	return nil, errNotHere
}

// Encrypt is not here.
func (c *Client) Encrypt(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return nil, errNotHere
}

// Decrypt is not here.
func (c *Client) Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return nil, errNotHere
}

// GenerateDataKey is not here.
func (c *Client) GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	return nil, errNotHere
}

// GenerateDataKeyPairWithoutPlaintext is not here.
func (c *Client) GenerateDataKeyPairWithoutPlaintext(context.Context, *kms.GenerateDataKeyPairWithoutPlaintextInput, ...func(*kms.Options)) (*kms.GenerateDataKeyPairWithoutPlaintextOutput, error) {
	return nil, errNotHere
}
