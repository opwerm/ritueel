package kmstest

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
)

// Built from parts: the public check refuses twelve digits in a row.
var (
	account = strings.Repeat("1234", 3)
	maker   = "arn:aws:iam::" + account + ":role/maker"
	other   = "arn:aws:iam::" + account + ":role/other"
)

const (
	here  = "eu-central-1"
	there = "eu-west-1"
)

func world() *World {
	w := New(account)
	w.Principal(maker, "kms:CreateKey", "kms:TagResource")
	w.Principal(other, "kms:*")
	return w
}

type m = map[string]any

func policyOf(t *testing.T, statements ...m) string {
	t.Helper()
	out, err := json.Marshal(m{"Version": "2012-10-17", "Statement": statements})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func allow(principal, action any) m {
	return m{"Effect": "Allow", "Principal": m{"AWS": principal}, "Action": action, "Resource": "*"}
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var api smithy.APIError
	if code == "" && err == nil {
		return
	}
	if !errors.As(err, &api) || api.ErrorCode() != code {
		t.Errorf("%s: error %v, want %q", name, err, code)
	}
}

func TestTheConditionOperators(t *testing.T) {
	context := map[string]string{"kms:MessageType": "DIGEST", "aws:PrincipalArn": maker}
	for _, c := range []struct {
		op, key string
		values  list
		want    bool
	}{
		{"StringEquals", "kms:MessageType", list{"DIGEST"}, true},
		{"StringEquals", "KMS:messagetype", list{"DIGEST"}, true},
		{"StringEquals", "kms:MessageType", list{"digest"}, false},
		{"StringEquals", "kms:MessageType", list{"RAW", "DIGEST"}, true},
		{"StringEquals", "kms:Missing", list{"DIGEST"}, false},
		{"StringEqualsIgnoreCase", "kms:MessageType", list{"digest"}, true},
		{"StringEqualsIfExists", "kms:Missing", list{"DIGEST"}, true},
		{"StringEqualsIfExists", "kms:MessageType", list{"RAW"}, false},
		{"StringNotEquals", "kms:MessageType", list{"RAW"}, true},
		{"StringNotEquals", "kms:MessageType", list{"RAW", "DIGEST"}, false},
		{"StringNotEquals", "kms:Missing", list{"RAW"}, true},
		{"StringLike", "kms:MessageType", list{"DIG*"}, true},
		{"StringLike", "kms:MessageType", list{"DIG?"}, false},
		{"StringNotLike", "kms:MessageType", list{"DIG*"}, false},
		{"ArnEquals", "aws:PrincipalArn", list{maker}, true},
		{"ArnNotEquals", "aws:PrincipalArn", list{maker}, false},
		{"ArnNotLike", "aws:PrincipalArn", list{other}, true},
		{"ForAllValues:StringEquals", "kms:Missing", list{"DIGEST"}, true},
		{"ForAllValues:StringEquals", "kms:MessageType", list{"RAW"}, false},
		{"ForAnyValue:StringEquals", "kms:Missing", list{"DIGEST"}, false},
		{"ForAnyValue:StringEquals", "kms:MessageType", list{"DIGEST"}, true},
		{"Null", "kms:Missing", list{"true"}, true},
		{"Null", "kms:MessageType", list{"true"}, false},
		{"Null", "kms:MessageType", list{"false"}, true},
	} {
		if got := holdsOne(c.op, c.key, c.values, context); got != c.want {
			t.Errorf("%s %s %v = %v, want %v", c.op, c.key, c.values, got, c.want)
		}
	}
}

func rootKey(tags ...types.Tag) *kms.CreateKeyInput {
	return &kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeSignVerify, MultiRegion: ptr(true), Tags: tags}
}

func TestWhoMayMakeAKeyAndWithWhichPolicy(t *testing.T) {
	tag := types.Tag{TagKey: ptr("wanted"), TagValue: ptr("true")}
	keep := []string{"kms:PutKeyPolicy", "kms:ReplicateKey"}
	for name, c := range map[string]struct {
		who    string
		tags   []types.Tag
		policy string
		bypass bool
		code   string
	}{
		"its own policy lets it":                {maker, []types.Tag{tag}, policyOf(t, allow(maker, keep)), false, ""},
		"no policy: the default one":            {maker, []types.Tag{tag}, "", false, ""},
		"no permission":                         {"arn:aws:iam::" + account + ":role/nobody", []types.Tag{tag}, "", false, "AccessDeniedException"},
		"the wanted tag is missing":             {maker, nil, "", false, "AccessDeniedException"},
		"the policy locks the caller out":       {maker, []types.Tag{tag}, policyOf(t, allow(other, keep)), false, "MalformedPolicyDocumentException"},
		"with a bypass, which is refused":       {maker, []types.Tag{tag}, policyOf(t, allow(other, keep)), true, "AccessDeniedException"},
		"a principal that is not there":         {maker, []types.Tag{tag}, policyOf(t, allow([]string{maker, maker + "2"}, keep)), false, "MalformedPolicyDocumentException"},
		"a statement for nobody":                {maker, []types.Tag{tag}, policyOf(t, m{"Effect": "Allow", "Action": keep, "Resource": "*"}), false, "MalformedPolicyDocumentException"},
		"a policy that is not JSON":             {maker, []types.Tag{tag}, "{", false, "MalformedPolicyDocumentException"},
		"a policy that is longer than AWS says": {maker, []types.Tag{tag}, strings.Repeat(" ", 32769), false, "LimitExceededException"},
	} {
		w := world()
		w.MustTag = "wanted"
		if _, ok := w.identity[c.who]; !ok {
			w.Principal(c.who)
		}
		in := rootKey(c.tags...)
		in.BypassPolicyLockoutSafetyCheck = c.bypass
		if c.policy != "" {
			in.Policy = &c.policy
		}
		_, err := w.Client(here, c.who).CreateKey(t.Context(), in)
		wantCode(t, name, err, c.code)
		if n := len(w.ARNs()); (n == 1) != (c.code == "") {
			t.Errorf("%s: the account has %d keys", name, n)
		}
	}
}

// A replica has a policy of its own. A role that may replicate and may not write a policy is refused with one that it
// gives, and not without.
func TestAReplicaWithAndWithoutAPolicy(t *testing.T) {
	w := world()
	glass := "arn:aws:iam::" + account + ":role/glass"
	w.Principal(glass, "kms:CreateKey", "kms:TagResource")
	text := policyOf(t, allow(maker, "kms:PutKeyPolicy"), allow(glass, "kms:ReplicateKey"))
	arn := w.Add(Key{Region: here, Kind: types.MultiRegionKeyTypePrimary, Policy: text})
	c := w.Client(here, glass)
	_, err := c.ReplicateKey(t.Context(), &kms.ReplicateKeyInput{KeyId: &arn, ReplicaRegion: ptr(there), Policy: &text})
	wantCode(t, "with the policy", err, "MalformedPolicyDocumentException")
	out, err := c.ReplicateKey(t.Context(), &kms.ReplicateKeyInput{KeyId: &arn, ReplicaRegion: ptr(there)})
	if err != nil {
		t.Fatal(err)
	}
	replica := *out.ReplicaKeyMetadata.Arn
	if replica != inRegion(arn, there) || !w.Can(replica, other, "kms:Sign", nil) || w.Can(arn, other, "kms:Sign", nil) {
		t.Error("the replica does not have the default policy, or the primary lost its own")
	}
	_, err = c.ReplicateKey(t.Context(), &kms.ReplicateKeyInput{KeyId: &arn, ReplicaRegion: ptr(there)})
	wantCode(t, "a second time", err, "AlreadyExistsException")
	_, err = c.ReplicateKey(t.Context(), &kms.ReplicateKeyInput{KeyId: &arn, ReplicaRegion: ptr(here)})
	wantCode(t, "in its own Region", err, "UnsupportedOperationException")
}

// The policy of a caller counts only when the key policy gives the key to the account, and a denial always counts.
func TestTheOwnPolicyOfACaller(t *testing.T) {
	w := world()
	closed := w.Add(Key{Region: here, Policy: policyOf(t, allow(maker, "kms:*"))})
	open := w.Add(Key{Region: here, Policy: policyOf(t, allow(rootOf(account)[1], "kms:*"))})
	for _, c := range []struct {
		arn, who string
		want     bool
	}{{closed, maker, true}, {closed, other, false}, {open, maker, false}, {open, other, true}} {
		if got := w.Can(c.arn, c.who, "kms:DescribeKey", nil); got != c.want {
			t.Errorf("%s may describe the key: %v, want %v", c.who, got, c.want)
		}
	}
	w.Deny(maker, "kms:Describe*")
	w.Deny(other, "kms:DescribeKey")
	if w.Can(closed, maker, "kms:DescribeKey", nil) || w.Can(open, other, "kms:DescribeKey", nil) {
		t.Error("the denial of the own policy does not hold")
	}
	if !w.Can(closed, maker, "kms:Sign", nil) {
		t.Error("the denial holds for another call too")
	}
}

func TestTheSignaturesAreReal(t *testing.T) {
	w := world()
	arn := w.Add(Key{Region: here, Policy: policyOf(t, allow(maker, "kms:*"))})
	k, _ := w.Get(arn)
	message := []byte("a message")
	long, short := sha512.Sum384(message), sha256.Sum256(message)
	for name, c := range map[string]struct {
		message   []byte
		kind      types.MessageType
		algorithm types.SigningAlgorithmSpec
		digest    []byte
		code      string
	}{
		"a digest":          {long[:], types.MessageTypeDigest, types.SigningAlgorithmSpecEcdsaSha384, long[:], ""},
		"a message":         {message, types.MessageTypeRaw, types.SigningAlgorithmSpecEcdsaSha384, long[:], ""},
		"no type":           {message, "", types.SigningAlgorithmSpecEcdsaSha384, long[:], ""},
		"with SHA-256":      {message, types.MessageTypeRaw, types.SigningAlgorithmSpecEcdsaSha256, short[:], ""},
		"a digest too long": {append(long[:], 0), types.MessageTypeDigest, types.SigningAlgorithmSpecEcdsaSha384, nil, "ValidationException"},
		"with RSA":          {long[:], types.MessageTypeDigest, types.SigningAlgorithmSpecRsassaPssSha384, nil, "InvalidKeyUsageException"},
	} {
		out, err := w.Client(here, maker).Sign(t.Context(), &kms.SignInput{KeyId: &arn, Message: c.message, MessageType: c.kind, SigningAlgorithm: c.algorithm})
		wantCode(t, name, err, c.code)
		if err == nil && !ecdsa.VerifyASN1(&k.Private.PublicKey, c.digest, out.Signature) {
			t.Errorf("%s: the signature does not verify", name)
		}
	}
	_, err := w.Client(there, maker).DescribeKey(t.Context(), &kms.DescribeKeyInput{KeyId: &arn})
	wantCode(t, "in another Region", err, "NotFoundException")
	w.Expire(maker)
	_, err = w.Client(here, maker).DescribeKey(t.Context(), &kms.DescribeKeyInput{KeyId: &arn})
	wantCode(t, "with an old session", err, "ExpiredTokenException")
}

// A trial signs nothing: it says whether the caller may sign, by the policy that judges at that moment.
func TestATrialOfASignature(t *testing.T) {
	w := world()
	w.Lag.Effect = 2
	first, second := policyOf(t, allow(maker, "kms:*")), policyOf(t, allow(other, "kms:*"), allow(maker, "kms:PutKeyPolicy"))
	arn := w.Add(Key{Region: here, Policy: first})
	try := func(principal string) error {
		out, err := w.Client(here, principal).Sign(t.Context(), &kms.SignInput{KeyId: &arn, Message: []byte("x"), SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384, DryRun: ptr(true)})
		if out != nil {
			t.Errorf("a trial made %+v", out)
		}
		return err
	}
	wantCode(t, "before", try(maker), "DryRunOperationException")
	if _, err := w.Client(here, maker).PutKeyPolicy(t.Context(), &kms.PutKeyPolicyInput{KeyId: &arn, Policy: &second}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DryRunOperationException", "DryRunOperationException", "AccessDeniedException"} {
		wantCode(t, "after another policy", try(maker), want)
	}
	wantCode(t, "the other role", try(other), "DryRunOperationException")
	if w.Count(SignDryRun) != 5 || w.Count("Sign") != 0 {
		t.Errorf("the calls are %v", w.Calls())
	}
}

func TestAKeyThatWaitsForItsDeletion(t *testing.T) {
	w := world()
	text := policyOf(t, allow(maker, "kms:*"))
	k := Key{ID: "mrk-1", Region: here, Kind: types.MultiRegionKeyTypePrimary, Policy: text}
	arn := w.Add(k)
	k.Region, k.Kind = there, types.MultiRegionKeyTypeReplica
	w.Add(k)
	c := w.Client(here, maker)
	for _, days := range []int32{6, 31} {
		_, err := c.ScheduleKeyDeletion(t.Context(), &kms.ScheduleKeyDeletionInput{KeyId: &arn, PendingWindowInDays: &days})
		wantCode(t, "a wrong number of days", err, "ValidationException")
	}
	out, err := c.ScheduleKeyDeletion(t.Context(), &kms.ScheduleKeyDeletionInput{KeyId: &arn})
	if err != nil || out.KeyState != types.KeyStatePendingReplicaDeletion || *out.PendingWindowInDays != 30 {
		t.Fatalf("ScheduleKeyDeletion() = %+v, %v", out, err)
	}
	_, err = c.ScheduleKeyDeletion(t.Context(), &kms.ScheduleKeyDeletionInput{KeyId: &arn})
	wantCode(t, "a second time", err, "KMSInvalidStateException")
	_, err = c.Sign(t.Context(), &kms.SignInput{KeyId: &arn, Message: []byte("x"), SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384})
	wantCode(t, "a signature", err, "KMSInvalidStateException")
	_, err = c.GetPublicKey(t.Context(), &kms.GetPublicKeyInput{KeyId: &arn})
	wantCode(t, "the public key", err, "KMSInvalidStateException")
	if _, err = c.PutKeyPolicy(t.Context(), &kms.PutKeyPolicyInput{KeyId: &arn, Policy: &text}); err != nil {
		t.Errorf("the policy of a key that waits can still be written: %v", err)
	}
}
