package cloudkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/keystore/port"
)

var allChecks = []string{"1", "2", "3", "3a", "3b", "4", "5", "6", "7", "8"}

func TestARightKeyPassesEveryCheck(t *testing.T) {
	for _, page := range []int{0, 1} {
		w := newWorld()
		w.PageSize = page
		want := addRoot(t, w)
		rep, err := reader(w).Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		if err := rep.Err(); err != nil || rep.Changed() {
			t.Errorf("Err() = %v, Changed() = %v", err, rep.Changed())
		}
		if got := checksOf(rep); !slices.Equal(got, allChecks) {
			t.Errorf("the checks %v, want %v", got, allChecks)
		}
		policy := mustPolicy(t, testSettings())
		if rep.Policy != policy || rep.ReplicaPolicy != policy || rep.PolicySHA256 != digest(policy) || len(rep.PolicySHA256) != 64 ||
			rep.ReplicaARN != testKeyARN(testReplica) || !maps.Equal(rep.Tags, testTags().values()) {
			t.Errorf("the report does not say what was read: %+v", rep)
		}
		for _, c := range w.Calls() {
			if c.Denied || !slices.Contains([]string{"DescribeKey", "GetPublicKey", "GetKeyPolicy", "ListResourceTags", "ListGrants"}, c.Action) {
				t.Errorf("the checks made the call %+v", c)
			}
		}
	}
}

// Each thing that can be wrong with the key, one at a time: the check that sees it, its code, and nothing else.
func TestEachCheckRefusesWithItsOwnCode(t *testing.T) {
	type key = kmstest.Key
	primary, replica := testKeyARN(testRegion), testKeyARN(testReplica)
	on := func(arn string, change func(*key)) func(*kmstest.World, *Want) {
		return func(w *kmstest.World, _ *Want) { w.Change(arn, change) }
	}
	p256 := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	type codes = map[string][]Code
	for name, c := range map[string]struct {
		change func(*kmstest.World, *Want)
		want   codes
	}{
		"disabled": {on(primary, func(k *key) { k.State = types.KeyStateDisabled }), codes{"1": {CodeState}}},
		"it waits for its deletion": {
			on(primary, func(k *key) { k.State = types.KeyStatePendingDeletion }), codes{"1": {CodeState}},
		},
		"another spec": {
			on(primary, func(k *key) { k.Spec, k.Private = types.KeySpecEccNistP256, p256() }), codes{"2": {CodeKeySpec}},
		},
		"another key than the description says": {on(primary, func(k *key) { k.Private = p256() }), codes{"2": {CodeKeySpec}}},
		"for key agreement":                     {on(primary, func(k *key) { k.Usage = types.KeyUsageTypeKeyAgreement }), codes{"2": {CodeKeySpec}}},
		"made outside and imported":             {on(primary, func(k *key) { k.Origin = types.OriginTypeExternal }), codes{"2": {CodeKeySpec}}},
		"in a custom key store":                 {on(primary, func(k *key) { k.Origin = types.OriginTypeAwsCloudhsm }), codes{"2": {CodeKeySpec}}},
		"a key of one Region":                   {on(primary, func(k *key) { k.Kind = "" }), codes{"2": {CodeKeySpec}, "6": {CodeReplica}}},
		"another key in the bundle":             {func(_ *kmstest.World, w *Want) { w.PublicKey = &kmstest.NewPrivate().PublicKey }, codes{"2": {CodeKeyMismatch}, "6": {CodeReplica}}},
		"shared with another account":           {on(primary, func(k *key) { k.Shared = k.Policy }), codes{"3a": {CodeExtraSigner}}},
		"a grant":                               {on(primary, func(k *key) { k.Grants = []string{ci} }), codes{"5": {CodeGrants}}},
		"a grant that is on a second page": {func(w *kmstest.World, _ *Want) {
			w.PageSize = 1
			w.Change(primary, func(k *key) { k.Grants = []string{ci} })
		}, codes{"5": {CodeGrants}}},
		"the service answers for another key": {
			on(primary, func(k *key) { k.ID = "mrk-" + strings.Repeat("cd", 16) }),
			codes{"1": {CodeAccount}, "2": {CodeKeyMismatch}, "6": {CodeReplica}},
		},
		"no replica":                    {func(w *kmstest.World, _ *Want) { w.Remove(replica) }, codes{"6": {CodeReplica}}},
		"a holder's tag is missing":     {func(_ *kmstest.World, w *Want) { w.Tags.Extra = map[string]string{"team": "acme"} }, codes{"7": {CodeTags}}},
		"the replica is disabled":       {on(replica, func(k *key) { k.State = types.KeyStateDisabled }), codes{"6": {CodeReplica}}},
		"the replica is another key":    {on(replica, func(k *key) { k.Private = kmstest.NewPrivate() }), codes{"6": {CodeReplica}}},
		"the replica has a grant":       {on(replica, func(k *key) { k.Grants = []string{ci} }), codes{"6": {CodeReplica}}},
		"the replica is shared":         {on(replica, func(k *key) { k.Shared = k.Policy }), codes{"6": {CodeReplica}}},
		"the replica is a primary too":  {on(replica, func(k *key) { k.Kind = types.MultiRegionKeyTypePrimary }), codes{"6": {CodeReplica}}},
		"a replica in one more Region":  {func(w *kmstest.World, _ *Want) { copyTo(w, primary, "us-east-1") }, codes{"6": {CodeReplica}}},
		"a tag is missing":              {on(primary, func(k *key) { delete(k.Tags, TagRoot) }), codes{"7": {CodeTags}}},
		"a tag has another value":       {on(primary, func(k *key) { k.Tags[TagPurpose] = port.PurposeSSHBreakGlass }), codes{"7": {CodeTags}}},
		"a time that nobody asked for":  {on(primary, func(k *key) { k.Tags[TagOpenPGPCreated] = "2026-12-30T00:00:00Z" }), codes{"7": {CodeTags}}},
		"a test key in a real ceremony": {on(primary, func(k *key) { k.Tags[TagTest] = "true" }), codes{"7": {CodeTags}}},
		"a real key in a test":          {func(_ *kmstest.World, w *Want) { w.Tags.Test = true }, codes{"7": {CodeTags}}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			want := addRoot(t, w)
			c.change(w, &want)
			rep, err := reader(w).Check(t.Context(), want)
			if err != nil {
				t.Fatal(err)
			}
			if got := refusing(rep); !reflect.DeepEqual(got, c.want) {
				t.Errorf("refused %v, want %v", got, c.want)
			}
			if got := checksOf(rep); !slices.Equal(got, allChecks) {
				t.Errorf("the checks %v, want all", got)
			}
			var r *Refusal
			if err := rep.Err(); !errors.As(err, &r) {
				t.Errorf("Err() = %v, want a refusal", err)
			} else {
				quiet(t, err)
			}
		})
	}
}

// copyTo makes a replica of the key in one more Region.
func copyTo(w *kmstest.World, arn, region string) {
	k, _ := w.Get(arn)
	k.Region, k.Kind = region, types.MultiRegionKeyTypeReplica
	w.Add(k)
}

// told is a client that gives a policy of the test in place of the key's own. The service would not take some of the
// vectors.
type told struct {
	ReadAPI
	policy string
}

func (c told) GetKeyPolicy(ctx context.Context, in *kms.GetKeyPolicyInput, opts ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	out, err := c.ReadAPI.GetKeyPolicy(ctx, in, opts...)
	if err == nil && *in.PolicyName == policyDefault {
		out.Policy = &c.policy
	}
	return out, err
}

// A wrong policy is refused on the key with the codes of its vector, and on the replica by check 6.
func TestAWrongPolicyIsRefusedOnTheKeyAndOnTheReplica(t *testing.T) {
	for _, v := range vectors(t) {
		w := newWorld()
		want := addRoot(t, w)
		r := reader(w)
		r.Key = told{r.Key, v.policy}
		rep, err := r.Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		var got []Code
		for _, check := range []string{"3", "3a", "3b", "4"} {
			got = append(got, refusing(rep)[check]...)
		}
		if !slices.Equal(got, v.all) || refusing(rep)["6"] != nil {
			t.Errorf("%s: on the key: %v, want %v", v.name, refusing(rep), v.all)
		}

		w = newWorld()
		want = addRoot(t, w)
		r = reader(w)
		r.Replica = told{r.Replica, v.policy}
		if rep, err = r.Check(t.Context(), want); err != nil {
			t.Fatal(err)
		}
		if got := refusing(rep); !reflect.DeepEqual(got, map[string][]Code{"6": {CodeReplica}}) {
			t.Errorf("%s: on the replica: %v, want check 6 alone", v.name, got)
		}
	}
}

func TestAKeyOfAnotherAccountOrRegionIsNotEvenAsked(t *testing.T) {
	for name, arn := range map[string]string{
		"another account":   strings.Replace(testKeyARN(testRegion), testAccount, otherAccount, 1),
		"another Region":    testKeyARN(testReplica),
		"a third Region":    testKeyARN("us-east-1"),
		"an alias":          "arn:aws:kms:" + testRegion + ":" + testAccount + ":alias/root",
		"only the id":       "mrk-" + strings.Repeat("ab", 16),
		"nothing":           "",
		"another partition": strings.Replace(testKeyARN(testRegion), "arn:aws:", "arn:aws-cn:", 1),
	} {
		w := newWorld()
		want := addRoot(t, w)
		want.KeyARN = arn
		rep, err := reader(w).Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		wantRefusal(t, rep.Err(), "1", CodeAccount)
		if n := len(w.Calls()); n != 0 {
			t.Errorf("%s: %d calls were made", name, n)
		}
		for _, check := range allChecks[1:] {
			if outcome(rep, check) != NotRun {
				t.Errorf("%s: check %s is %s, want not-run", name, check, outcome(rep, check))
			}
		}
		if _, err := reader(w).PublicKey(t.Context(), arn); err == nil {
			t.Errorf("%s: a public key was read", name)
		}
	}
}

// A call that fails leaves its checks "not run", which is not a pass.
func TestACallThatFailsLeavesItsChecksNotRun(t *testing.T) {
	for action, checks := range map[string][]string{
		"DescribeKey": {"1", "2", "6"}, "GetPublicKey": {"2"}, "GetKeyPolicy": {"3", "3a", "3b", "4", "8"}, "ListGrants": {"5"}, "ListResourceTags": {"7"},
	} {
		for _, code := range []string{"AccessDeniedException", "ThrottlingException", ""} {
			w := newWorld()
			want := addRoot(t, w)
			w.Fail(kmstest.Fault{Action: action, Region: testRegion, Code: code})
			rep, err := reader(w).Check(t.Context(), want)
			if err != nil {
				t.Fatal(err)
			}
			for _, check := range allChecks {
				expect := Passed
				if slices.Contains(checks, check) {
					expect = NotRun
					if code == "AccessDeniedException" {
						expect = Denied
					}
				}
				if got := outcome(rep, check); got != expect {
					t.Errorf("%s fails with %q: check %s is %s, want %s", action, code, check, got, expect)
				}
			}
			var n *NotRunError
			var call *CallError
			if err := rep.Err(); !errors.As(err, &n) || n.Check != checks[0] || !errors.As(err, &call) || call.Call != action || call.Code != code {
				t.Errorf("%s fails with %q: Err() = %v", action, code, err)
			} else {
				quiet(t, err)
			}
		}
		if action == "ListResourceTags" {
			continue // the tags of the replica are read at its birth, not by the checks: the page has check 7 for the key
		}
		w := newWorld()
		want := addRoot(t, w)
		w.Fail(kmstest.Fault{Action: action, Region: testReplica, Code: "AccessDeniedException"})
		rep, err := reader(w).Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		if outcome(rep, "6") != Denied || rep.Err() == nil {
			t.Errorf("%s fails on the replica: check 6 is %s", action, outcome(rep, "6"))
		}
	}
}

// The final policy names no reader. A role whose own policy allows every read is told that it was denied, and not that
// there is no such key.
func TestAReaderThatThePolicyShutsOutIsToldSo(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	role := roleARN(testAccount, "reader")
	w.Principal(role, "kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:ListGrants")
	r := Reader{Settings: testSettings(), Key: w.Client(testRegion, role), Replica: w.Client(testReplica, role)}
	rep, err := r.Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range allChecks {
		if got := outcome(rep, check); got != Denied {
			t.Errorf("check %s is %s, want %s", check, got, Denied)
		}
	}
	if err := rep.Err(); !errors.Is(err, ErrDenied) || hasCode(err, codeNotFound) || !strings.Contains(err.Error(), "access denied") {
		t.Errorf("Err() = %v", err)
	} else {
		quiet(t, err)
	}

	// Under the policy of the end of a test key, the same role reads again.
	open, err := testSettings().openPolicy()
	if err != nil {
		t.Fatal(err)
	}
	setPolicy(w, testKeyARN(testRegion), open)
	if _, err := r.PublicKey(t.Context(), want.KeyARN); err != nil {
		t.Errorf("under the open policy: %v", err)
	}

	// A key that is gone is another error.
	w.Remove(testKeyARN(testRegion))
	if _, err := r.PublicKey(t.Context(), want.KeyARN); !hasCode(err, codeNotFound) || errors.Is(err, ErrDenied) {
		t.Errorf("a key that is gone: %v", err)
	}
}

// A refusal is told before a check that did not run: it is the surer of the two.
func TestARefusalComesBeforeACheckThatDidNotRun(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	w.Fail(kmstest.Fault{Action: "DescribeKey", Code: ""})
	w.Change(want.KeyARN, func(k *kmstest.Key) { k.Grants = []string{ci} })
	rep, err := reader(w).Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, rep.Err(), "5", CodeGrants)
}

func TestAnAdoptedKeyKeepsItsOwnTags(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	want.Adopted = true
	w.Change(want.KeyARN, func(k *kmstest.Key) { k.Tags = map[string]string{"team": "acme"} })
	rep, err := reader(w).Check(t.Context(), want)
	if err != nil || rep.Err() != nil {
		t.Fatalf("an adopted key with no tag of ritueel: %v, %v", err, rep.Err())
	}
	w.Change(want.KeyARN, func(k *kmstest.Key) { k.Tags[TagRoot] = "another-root" })
	if rep, err = reader(w).Check(t.Context(), want); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, rep.Err(), "7", CodeTags)

	key, err := reader(w).PublicKey(t.Context(), want.KeyARN)
	if err != nil || !key.Equal(want.PublicKey) {
		t.Errorf("PublicKey() = %v, %v", key, err)
	}
}

// Check 8: another policy than the recorded one is a change, and only the two digests that a person saw confirm it.
func TestAChangedPolicyWaitsForAPerson(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	right := digest(mustPolicy(t, testSettings()))
	want.PolicySHA256, want.ReplicaPolicySHA256 = right, right
	rep, err := reader(w).Check(t.Context(), want)
	if err != nil || rep.Err() != nil || rep.Changed() {
		t.Fatalf("the recorded policy: %v, %v, changed %v", err, rep.Err(), rep.Changed())
	}
	other := edit(t, func(d map[string]any, _ map[string]map[string]any) { d["Id"] = "another" })
	for _, arn := range []string{testKeyARN(testRegion), testKeyARN(testReplica)} {
		w := newWorld()
		want := addRoot(t, w)
		want.PolicySHA256, want.ReplicaPolicySHA256 = right, right
		setPolicy(w, arn, other)
		rep, err := reader(w).Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Err() != nil || !rep.Changed() || outcome(rep, "8") != Changed {
			t.Errorf("Err() = %v, Changed() = %v", rep.Err(), rep.Changed())
		}
		for _, saw := range [][2]string{{"", ""}, {right, right}, {rep.PolicySHA256, ""}, {rep.ReplicaPolicySHA256, rep.PolicySHA256}} {
			if err := rep.Confirm(saw[0], saw[1]); !errors.Is(err, ErrPolicyChanged) || rep.confirmed {
				t.Errorf("Confirm(%.8q, %.8q) = %v", saw[0], saw[1], err)
			}
		}
		if err := rep.Confirm(rep.PolicySHA256, rep.ReplicaPolicySHA256); err != nil || !rep.confirmed {
			t.Errorf("Confirm with the digests of the report: %v", err)
		}
	}
}

func TestACheckNeedsARightQuestion(t *testing.T) {
	w := newWorld()
	good := addRoot(t, w)
	for name, change := range map[string]func(*Reader, *Want){
		"no client":         func(r *Reader, _ *Want) { r.Key = nil },
		"no replica client": func(r *Reader, _ *Want) { r.Replica = nil },
		"settings":          func(r *Reader, _ *Want) { r.Settings.DeletionRole = "" },
		"no public key":     func(_ *Reader, w *Want) { w.PublicKey = nil },
		"another curve":     func(_ *Reader, w *Want) { w.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P256()} },
		"tags":              func(_ *Reader, w *Want) { w.Tags.Purpose = "ci" },
	} {
		r, want := reader(w), good
		change(&r, &want)
		if rep, err := r.Check(t.Context(), want); err == nil || rep != nil {
			t.Errorf("%s: a report was made", name)
		}
	}
	if n := len(w.Calls()); n != 0 {
		t.Errorf("%d calls were made", n)
	}
}

func withExtra(name, value string) Tags {
	tags := testTags()
	tags.Extra = map[string]string{name: value}
	return tags
}

func TestTagsThatAKeyCannotHaveAreRefused(t *testing.T) {
	born := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		tags Tags
		ok   bool
	}{
		"x509":                      {Tags{Root: "acme-root", Purpose: port.PurposeX509Root}, true},
		"openpgp with its time":     {Tags{Root: "acme", Purpose: port.PurposeOpenPGPPrimary, OpenPGPCreated: born}, true},
		"openpgp with no time":      {Tags{Root: "acme", Purpose: port.PurposeOpenPGPPrimary}, false},
		"a part of a second":        {Tags{Root: "acme", Purpose: port.PurposeOpenPGPPrimary, OpenPGPCreated: born.Add(1)}, false},
		"a time before 1970":        {Tags{Root: "acme", Purpose: port.PurposeOpenPGPPrimary, OpenPGPCreated: time.Unix(-1, 0)}, false},
		"no label":                  {Tags{Purpose: port.PurposeX509Root}, false},
		"a label with a space":      {Tags{Root: "acme root", Purpose: port.PurposeX509Root}, false},
		"a label that is too long":  {Tags{Root: strings.Repeat("a", 129), Purpose: port.PurposeX509Root}, false},
		"a purpose that is unknown": {Tags{Root: "acme", Purpose: "x509"}, false},
		"a tag of the holder":       {withExtra("cost center", "a/b:c=1"), true},
		"an empty value":            {withExtra("team", ""), true},
		"an empty name":             {withExtra("", "x"), false},
		"a name that is too long":   {withExtra(strings.Repeat("a", 129), "x"), false},
		"a value that is too long":  {withExtra("team", strings.Repeat("a", 257)), false},
		"a name of AWS":             {withExtra("AWS:x", "x"), false},
		"a name of ritueel":         {withExtra(TagPurpose, "x"), false},
		"the test tag by hand":      {withExtra(TagTest, "true"), false},
		"a control character":       {withExtra("team", "a\nb"), false},
	} {
		if err := c.tags.check(); (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrTags)) {
			t.Errorf("%s: %v, want ok %v", name, err, c.ok)
		}
	}
	list := Tags{Root: "acme", Purpose: port.PurposeOpenPGPPrimary, OpenPGPCreated: born.In(time.FixedZone("", 3600)), Test: true}.list()
	got := map[string]string{}
	for _, tag := range list {
		got[*tag.TagKey] = *tag.TagValue
	}
	want := map[string]string{TagRoot: "acme", TagPurpose: port.PurposeOpenPGPPrimary, TagOpenPGPCreated: "2026-12-30T09:00:00Z", TagTest: "true"}
	if len(list) != 4 || !maps.Equal(got, want) {
		t.Errorf("the tags are %v, want %v", got, want)
	}
}
