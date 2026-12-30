package cloudkms

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// realRunOf is a run against the made-up service, with a fifth role that no key policy names.
func realRunOf(w *kmstest.World) RealRun {
	s := testSettings()
	reader := roleARN(testAccount, "root-reader")
	reads := []string{"kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetPublicKey", "kms:ListResourceTags", "kms:ListKeys"}
	w.Principal(reader, reads...)
	w.Principal(s.AdminRole, append(slices.Clone(reads), "kms:CreateKey", "kms:TagResource")...)
	of := func(principal string) RealRunRole {
		return RealRunRole{Key: w.Client(testRegion, principal), Replica: w.Client(testReplica, principal), Identity: w.Client(testRegion, principal)}
	}
	return RealRun{Settings: s, ReaderRole: reader, Admin: of(s.AdminRole), Ceremony: of(s.CeremonyRole), Reader: of(reader),
		BreakGlass: of(s.BreakGlassRole), Deletion: of(s.DeletionRole), Pause: (&clock{}).pause}
}

func TestARealRunNeedsASessionOfEachRole(t *testing.T) {
	w := newWorld()
	r := realRunOf(w)
	if err := r.Sessions(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*RealRun){
		"the reader": func(r *RealRun) { r.Reader = r.Ceremony },
		"the admin":  func(r *RealRun) { r.Admin = r.Deletion },
	} {
		wrong := r
		change(&wrong)
		err := wrong.Sessions(t.Context())
		if err == nil {
			t.Errorf("%s has the session of another role, and that was not refused", name)
		}
		quiet(t, err)
	}
	if n := len(slices.DeleteFunc(w.Calls(), func(c kmstest.Call) bool { return c.Action == "GetCallerIdentity" })); n != 0 {
		t.Errorf("%d calls about keys", n)
	}
}

// A key and its replica are one. A key without the tag is not a test key, and one that hides its tags is counted.
func TestTheTestKeysOfAnAccountAreListed(t *testing.T) {
	w := newWorld()
	r := realRunOf(w)
	w.PageSize = 1
	primary, replica := addTestKey(t, w)
	w.Add(kmstest.Key{Region: testRegion, Policy: mustOpenPolicy(t)})
	hidden := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + ci + `"},"Action":"kms:*","Resource":"*"}]}`
	w.Add(kmstest.Key{Region: testRegion, Policy: hidden, Tags: map[string]string{TagTest: testValue}})

	keys, unread, err := r.TestKeys(t.Context())
	if err != nil || unread != 1 || len(keys) != 1 || keys[0].Waits || !slices.Equal(keys[0].ARNs, []string{primary, replica}) {
		t.Fatalf("keys %+v, %d unread, %v", keys, unread, err)
	}
	w.Change(replica, func(k *kmstest.Key) { k.State = types.KeyStatePendingDeletion })
	if keys, _, err = r.TestKeys(t.Context()); err != nil || keys[0].Waits {
		t.Errorf("the primary stands, and the key is said to wait: %+v, %v", keys, err)
	}
	if _, err := r.End(t.Context(), primary); err != nil {
		t.Fatal(err)
	}
	if keys, _, err = r.TestKeys(t.Context()); err != nil || !keys[0].Waits {
		t.Errorf("both wait, and the key is said to stand: %+v, %v", keys, err)
	}
	w.Fail(kmstest.Fault{Action: "ListKeys", Code: "AccessDeniedException"})
	if _, _, err := r.TestKeys(t.Context()); err == nil {
		t.Error("a list that was denied is no error")
	}
}

// lenient is a service that lets every signature through.
type lenient struct{ RealRunAPI }

func (lenient) Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error) {
	return &kms.SignOutput{}, nil
}

func TestAnAttemptThatIsLetThroughIsNotGood(t *testing.T) {
	w := newWorld()
	r := realRunOf(w)
	arn, _ := addTestKey(t, w)
	wrong := func(r RealRun) (bad []string) {
		all, err := r.Attempts(t.Context(), arn)
		if err != nil || len(all) != 13 {
			t.Fatalf("%d attempts, %v", len(all), err)
		}
		for _, a := range all {
			if !a.Good() {
				bad = append(bad, a.What+": "+a.Answer)
			}
		}
		return bad
	}
	if bad := wrong(r); len(bad) != 0 {
		t.Errorf("wrong answers: %q", bad)
	}

	open := r
	open.Reader.Key = lenient{r.Reader.Key}
	if bad := wrong(open); !slices.Equal(bad, []string{"the reader role signs: done"}) {
		t.Errorf("the reader role signed, and the wrong answers are %q", bad)
	}

	w.Deny(testSettings().CeremonyRole, "kms:Sign")
	if bad := wrong(r); len(bad) != 1 || !strings.HasPrefix(bad[0], "the ceremony role signs a SHA-384 digest: denied") {
		t.Errorf("the ceremony role may not sign, and the wrong answers are %q", bad)
	}

	// no answer is not a refusal
	w.Fail(kmstest.Fault{Action: "Sign", Skip: 2, Times: 1})
	if _, err := r.Attempts(t.Context(), arn); err == nil {
		t.Error("a connection that broke counts as a refusal")
	}
}

// The texts are those of the IAM User Guide with made-up names. No name of the text is shown.
func TestAnAttemptSaysWhichPolicyRefused(t *testing.T) {
	const start = "User: arn:aws:sts::1:assumed-role/root-ceremony/x is not authorized to perform: kms:Sign on resource: arn:aws:kms:x "
	for text, want := range map[string]string{
		"with an explicit deny in a resource-based policy":                "by a denial of the key policy",
		"because no resource-based policy allows the kms:Sign action":     "because the key policy does not allow it",
		"with an explicit deny in an identity-based policy":               "by a denial of the role's own policy, so this shows nothing",
		"because no identity-based policy allows the kms:Sign action":     "because neither the role's own policy nor the key policy allows it",
		"with an explicit deny in a service control policy":               "by a policy of the organisation, so this shows nothing",
		"with an explicit deny in a resource control policy":              "by a policy of the organisation, so this shows nothing",
		"because no permissions boundary allows the kms:Sign action":      "by the boundary of the role, so this shows nothing",
		"because no session policy allows the kms:Sign action":            "by the policy of the session, so this shows nothing",
		"for a reason that this version of the program has no words for.": "and the service did not say by which policy",
	} {
		a, err := try(t.Context(), "x", true, func(context.Context) error {
			return &smithy.GenericAPIError{Code: "AccessDeniedException", Message: start + text, Fault: smithy.FaultClient}
		})
		if err != nil || !a.Good() || !strings.HasPrefix(a.Answer, "denied, "+want) {
			t.Errorf("%s: %+v, %v", text, a, err)
		}
		quiet(t, errors.New(a.Answer))
	}
}

func TestASigningKeyOfARunIsATestKeyWithTheFinalPolicy(t *testing.T) {
	w := newWorld()
	r := realRunOf(w)
	var noted []string
	arn, pub, err := r.MakeSigningKey(t.Context(), "acme-signing", func(arn string) error { noted = append(noted, arn); return nil })
	if err != nil {
		t.Fatal(err)
	}
	k, _ := w.Get(arn)
	if k.Kind != "" || k.Tags[TagTest] != testValue || k.Policy != mustPolicy(t, r.Settings) || !slices.Equal(noted, []string{arn}) {
		t.Errorf("the key is %+v, noted %v", k, noted)
	}
	key, err := r.OpenSigningKey(t.Context(), arn)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if !pub.Equal(key.Public()) {
		t.Error("another key was opened")
	}
	if ended, err := r.End(t.Context(), arn); err != nil || len(ended) != 1 {
		t.Errorf("the end of the key: %v, %v", ended, err)
	}

	for name, c := range map[string]struct {
		fault   kmstest.Fault
		left    int
		unknown bool
	}{
		"the answer is lost": {kmstest.Fault{Action: "CreateKey", After: true, Times: 1}, 0, true},
		"it is refused":      {kmstest.Fault{Action: "CreateKey", Code: "LimitExceededException", Times: 1}, 0, false},
		"it cannot be read":  {kmstest.Fault{Action: "GetPublicKey", Code: "KMSInternalException", Times: 1}, 1, false},
	} {
		w.Fail(c.fault)
		_, _, err := r.MakeSigningKey(t.Context(), "acme-signing", func(string) error { return nil })
		var b *BirthError
		if !errors.As(err, &b) || len(b.Left) != c.left || b.Unknown != c.unknown {
			t.Errorf("%s: %+v", name, err)
		}
	}
}
