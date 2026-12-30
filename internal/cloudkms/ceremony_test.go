package cloudkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/keystore"
)

func signAndVerify(t testing.TB, key keystore.Key) {
	t.Helper()
	digest := sha512.Sum384([]byte("a certificate"))
	sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Error("the signature does not verify")
	}
}

// open is a key that is open, in a world of its own.
func open(t testing.TB) (*kmstest.World, *Key) {
	t.Helper()
	w := newWorld()
	want := addRoot(t, w)
	return w, openWith(t, ceremony(w), want)
}

func openWith(t testing.TB, c *Ceremony, want Want) *Key {
	t.Helper()
	rep, err := c.Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	key, err := c.Open(t.Context(), rep)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = key.Close() })
	return key
}

func TestTheCeremonyRoleSignsAfterNineChecks(t *testing.T) {
	w, key := open(t)
	if key.Kind() != "aws-kms" || key.Copyable() || len(key.Warnings()) != 0 {
		t.Errorf("the key says of itself: %s, copyable %v, warnings %v", key.Kind(), key.Copyable(), key.Warnings())
	}
	// All of the checks read again before each signature, and the last calls are the session and then Sign.
	for range 3 {
		before := len(w.Calls())
		signAndVerify(t, key)
		var actions []string
		for _, c := range w.Calls()[before:] {
			if c.Denied {
				t.Errorf("the policy denied %+v", c)
			}
			actions = append(actions, c.Action+" "+c.Region)
		}
		for _, action := range []string{"DescribeKey", "GetPublicKey", "GetKeyPolicy", "ListGrants"} {
			for _, region := range []string{testRegion, testReplica} {
				if !slices.Contains(actions, action+" "+region) {
					t.Errorf("no %s in %s before the signature", action, region)
				}
			}
		}
		if n := len(actions); !slices.Contains(actions, "ListResourceTags "+testRegion) ||
			!slices.Equal(actions[n-2:], []string{"GetCallerIdentity " + testRegion, "Sign " + testRegion}) {
			t.Errorf("the calls of one signature are %v", actions)
		}
	}
	if got := writes(w); !slices.Equal(got, slices.Repeat([]string{"Sign " + testRegion}, 3)) {
		t.Errorf("the writes are %v", got)
	}
}

// Whatever changes after the key was opened stops the next signature, and the service is not asked to sign.
func TestAChangeBetweenTwoSignaturesStopsTheNext(t *testing.T) {
	s := testSettings()
	primary, replica := testKeyARN(testRegion), testKeyARN(testReplica)
	oneMore := edit(t, func(d map[string]any, _ map[string]map[string]any) {
		add(d, withConditions(allowTo(arns(ci), actSign)))
	})
	root := edit(t, func(d map[string]any, _ map[string]map[string]any) {
		add(d, allowTo(arns("arn:aws:iam::"+testAccount+":root"), "kms:DescribeKey"))
	})
	for name, c := range map[string]struct {
		change func(*kmstest.World)
		check  string
		code   Code
	}{
		"one more signer":                {func(w *kmstest.World) { setPolicy(w, primary, oneMore) }, "3a", CodeExtraSigner},
		"one more signer on the replica": {func(w *kmstest.World) { setPolicy(w, replica, oneMore) }, "6", CodeReplica},
		"the account root is named":      {func(w *kmstest.World) { setPolicy(w, primary, root) }, "4", CodePolicyAdmin},
		"a grant":                        {func(w *kmstest.World) { w.Change(primary, func(k *kmstest.Key) { k.Grants = []string{ci} }) }, "5", CodeGrants},
		"disabled":                       {func(w *kmstest.World) { w.Change(primary, func(k *kmstest.Key) { k.State = types.KeyStateDisabled }) }, "1", CodeState},
		"a tag":                          {func(w *kmstest.World) { w.Change(primary, func(k *kmstest.Key) { k.Tags[TagRoot] = "other" }) }, "7", CodeTags},
		"the session is old":             {func(w *kmstest.World) { w.Expire(s.CeremonyRole) }, "9", CodeSession},
	} {
		t.Run(name, func(t *testing.T) {
			w, key := open(t)
			signAndVerify(t, key)
			c.change(w)
			sig, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384)
			if sig != nil {
				t.Error("it signed")
			}
			wantRefusal(t, err, c.check, c.code)
			if n := w.Count("Sign"); n != 1 {
				t.Errorf("the service was asked to sign %d times, want once", n)
			}
		})
	}

	t.Run("another right policy", func(t *testing.T) {
		w, key := open(t)
		setPolicy(w, primary, edit(t, func(d map[string]any, _ map[string]map[string]any) { d["Id"] = "another" }))
		if _, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384); !errors.Is(err, ErrPolicyChanged) || w.Count("Sign") != 0 {
			t.Errorf("error %v", err)
		}
	})
	t.Run("a check that does not run", func(t *testing.T) {
		w, key := open(t)
		w.Fail(kmstest.Fault{Action: "ListGrants", Region: testRegion, Code: "ThrottlingException", Times: 1})
		var n *NotRunError
		if _, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384); !errors.As(err, &n) || n.Check != "5" || w.Count("Sign") != 0 {
			t.Errorf("error %v", err)
		}
		signAndVerify(t, key) // the fault is over, and the key is still good
	})
}

func TestACeremonyNeedsTheCeremonyRole(t *testing.T) {
	s := testSettings()
	for _, p := range []string{s.AdminRole, s.BreakGlassRole, s.DeletionRole, alice} {
		w := newWorld()
		want := addRoot(t, w)
		// Its reads are those of the ceremony role, so that only check 9 can see it.
		c := ceremony(w)
		c.Identity = w.Client(testRegion, p)
		rep, err := c.Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		wantRefusal(t, rep.Err(), "9", CodeSession)
		if _, err := c.Open(t.Context(), rep); !errors.Is(err, ErrNotChecked) {
			t.Errorf("Open() = %v", err)
		} else {
			quiet(t, err)
		}
	}
	w := newWorld()
	want := addRoot(t, w)
	w.Fail(kmstest.Fault{Action: "GetCallerIdentity"})
	rep, err := ceremony(w).Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	if outcome(rep, "9") != NotRun || rep.Err() == nil {
		t.Errorf("no answer on the session: check 9 is %s", outcome(rep, "9"))
	}
	if _, err := (&Ceremony{Settings: s}).Check(t.Context(), want); err == nil {
		t.Error("a ceremony with no client made a report")
	}
}

// A role that may not read the grants cannot say that there are none. A ceremony stops there, also with a test key.
func TestACeremonyDoesNotGoOnWhenTheGrantsWereNotRead(t *testing.T) {
	for _, test := range []bool{false, true} {
		w := newWorld()
		want := addRoot(t, w)
		if test {
			markTest(w, testKeyARN(testRegion), testKeyARN(testReplica))
			want.Tags.Test = true
		}
		w.Deny(testSettings().CeremonyRole, "kms:ListGrants")
		c := ceremony(w)
		rep, err := c.Check(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range append(slices.Clone(allChecks), "9") {
			expect := Passed
			if check == "5" || check == "6" {
				expect = Denied
			}
			if got := outcome(rep, check); got != expect {
				t.Errorf("test key %v: check %s is %s, want %s", test, check, got, expect)
			}
		}
		if key, err := c.Open(t.Context(), rep); key != nil || !errors.Is(err, ErrNotChecked) || !errors.Is(err, ErrDenied) {
			t.Errorf("test key %v: Open() = %v", test, err)
		} else {
			quiet(t, err)
		}
	}
}

func TestOnlyAReportOfThisCeremonyOpensTheKey(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	c := ceremony(w)
	fromReader, err := reader(w).Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	fromOther, err := ceremony(w).Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	w.Change(want.KeyARN, func(k *kmstest.Key) { k.Grants = []string{ci} })
	refused, err := c.Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	for name, rep := range map[string]*Report{"none": nil, "empty": {}, "of a reader": fromReader, "of another ceremony": fromOther, "refused": refused} {
		if key, err := c.Open(t.Context(), rep); key != nil || !errors.Is(err, ErrNotChecked) {
			t.Errorf("a report (%s) opened the key: %v", name, err)
		}
	}
}

func TestAChangedPolicySignsOnlyAfterItWasConfirmed(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	want.PolicySHA256, want.ReplicaPolicySHA256 = digest("the old policy"), digest("the old policy")
	c := ceremony(w)
	rep, err := c.Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(t.Context(), rep); !errors.Is(err, ErrPolicyChanged) {
		t.Errorf("Open() before the confirmation = %v", err)
	}
	if err := rep.Confirm(rep.PolicySHA256, rep.ReplicaPolicySHA256); err != nil {
		t.Fatal(err)
	}
	key, err := c.Open(t.Context(), rep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = key.Close() }()
	signAndVerify(t, key)
}

func TestAnythingButASHA384DigestIsRefusedBeforeAnyCall(t *testing.T) {
	w, key := open(t)
	before := len(w.Calls())
	for name, c := range map[string]struct {
		digest []byte
		opts   crypto.SignerOpts
	}{
		"SHA-256":        {make([]byte, 32), crypto.SHA256},
		"SHA-512":        {make([]byte, 64), crypto.SHA512},
		"a wrong length": {make([]byte, 47), crypto.SHA384},
		"a raw message":  {make([]byte, 48), crypto.Hash(0)},
		"no options":     {make([]byte, 48), nil},
		"nothing":        {nil, crypto.SHA384},
	} {
		if sig, err := key.Sign(rand.Reader, c.digest, c.opts); sig != nil || !errors.Is(err, ErrNotADigest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(w.Calls()); n != before {
		t.Errorf("%d calls were made", n-before)
	}
}

func TestAClosedKeyDoesNotSign(t *testing.T) {
	w, key := open(t)
	before := len(w.Calls())
	for range 2 {
		if err := key.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384); !errors.Is(err, ErrClosed) || len(w.Calls()) != before {
		t.Errorf("error %v", err)
	}
}

// liar is a service that answers Sign with something else.
type liar struct {
	CeremonyAPI
	answer func(*kms.SignOutput) (*kms.SignOutput, error)
}

func (l liar) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	out, err := l.CeremonyAPI.Sign(ctx, in, opts...)
	if err != nil {
		return nil, err
	}
	return l.answer(out)
}

func TestASignatureThatDoesNotVerifyIsNotReturned(t *testing.T) {
	other := kmstest.NewPrivate()
	for name, answer := range map[string]func(*kms.SignOutput) (*kms.SignOutput, error){
		"of another key": func(out *kms.SignOutput) (*kms.SignOutput, error) {
			sig, err := ecdsa.SignASN1(rand.Reader, other, make([]byte, 48))
			out.Signature = sig
			return out, err
		},
		"empty": func(out *kms.SignOutput) (*kms.SignOutput, error) { out.Signature = nil; return out, nil },
		"no answer, with a text of the service": func(*kms.SignOutput) (*kms.SignOutput, error) {
			return nil, errors.New("read tcp: explicit text about " + testSettings().CeremonyRole)
		},
	} {
		w := newWorld()
		want := addRoot(t, w)
		c := ceremony(w)
		c.Key = liar{c.Key, answer}
		sig, err := openWith(t, c, want).Sign(rand.Reader, make([]byte, 48), crypto.SHA384)
		if err == nil || sig != nil {
			t.Errorf("%s: a signature came back", name)
		}
		quiet(t, err)
	}
}

func TestTheErrorsOfASignatureHoldNoTextOfTheService(t *testing.T) {
	for _, code := range []string{"AccessDeniedException", "KMSInternalException", "DisabledException", "ThrottlingException", "ExpiredTokenException", "x y", ""} {
		w, key := open(t)
		w.Fail(kmstest.Fault{Action: "Sign", Code: code})
		sig, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384)
		if err == nil || sig != nil {
			t.Fatalf("%q: a signature came back", code)
		}
		quiet(t, err)
	}
}

func TestAStoppedCeremonyDoesNotSign(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	c := ceremony(w)
	rep, err := c.Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	key, err := c.Open(ctx, rep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = key.Close() }()
	cancel()
	if _, err := key.Sign(rand.Reader, make([]byte, 48), crypto.SHA384); !errors.Is(err, context.Canceled) || w.Count("Sign") != 0 {
		t.Errorf("error %v", err)
	}
}

// The client that atom's driver gets makes three calls, for one key, and none that makes, changes or deletes one.
func TestTheDriverCanOnlyReadAndSign(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	arn, other := want.KeyARN, testKeyARN(testReplica)
	o := &onlySign{api: ceremony(w).Key, arn: arn}
	ctx := t.Context()
	right := func() *kms.SignInput {
		return &kms.SignInput{KeyId: &arn, Message: make([]byte, 48), MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384}
	}
	sign := func(change func(*kms.SignInput)) func() error {
		return func() error { in := right(); change(in); _, err := o.Sign(ctx, in); return err }
	}
	for name, call := range map[string]func() error{
		"DescribeKey of another key":  func() error { _, err := o.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &other}); return err },
		"GetPublicKey of another key": func() error { _, err := o.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &other}); return err },
		"Sign with another key":       sign(func(in *kms.SignInput) { in.KeyId = &other }),
		"Sign with no key":            sign(func(in *kms.SignInput) { in.KeyId = nil }),
		"Sign a raw message":          sign(func(in *kms.SignInput) { in.MessageType = types.MessageTypeRaw }),
		"Sign with no type":           sign(func(in *kms.SignInput) { in.MessageType = "" }),
		"Sign with SHA-256":           sign(func(in *kms.SignInput) { in.SigningAlgorithm = types.SigningAlgorithmSpecEcdsaSha256 }),
		"Sign 32 bytes":               sign(func(in *kms.SignInput) { in.Message = make([]byte, 32) }),
		"Sign with a grant":           sign(func(in *kms.SignInput) { in.GrantTokens = []string{"token"} }),
		"CreateKey":                   func() error { _, err := o.CreateKey(ctx, nil); return err },
		"CreateAlias":                 func() error { _, err := o.CreateAlias(ctx, nil); return err },
		"DeriveSharedSecret":          func() error { _, err := o.DeriveSharedSecret(ctx, nil); return err },
		"Encrypt":                     func() error { _, err := o.Encrypt(ctx, nil); return err },
		"Decrypt":                     func() error { _, err := o.Decrypt(ctx, nil); return err },
		"GenerateDataKey":             func() error { _, err := o.GenerateDataKey(ctx, nil); return err },
		"GenerateDataKeyPair":         func() error { _, err := o.GenerateDataKeyPairWithoutPlaintext(ctx, nil); return err },
		"ScheduleKeyDeletion":         func() error { _, err := o.ScheduleKeyDeletion(ctx, nil); return err },
	} {
		if err := call(); !errors.Is(err, errNoSuchCall) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(w.Calls()); n != 0 {
		t.Errorf("%d calls reached the service", n)
	}
	if _, err := o.Sign(ctx, right()); err != nil {
		t.Errorf("the right call is refused: %v", err)
	}
}
