package cloudkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
)

func signingSettings() SigningSettings {
	return SigningSettings{
		Account: testAccount, Region: testRegion,
		AdminRole: roleARN(testAccount, "acme/key-admin"), SigningRole: roleARN(testAccount, "release-sign"), DeletionRole: roleARN(testAccount, "key-deletion"),
	}
}

var signingCreated = time.Date(2027, 1, 4, 10, 0, 0, 0, time.UTC)

func signingTags() Tags {
	return Tags{Root: "B", Purpose: PurposeSigning, OpenPGPCreated: signingCreated}
}

// signingAccount is an account with the three roles, and people who may do everything by their identity policy.
func signingAccount() *kmstest.World {
	w, s := newWorld(), signingSettings()
	w.Principal(s.AdminRole, "kms:CreateKey", "kms:TagResource")
	w.Principal(s.SigningRole, "kms:*")
	w.Principal(s.DeletionRole)
	return w
}

func signingAdminOf(w *kmstest.World, principal string) SigningAdmin {
	return SigningAdmin{Settings: signingSettings(), Key: w.Client(testRegion, principal), Identity: w.Client(testRegion, principal), Pause: (&clock{}).pause}
}

func signingAdmin(w *kmstest.World) SigningAdmin {
	return signingAdminOf(w, signingSettings().AdminRole)
}

var backDigest = sha512.Sum384([]byte("the key belongs to the main key"))

// signingMaking signs once at the birth. The journal gets each line.
func signingMaking(journal *[]string) SigningMaking {
	note := func(line string) error { *journal = append(*journal, line); return nil }
	return SigningMaking{
		Name: "release-2027-01", Tags: signingTags(), Asks: func() error { return note("asked") }, Made: note,
		Born: func(key crypto.Signer) error {
			sig, err := key.Sign(nil, backDigest[:], crypto.SHA384)
			if err != nil {
				return err
			}
			if !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), backDigest[:], sig) {
				return errors.New("not a signature")
			}
			return note("signed")
		},
	}
}

func TestTheBirthOfASigningKey(t *testing.T) {
	s := signingSettings()
	for name, set := range map[string]func(*kmstest.World){
		"at once":               func(*kmstest.World) {},
		"changes show late":     func(w *kmstest.World) { w.Lag = kmstest.Lag{Unseen: 3, Policy: 2} },
		"the policy works late": func(w *kmstest.World) { w.Lag = kmstest.Lag{Effect: 4} },
		"the policy is respelt": func(w *kmstest.World) { w.Respell = true },
		"short pages":           func(w *kmstest.World) { w.PageSize = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			w := signingAccount()
			set(w)
			var journal []string
			m := signingMaking(&journal)
			var kept crypto.Signer
			sign := m.Born
			m.Born = func(key crypto.Signer) error {
				kept = key
				arn := w.ARNs()[0]
				if !w.Can(arn, s.AdminRole, actSign, rightSignature()) || w.Can(arn, s.SigningRole, actSign, rightSignature()) {
					t.Error("while the key is made, the admin role signs and nobody else")
				}
				return sign(key)
			}
			born, err := signingAdmin(w).Birth(t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := writes(w), []string{"CreateKey " + testRegion, "Sign " + testRegion, "PutKeyPolicy " + testRegion}; !slices.Equal(got, want) {
				t.Errorf("the writes are %v, want %v", got, want)
			}
			// five refusals in a row, and six when the first five came within ten seconds, since the first pauses are short
			want := w.Lag.Effect + 5
			if w.Lag.Effect == 0 {
				want = 6
			}
			if tries := w.Count(kmstest.SignDryRun); tries != want {
				t.Errorf("%d trials of a signature, want %d, of which the policy before still judged %d", tries, want, w.Lag.Effect)
			}
			if !slices.Equal(journal, []string{"asked", born.KeyARN, "signed"}) || !slices.Equal(w.ARNs(), []string{born.KeyARN}) {
				t.Errorf("the journal has %v, the account %v", journal, w.ARNs())
			}
			if _, err := SigningRegion(born.KeyARN); err != nil {
				t.Errorf("the name of the key: %v", err)
			}
			k, _ := w.Get(born.KeyARN)
			if k.Kind != "" || k.Origin != types.OriginTypeAwsKms || !born.PublicKey.Equal(&k.Private.PublicKey) || !maps.Equal(k.Tags, map[string]string{
				TagRoot: "B", TagPurpose: "openpgp-sign", TagOpenPGPCreated: "2027-01-04T10:00:00Z",
			}) {
				t.Errorf("the key is not what it should be: %+v", k)
			}
			// afterwards the signing role signs digests and nobody signs anything else
			for _, p := range append(everyone(), s.AdminRole, s.SigningRole, s.DeletionRole) {
				for _, message := range []string{messageType, "RAW"} {
					want := p == s.SigningRole && message == messageType
					if got := w.Can(born.KeyARN, p, actSign, map[string]string{condAlgorithm: signingAlgorithm, condMessage: message}); got != want {
						t.Errorf("%s signs %s: %v", p, message, got)
					}
				}
				if got := w.Can(born.KeyARN, p, "kms:ScheduleKeyDeletion", nil); got != (p == s.DeletionRole) {
					t.Errorf("%s deletes: %v", p, got)
				}
				if w.Can(born.KeyARN, p, "kms:CreateGrant", nil) {
					t.Errorf("%s makes a grant", p)
				}
			}
			if _, err := kept.Sign(nil, backDigest[:], crypto.SHA384); !errors.Is(err, ErrClosed) {
				t.Errorf("the signer of the birth still signs: %v", err)
			}
			// the program of the workflow opens it
			key, err := OpenSigningKey(t.Context(), w.Client(testRegion, s.SigningRole), born.KeyARN, born.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Close()
			if _, err := key.Sign(nil, backDigest[:], crypto.SHA384); err != nil {
				t.Error(err)
			}
			if got, err := signingAdmin(w).Check(t.Context(), born.KeyARN, born.PublicKey, signingTags()); err != nil || got != born.PolicySHA256 {
				t.Errorf("the check says %q, %v", got, err)
			}
		})
	}
}

// The checks of the hand-off contract read the key through the session of the admin role, and accept it.
func TestTheContractReadsASigningKeyThroughTheAdminSession(t *testing.T) {
	w := signingAccount()
	var journal []string
	a := signingAdmin(w)
	born, err := a.Birth(t.Context(), signingMaking(&journal))
	if err != nil {
		t.Fatal(err)
	}
	api, err := a.Evidence().Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := api.GetKeyPolicy(t.Context(), born.KeyARN, evidence.PolicyName)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := evidence.SignPrincipals(policy)
	if err != nil || len(signers) != 1 || signers[0].ARN != signingSettings().SigningRole {
		t.Errorf("the signers are %v, %v", signers, err)
	}
	if out, err := api.GetPublicKey(t.Context(), born.KeyARN); err != nil || len(out.PublicKey) == 0 {
		t.Errorf("the public key: %v", err)
	}
	for _, c := range []struct{ role, arn string }{{signingSettings().AdminRole, born.KeyARN}, {"", strings.Replace(born.KeyARN, testRegion, testReplica, 1)}} {
		api, err := a.Evidence().Open(t.Context(), c.role)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := api.DescribeKey(t.Context(), c.arn); err == nil {
			t.Errorf("the reader takes another role or Region: %+v", c)
		}
	}
}

func TestABirthOfASigningKeyThatDoesNotBegin(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*kmstest.World, *SigningAdmin, *SigningMaking)
		is     func(error) bool
	}{
		"the settings": {func(_ *kmstest.World, a *SigningAdmin, _ *SigningMaking) {
			a.Settings.SigningRole = a.Settings.AdminRole
		}, isErr(ErrSettings)},
		"the Region":      {func(_ *kmstest.World, a *SigningAdmin, _ *SigningMaking) { a.Settings.Region = "eu west" }, isErr(ErrSettings)},
		"another account": {func(_ *kmstest.World, a *SigningAdmin, _ *SigningMaking) { a.Settings.Account = otherAccount }, isErr(ErrSettings)},
		"another purpose": {func(_ *kmstest.World, _ *SigningAdmin, m *SigningMaking) { m.Tags.Purpose = "openpgp-primary" }, isErr(ErrTags)},
		"no time":         {func(_ *kmstest.World, _ *SigningAdmin, m *SigningMaking) { m.Tags.OpenPGPCreated = time.Time{} }, isErr(ErrTags)},
		"no name":         {func(_ *kmstest.World, _ *SigningAdmin, m *SigningMaking) { m.Name = "" }, func(err error) bool { return err != nil }},
		"the signing role": {func(w *kmstest.World, a *SigningAdmin, _ *SigningMaking) {
			a.Identity = w.Client(testRegion, signingSettings().SigningRole)
		}, func(err error) bool {
			var r *Refusal
			return errors.As(err, &r) && r.Code == CodeSession
		}},
		"an ended session": {func(w *kmstest.World, a *SigningAdmin, _ *SigningMaking) { w.Expire(a.Settings.AdminRole) }, func(err error) bool {
			var r *Refusal
			return errors.As(err, &r) && r.Code == CodeSession
		}},
		"the journal": {func(_ *kmstest.World, _ *SigningAdmin, m *SigningMaking) {
			m.Asks = func() error { return errors.New("explicit text") }
		}, isErr(errJournalAsks)},
	} {
		t.Run(name, func(t *testing.T) {
			w := signingAccount()
			var journal []string
			a, m := signingAdmin(w), signingMaking(&journal)
			c.change(w, &a, &m)
			born, err := a.Birth(t.Context(), m)
			var stopped *BirthError
			if born != nil || !c.is(err) || errors.As(err, &stopped) {
				t.Errorf("error %v", err)
			}
			quiet(t, err)
			if len(w.ARNs()) != 0 || len(writes(w)) != 0 {
				t.Errorf("the account has %v after %v", w.ARNs(), writes(w))
			}
		})
	}
	// The purpose of a signing key is not one of a root.
	if err := signingTags().check(); !errors.Is(err, ErrTags) {
		t.Errorf("a root key with the purpose of a signing key: %v", err)
	}
}

func isErr(want error) func(error) bool { return func(err error) bool { return errors.Is(err, want) } }

// A stop at each call: at most one key was made, the error names it or says that its name is not known, and no second key is asked for.
func TestABirthOfASigningKeyThatStops(t *testing.T) {
	for _, action := range []string{"CreateKey", "DescribeKey", "GetPublicKey", "Sign", "PutKeyPolicy", kmstest.SignDryRun, "GetKeyPolicy", "ListGrants", "ListResourceTags"} {
		for _, after := range []bool{false, true} {
			name := action
			if after && action == kmstest.SignDryRun {
				continue // the trial that ends the wait is denied, so nothing is done of which an answer could be lost
			}
			if after {
				name += ", the answer is lost"
			}
			t.Run(name, func(t *testing.T) {
				w := signingAccount()
				w.Fail(kmstest.Fault{Action: action, After: after})
				var journal []string
				born, err := signingAdmin(w).Birth(t.Context(), signingMaking(&journal))
				var stopped *BirthError
				if born != nil || !errors.As(err, &stopped) {
					t.Fatalf("born %v, error %v", born, err)
				}
				quiet(t, err)
				made := w.ARNs()
				if w.Count("CreateKey") != 1 || len(made) > 1 || journal[0] != "asked" {
					t.Errorf("%d keys were asked for, %d made, journal %v", w.Count("CreateKey"), len(made), journal)
				}
				if action == "CreateKey" {
					if !stopped.Unknown || len(stopped.Left) != 0 {
						t.Errorf("the error does not say that a key may be there: %v", err)
					}
				} else if stopped.Unknown || !slices.Equal(stopped.Left, made) || journal[1] != made[0] {
					t.Errorf("the error names %v, the account has %v, the journal %v", stopped.Left, made, journal)
				}
				for _, arn := range made { // whoever may sign, it is never both, and never someone else
					for _, p := range everyone() {
						if w.Can(arn, p, actSign, rightSignature()) {
							t.Errorf("%s may sign", p)
						}
					}
				}
			})
		}
	}
	t.Run("the service answers something that is no plain refusal", func(t *testing.T) {
		w := signingAccount()
		w.Fail(kmstest.Fault{Action: "CreateKey", Code: "RequestTimeoutException", After: true})
		var journal []string
		_, err := signingAdmin(w).Birth(t.Context(), signingMaking(&journal))
		var stopped *BirthError
		if !errors.As(err, &stopped) || !stopped.Unknown || len(w.ARNs()) != 1 {
			t.Errorf("error %v", err)
		}
	})
	t.Run("the service refuses the key", func(t *testing.T) {
		w := signingAccount()
		w.Deny(signingSettings().AdminRole, "kms:CreateKey")
		var journal []string
		_, err := signingAdmin(w).Birth(t.Context(), signingMaking(&journal))
		var stopped *BirthError
		if !errors.As(err, &stopped) || stopped.Unknown || len(stopped.Left) != 0 || !errors.Is(err, ErrDenied) {
			t.Errorf("error %v", err)
		}
	})
	t.Run("the journal does not take the name", func(t *testing.T) {
		w := signingAccount()
		var journal []string
		m := signingMaking(&journal)
		m.Made = func(string) error { return errors.New("explicit text of the disk") }
		_, err := signingAdmin(w).Birth(t.Context(), m)
		var stopped *BirthError
		if !errors.As(err, &stopped) || !slices.Equal(stopped.Left, w.ARNs()) || w.Count("Sign") != 0 {
			t.Errorf("error %v", err)
		}
		quiet(t, err)
	})
	t.Run("the caller refuses the key", func(t *testing.T) {
		w := signingAccount()
		var journal []string
		m, no := signingMaking(&journal), errors.New("no")
		m.Born = func(crypto.Signer) error { return no }
		_, err := signingAdmin(w).Birth(t.Context(), m)
		var stopped *BirthError
		if !errors.As(err, &stopped) || !errors.Is(err, no) || !slices.Equal(stopped.Left, w.ARNs()) || w.Count("PutKeyPolicy") != 0 {
			t.Errorf("error %v", err)
		}
	})
}

// lying is an admin client that answers some calls with something else.
type lying struct {
	*kmstest.Client
	create func(*kms.CreateKeyInput)
	public func(*kms.GetPublicKeyOutput)
	sign   func(*kms.SignOutput)
	policy func() // runs after PutKeyPolicy
}

func (l lying) CreateKey(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	if l.create != nil {
		other := *in
		l.create(&other)
		in = &other
	}
	return l.Client.CreateKey(ctx, in, opts...)
}

func (l lying) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, opts ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	out, err := l.Client.GetPublicKey(ctx, in, opts...)
	if err == nil && l.public != nil {
		l.public(out)
	}
	return out, err
}

func (l lying) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	out, err := l.Client.Sign(ctx, in, opts...)
	if err == nil && l.sign != nil {
		l.sign(out)
	}
	return out, err
}

func (l lying) PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error) {
	out, err := l.Client.PutKeyPolicy(ctx, in, opts...)
	if err == nil && l.policy != nil {
		l.policy()
	}
	return out, err
}

func TestABirthRefusesAKeyThatIsNotTheOneThatWasAskedFor(t *testing.T) {
	other, err := x509.MarshalPKIXPublicKey(&kmstest.NewPrivate().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	changed := func(w *kmstest.World, change func(*kmstest.Key)) func() {
		return func() { w.Change(w.ARNs()[0], change) }
	}
	for name, c := range map[string]struct {
		lie  func(*kmstest.World, *lying)
		code Code
	}{
		"a key of many Regions": {func(_ *kmstest.World, l *lying) {
			l.create = func(in *kms.CreateKeyInput) { in.MultiRegion = ptr(true) }
		}, CodeMultiRegion},
		"a key from outside": {func(_ *kmstest.World, l *lying) {
			l.create = func(in *kms.CreateKeyInput) { in.Origin = types.OriginTypeExternal }
		}, CodeKeySpec},
		"another public key": {func(_ *kmstest.World, l *lying) {
			l.public = func(out *kms.GetPublicKeyOutput) { out.PublicKey = other }
		}, CodeSignature},
		"another public key later": {func(_ *kmstest.World, l *lying) {
			n := 0
			l.public = func(out *kms.GetPublicKeyOutput) {
				if n++; n > 1 {
					out.PublicKey = other
				}
			}
		}, CodeKeyMismatch},
		"a signature that does not verify": {func(_ *kmstest.World, l *lying) {
			l.sign = func(out *kms.SignOutput) {
				out.Signature = slices.Clone(out.Signature)
				out.Signature[len(out.Signature)-1] ^= 1
			}
		}, CodeSignature},
		"a second signer": {func(w *kmstest.World, l *lying) {
			l.policy = changed(w, func(k *kmstest.Key) { k.Shared = signingPolicy(ci) })
		}, CodeExtraSigner},
		"a grant": {func(w *kmstest.World, l *lying) {
			l.policy = changed(w, func(k *kmstest.Key) { k.Grants = []string{alice} })
		}, CodeGrants},
		"a tag that is gone": {func(w *kmstest.World, l *lying) {
			l.policy = changed(w, func(k *kmstest.Key) { delete(k.Tags, TagPurpose) })
		}, CodeTags},
	} {
		t.Run(name, func(t *testing.T) {
			w := signingAccount()
			l := lying{Client: w.Client(testRegion, signingSettings().AdminRole)}
			c.lie(w, &l)
			a := signingAdmin(w)
			a.Key = l
			var journal []string
			_, err := a.Birth(t.Context(), signingMaking(&journal))
			var stopped *BirthError
			if !errors.As(err, &stopped) || !slices.Equal(stopped.Left, w.ARNs()) {
				t.Fatalf("error %v", err)
			}
			wantRefusal(t, err, signingCheck, c.code)
		})
	}
}

// The final policy is written and shown, and the service still lets the admin role sign: the birth waits, and then refuses the key by its name.
func TestABirthWaitsUntilTheAdminRoleSignsNoMore(t *testing.T) {
	w := signingAccount()
	w.Lag.Effect = 1 << 20
	a, pauses := signingAdmin(w), &clock{}
	a.Pause = pauses.pause
	var journal []string
	_, err := a.Birth(t.Context(), signingMaking(&journal))
	var stopped *BirthError
	if !errors.As(err, &stopped) || !slices.Equal(stopped.Left, w.ARNs()) || !strings.Contains(err.Error(), w.ARNs()[0]) {
		t.Fatalf("error %v", err)
	}
	wantRefusal(t, err, signingCheck, CodeExtraSigner)
	if !strings.Contains(err.Error(), "the admin role still signs") {
		t.Errorf("the words: %v", err)
	}
	if w.Count("Sign") != 1 || w.Count("PutKeyPolicy") != 1 || w.Count(kmstest.SignDryRun) < 10 {
		t.Errorf("the calls: %d signatures, %d trials", w.Count("Sign"), w.Count(kmstest.SignDryRun))
	}
}

// A changed policy reaches the servers of the service one after the other, so one refusal shows little: the trials go on until enough of them were refused
// in a row, and start again when one would have worked.
func TestTheTrialsNeedSeveralRefusalsInARow(t *testing.T) {
	const trial = kmstest.SignDryRun
	for name, c := range map[string]struct {
		faults []kmstest.Fault
		trials int
	}{
		"every server at once":     {nil, 6},
		"one server is late":       {[]kmstest.Fault{{Action: trial, Code: codeDryRun, Skip: 4, Times: 1}}, 10},
		"two servers are late":     {[]kmstest.Fault{{Action: trial, Code: codeDryRun, Skip: 1, Times: 1}, {Action: trial, Code: codeDryRun, Skip: 4, Times: 1}}, 11},
		"too many calls":           {[]kmstest.Fault{{Action: trial, Code: "ThrottlingException", Times: 2}}, 7},
		"the service fails inside": {[]kmstest.Fault{{Action: trial, Code: "KMSInternalException", Skip: 2, Times: 1}}, 8},
	} {
		t.Run(name, func(t *testing.T) {
			w := signingAccount()
			for _, f := range c.faults {
				w.Fail(f)
			}
			var journal []string
			if _, err := signingAdmin(w).Birth(t.Context(), signingMaking(&journal)); err != nil {
				t.Fatal(err)
			}
			if n := w.Count(trial); n != c.trials {
				t.Errorf("%d trials, want %d", n, c.trials)
			}
		})
	}
}

// When the trials show nothing in the end, the words do not say that the admin role still signs. They have the last code of the service.
func TestTrialsThatShowNothingStopTheBirth(t *testing.T) {
	const trial = kmstest.SignDryRun
	for name, c := range map[string]struct {
		faults    []kmstest.Fault
		says, not string
	}{
		"too many calls":           {[]kmstest.Fault{{Action: trial, Code: "ThrottlingException"}}, "could not be established", "still signs with"},
		"the service fails inside": {[]kmstest.Fault{{Action: trial, Code: "KMSInternalException"}}, "KMSInternalException", "still signs with"},
		"it signed, and then no answer of use": {[]kmstest.Fault{{Action: trial, Code: codeDryRun, Times: 5}, {Action: trial, Code: "ThrottlingException"}},
			"the last answer was ThrottlingException", "still signs with"},
		"it signed in the end": {[]kmstest.Fault{{Action: trial, Code: "ThrottlingException", Times: 5}, {Action: trial, Code: codeDryRun}},
			"the admin role still signs with the key", "established"},
	} {
		t.Run(name, func(t *testing.T) {
			w := signingAccount()
			for _, f := range c.faults {
				w.Fail(f)
			}
			var journal []string
			a, pauses := signingAdmin(w), &clock{}
			a.Pause = pauses.pause
			_, err := a.Birth(t.Context(), signingMaking(&journal))
			var stopped *BirthError
			if !errors.As(err, &stopped) || !slices.Equal(stopped.Left, w.ARNs()) || pauses.spent < waitLimit || pauses.spent > waitLimit+waitMost {
				t.Fatalf("after %s: %v", pauses.spent, err)
			}
			wantRefusal(t, err, signingCheck, CodeExtraSigner)
			quiet(t, err)
			if !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), c.not) {
				t.Errorf("the words: %v", err)
			}
		})
	}
}

// slow is a service whose trials take their time.
type slow struct {
	*kmstest.Client
	spends func()
}

func (s slow) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	if in.DryRun != nil && *in.DryRun {
		s.spends()
	}
	return s.Client.Sign(ctx, in, opts...)
}

// The five minutes are of the whole wait: the time of the calls counts, and not only that of the pauses.
func TestTheLimitOfAWaitCountsTheCalls(t *testing.T) {
	const call = 40 * time.Second
	w := signingAccount()
	w.Lag.Effect = 1 << 20
	now, a := signingCreated, signingAdmin(w)
	a.now = func() time.Time { return now }
	a.Pause = func(ctx context.Context, d time.Duration) error { now = now.Add(d); return ctx.Err() }
	a.Key = slow{w.Client(testRegion, signingSettings().AdminRole), func() { now = now.Add(call) }}
	var journal []string
	_, err := a.Birth(t.Context(), signingMaking(&journal))
	if err == nil || !strings.Contains(err.Error(), "the admin role still signs") {
		t.Fatalf("error %v", err)
	}
	if took := now.Sub(signingCreated); took < waitLimit || took > waitLimit+waitMost+call {
		t.Errorf("the wait took %s", took)
	}
}

// A service that does not know DryRun would make a signature of the trial. The key is refused then.
func TestATrialThatSignsStopsTheBirth(t *testing.T) {
	w := signingAccount()
	w.Lag.Effect = 1
	a := signingAdmin(w)
	a.Key = signs{Client: w.Client(testRegion, signingSettings().AdminRole)}
	var journal []string
	_, err := a.Birth(t.Context(), signingMaking(&journal))
	var stopped *BirthError
	if !errors.As(err, &stopped) || !slices.Equal(stopped.Left, w.ARNs()) || !strings.Contains(err.Error(), "signed a trial") {
		t.Fatalf("error %v", err)
	}
}

// signs signs a trial, and keeps the options of every signature.
type signs struct {
	*kmstest.Client
	opts *[]func(*kms.Options)
}

func (s signs) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	if s.opts != nil {
		*s.opts = append(*s.opts, opts...)
		return s.Client.Sign(ctx, in, opts...)
	}
	other := *in
	other.DryRun = nil
	return s.Client.Sign(ctx, &other, opts...)
}

// The library tries a call up to three times by itself, and a signature whose answer was lost was made. So the birth signs with no try of the library's own.
func TestTheLibraryDoesNotRepeatTheSignatureOfABirth(t *testing.T) {
	w := signingAccount()
	var opts []func(*kms.Options)
	a := signingAdmin(w)
	a.Key = signs{Client: w.Client(testRegion, signingSettings().AdminRole), opts: &opts}
	var journal []string
	if _, err := a.Birth(t.Context(), signingMaking(&journal)); err != nil {
		t.Fatal(err)
	}
	if len(opts) != 1 {
		t.Fatalf("%d options, want one, for the signature: a trial may be made again", len(opts))
	}
	var o kms.Options
	opts[0](&o)
	if o.Retryer == nil || o.Retryer.MaxAttempts() != 1 {
		t.Error("the library may repeat the signature")
	}
}

// The key was changed after its birth, by someone with rights in the account.
func TestTheCheckOfASigningKeyRefusesAChange(t *testing.T) {
	final, err := signingSettings().Policy()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*kmstest.Key)
		code   Code
	}{
		"another signer": {func(k *kmstest.Key) { k.Policy = strings.ReplaceAll(k.Policy, signingSettings().SigningRole, ci) }, CodeExtraSigner},
		"a second signer": {func(k *kmstest.Key) {
			k.Policy = strings.Replace(final, `"Statement": [`, `"Statement": [{"Effect":"Allow","Principal":{"AWS":"`+ci+`"},"Action":"kms:Sign","Resource":"*"},`, 1)
		}, CodeExtraSigner},
		"any algorithm":    {func(k *kmstest.Key) { k.Policy = strings.Replace(final, "ECDSA_SHA_384", "ECDSA_SHA_*", 1) }, CodePolicySign},
		"a policy of junk": {func(k *kmstest.Key) { k.Policy = "{}" }, ""},
		"disabled":         {func(k *kmstest.Key) { k.State = types.KeyStateDisabled }, CodeState},
		"to be deleted":    {func(k *kmstest.Key) { k.State = types.KeyStatePendingDeletion }, CodeState},
		"another label":    {func(k *kmstest.Key) { k.Tags[TagRoot] = "C" }, CodeTags},
	} {
		t.Run(name, func(t *testing.T) {
			w := signingAccount()
			var journal []string
			born, err := signingAdmin(w).Birth(t.Context(), signingMaking(&journal))
			if err != nil {
				t.Fatal(err)
			}
			w.Change(born.KeyARN, c.change)
			_, err = signingAdmin(w).Check(t.Context(), born.KeyARN, born.PublicKey, signingTags())
			if c.code == "" {
				if err == nil {
					t.Error("it is taken")
				}
				return
			}
			wantRefusal(t, err, signingCheck, c.code)
		})
	}
	w := signingAccount()
	var journal []string
	born, err := signingAdmin(w).Birth(t.Context(), signingMaking(&journal))
	if err != nil {
		t.Fatal(err)
	}
	_, err = signingAdmin(w).Check(t.Context(), strings.Replace(born.KeyARN, testAccount, otherAccount, 1), born.PublicKey, signingTags())
	wantRefusal(t, err, signingCheck, CodeAccount)
}

// The two texts, byte for byte: a change of one byte changes the digest that a plan shows and a record holds.
func TestThePoliciesOfASigningKey(t *testing.T) {
	s := signingSettings()
	final, err := s.Policy()
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.birthPolicy()
	if err != nil {
		t.Fatal(err)
	}
	fill := func(id, signer string) string {
		return strings.NewReplacer("<ID>", id, "<ADMIN>", s.AdminRole, "<SIGNER>", s.SigningRole, "<SIGNS>", signer, "<DELETION>", s.DeletionRole).Replace(goldenSigningPolicy)
	}
	if want := fill("ritueel-signing-key", s.SigningRole); final != want {
		t.Errorf("the policy is\n%s\nwant\n%s", final, want)
	}
	if want := fill("ritueel-signing-key-birth", s.AdminRole); first != want {
		t.Errorf("the first policy is\n%s\nwant\n%s", first, want)
	}
}

const goldenSigningPolicy = `{
  "Version": "2012-10-17",
  "Id": "<ID>",
  "Statement": [
    {
      "Sid": "Read",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<ADMIN>"
        ]
      },
      "Action": [
        "kms:DescribeKey",
        "kms:GetPublicKey",
        "kms:GetKeyPolicy",
        "kms:ListResourceTags",
        "kms:ListGrants"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ReadToSign",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<SIGNER>"
        ]
      },
      "Action": [
        "kms:DescribeKey",
        "kms:GetPublicKey"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Sign",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<SIGNS>"
        ]
      },
      "Action": [
        "kms:Sign"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "kms:MessageType": "DIGEST",
          "kms:SigningAlgorithm": "ECDSA_SHA_384"
        }
      }
    },
    {
      "Sid": "Manage",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<ADMIN>"
        ]
      },
      "Action": [
        "kms:PutKeyPolicy",
        "kms:TagResource",
        "kms:DisableKey",
        "kms:EnableKey"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Delete",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<DELETION>"
        ]
      },
      "Action": [
        "kms:ScheduleKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CancelDeletion",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<ADMIN>"
        ]
      },
      "Action": [
        "kms:CancelKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyGrants",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:CreateGrant",
        "kms:RetireGrant",
        "kms:RevokeGrant"
      ],
      "Resource": "*"
    }
  ]
}`
