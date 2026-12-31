package cloudkms

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// writes are the calls of the world that change something, in order, with their Region.
func writes(w *kmstest.World) []string {
	var out []string
	for _, c := range w.Calls() {
		if slices.Contains([]string{"CreateKey", "ReplicateKey", "PutKeyPolicy", "Sign", "ScheduleKeyDeletion"}, c.Action) {
			out = append(out, c.Action+" "+c.Region)
		}
	}
	return out
}

func making() Making { return Making{Tags: testTags(), Made: func(string) error { return nil }} }

func TestABirthMakesTheKeyItsReplicaAndTheFinalPolicy(t *testing.T) {
	s := testSettings()
	for name, set := range map[string]func(*kmstest.World){
		"at once":                 func(*kmstest.World) {},
		"changes show late":       func(w *kmstest.World) { w.Lag = kmstest.Lag{Unseen: 3, Creating: 4, Policy: 2} },
		"the policy is respelt":   func(w *kmstest.World) { w.Respell = true },
		"short pages":             func(w *kmstest.World) { w.PageSize = 1 },
		"the account wants a tag": func(w *kmstest.World) { w.MustTag = TagTest },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			set(w)
			tags := testTags()
			tags.Test = true
			tags.Extra = map[string]string{"team": "acme"}
			var journal []string
			var callsBefore []int
			born, err := admin(w).Birth(t.Context(), Making{Tags: tags, Made: func(arn string) error {
				journal, callsBefore = append(journal, arn), append(callsBefore, len(w.Calls()))
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := writes(w), []string{"CreateKey " + testRegion, "ReplicateKey " + testRegion, "PutKeyPolicy " + testRegion}; !slices.Equal(got, want) {
				t.Errorf("the writes are %v, want %v", got, want)
			}
			if !slices.Equal(journal, []string{born.KeyARN, born.ReplicaARN}) || !slices.Equal(w.ARNs(), slices.Sorted(slices.Values(journal))) {
				t.Errorf("the journal has %v, the account %v", journal, w.ARNs())
			}
			// The name of a key is in the journal before the next call to the service.
			for i, action := range []string{"CreateKey", "ReplicateKey"} {
				if last := w.Calls()[callsBefore[i]-1]; last.Action != action {
					t.Errorf("the call before entry %d of the journal is %s, want %s", i+1, last.Action, action)
				}
			}
			for _, arn := range journal {
				k, _ := w.Get(arn)
				if !samePolicy(k.Policy, mustPolicy(t, s)) || !maps.Equal(k.Tags, tags.values()) || k.State != types.KeyStateEnabled || k.Origin != types.OriginTypeAwsKms {
					t.Errorf("the key is not what it should be: %+v", k)
				}
				if !born.PublicKey.Equal(&k.Private.PublicKey) {
					t.Error("another public key")
				}
				if h := harm(w, arn); len(h) != 0 {
					t.Errorf("harm: %q", h)
				}
			}

			// The ceremony role checks it with the recorded digests and signs.
			c := ceremony(w)
			rep, err := c.Check(t.Context(), Want{
				KeyARN: born.KeyARN, PublicKey: born.PublicKey, Tags: tags, PolicySHA256: born.PolicySHA256, ReplicaPolicySHA256: born.ReplicaPolicySHA256,
			})
			if err != nil || rep.Err() != nil || rep.Changed() {
				t.Fatalf("the ceremony refuses the new key: %v, %v, changed %v", err, rep.Err(), rep.Changed())
			}
			key, err := c.Open(t.Context(), rep)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = key.Close() }()
			signAndVerify(t, key)
		})
	}
}

// The journal says that a key is asked for right before the call that makes it, and a journal that does not take that
// line makes no key.
func TestABirthAsksTheJournalBeforeItMakesAKey(t *testing.T) {
	w := newWorld()
	asked := 0
	m := making()
	m.Asks = func() error {
		asked++
		if len(writes(w)) != 0 {
			t.Errorf("the journal was asked after %v", writes(w))
		}
		return nil
	}
	if _, err := admin(w).Birth(t.Context(), m); err != nil || asked != 1 {
		t.Fatalf("error %v, asked %d times", err, asked)
	}

	w = newWorld()
	m.Asks = func() error { return errors.New("explicit text of the disk") }
	_, err := admin(w).Birth(t.Context(), m)
	if err == nil || len(writes(w)) != 0 || len(w.ARNs()) != 0 {
		t.Errorf("error %v, writes %v, keys %v", err, writes(w), w.ARNs())
	}
	quiet(t, err)

	// A wrong session asks for no key, so the journal gets no line about one.
	m.Asks = func() error { t.Error("the journal was asked"); return nil }
	if _, err := adminOf(newWorld(), alice, &clock{}).Birth(t.Context(), m); err == nil {
		t.Error("a birth with the session of another person")
	}
}

func TestTheCeremonySessionIsLookedAtAlone(t *testing.T) {
	w := newWorld()
	name, err := ceremony(w).Session(t.Context())
	if err != nil || !strings.Contains(name, ":assumed-role/") {
		t.Errorf("Session() = %q, %v", name, err)
	}
	expired := newWorld()
	expired.Expire(testSettings().CeremonyRole)
	for what, c := range map[string]*Ceremony{
		"the admin role": ceremonyOf(w, testSettings().AdminRole), "another person": ceremonyOf(w, alice),
		"an expired session": ceremony(expired), "no client": {Settings: testSettings()}, "nothing": nil,
	} {
		name, err := c.Session(t.Context())
		if err == nil || name != "" {
			t.Errorf("%s: Session() = %q, %v", what, name, err)
		}
		quiet(t, err)
	}
}

func TestAnAccountThatWantsATagRefusesAKeyWithoutIt(t *testing.T) {
	w := newWorld()
	w.MustTag = TagTest
	_, err := admin(w).Birth(t.Context(), making())
	var b *BirthError
	if !errors.As(err, &b) || b.Unknown || len(b.Left) != 0 || len(w.ARNs()) != 0 || !hasCode(err, "AccessDeniedException") {
		t.Errorf("error %v, keys %v", err, w.ARNs())
	}
}

// A test run keeps a statement of the account until the final policy is written. A key of a root never lets anyone sign
// before that.
func TestTheCallerMayGiveTheFirstPolicy(t *testing.T) {
	s := testSettings()
	own, err := s.birthPolicy()
	if err != nil {
		t.Fatal(err)
	}
	withAccount := func(action any) string {
		var d map[string]any
		if err := json.Unmarshal([]byte(own), &d); err != nil {
			t.Fatal(err)
		}
		add(d, allowTo(arns("arn:aws:iam::"+testAccount+":root"), action))
		out, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for name, c := range map[string]struct {
		policy string
		test   bool
		ok     bool
	}{
		"the account may do everything, for a test key":     {withAccount("kms:*"), true, true},
		"the account may do everything, for a root key":     {withAccount("kms:*"), false, false},
		"the account may write the policy, for a root key":  {withAccount("kms:PutKeyPolicy"), false, true},
		"not a policy, for a test key":                      {`{"Statement":"none"}`, true, false},
		"the final policy as the first one, for a root key": {mustPolicy(t, s), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			m := making()
			m.Tags.Test, m.FirstPolicy = c.test, c.policy
			a := admin(w)
			seen := &meddler{AdminAPI: a.Key}
			a.Key = seen
			born, err := a.Birth(t.Context(), m)
			if !c.ok {
				if !errors.Is(err, ErrFirstPolicy) || len(writes(w)) != 0 {
					t.Errorf("Birth() = %v, writes %v", err, writes(w))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if seen.first != c.policy {
				t.Error("the key was not made with the policy of the caller")
			}
			for _, arn := range []string{born.KeyARN, born.ReplicaARN} {
				if k, _ := w.Get(arn); k.Policy != mustPolicy(t, s) {
					t.Errorf("the policy at the end is not the final one: %s", k.Policy)
				}
			}
		})
	}
}

// testAccountRules are the rules of an account for tests: the admin role may read and change a key by its own policy
// too, and is denied four calls.
func testAccountRules(w *kmstest.World) {
	s := testSettings()
	w.Principal(s.AdminRole, "kms:CreateKey", "kms:TagResource", "kms:Describe*", "kms:Get*", "kms:List*", "kms:PutKeyPolicy")
	w.Deny(s.AdminRole, "kms:ListGrants", "kms:DisableKey", "kms:EnableKey", "kms:CancelKeyDeletion")
	w.MustTag = TagTest
}

func breakGlass(w *kmstest.World, principal string) *BreakGlass {
	c := w.Client(testRegion, principal)
	return &BreakGlass{Key: c, Identity: c}
}

// In an account for tests the break-glass role makes the replica, with no policy, and the admin role writes the final
// policy on both. The grants cannot be read, and the birth says so.
func TestTheBreakGlassRoleMakesTheReplicaOfATestKey(t *testing.T) {
	s := testSettings()
	for name, lag := range map[string]kmstest.Lag{"at once": {}, "changes show late": {Unseen: 3, Creating: 4, Policy: 2}} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			testAccountRules(w)
			w.Lag = lag
			m := making()
			m.Tags.Test = true
			m.BreakGlass = breakGlass(w, s.BreakGlassRole)
			seen := &replicaCall{ReplicaAPI: m.BreakGlass.Key}
			m.BreakGlass.Key = seen
			born, err := admin(w).Birth(t.Context(), m)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"CreateKey " + testRegion, "PutKeyPolicy " + testRegion, "ReplicateKey " + testRegion, "PutKeyPolicy " + testReplica}
			if got := writes(w); !slices.Equal(got, want) {
				t.Errorf("the writes are %v, want %v", got, want)
			}
			if seen.in == nil || seen.in.Policy != nil || seen.in.BypassPolicyLockoutSafetyCheck || len(seen.in.Tags) != len(m.Tags.list()) {
				t.Errorf("the call of the break-glass role is %+v", seen.in)
			}
			if !slices.Equal(born.NotChecked, []string{"5", "6"}) {
				t.Errorf("not checked: %v, want the two checks that read the grants", born.NotChecked)
			}
			for _, arn := range []string{born.KeyARN, born.ReplicaARN} {
				if k, _ := w.Get(arn); k.Policy != mustPolicy(t, s) {
					t.Errorf("the policy at the end is not the final one: %s", k.Policy)
				}
			}
			if ended, err := admin(w).EndTestKey(t.Context(), deletion(w), born.KeyARN); err != nil || len(ended) != 2 {
				t.Errorf("the end of the key: %v, %v", ended, err)
			}
		})
	}
}

// replicaCall keeps the call that makes the replica.
type replicaCall struct {
	ReplicaAPI
	in *kms.ReplicateKeyInput
}

func (c *replicaCall) ReplicateKey(ctx context.Context, in *kms.ReplicateKeyInput, opts ...func(*kms.Options)) (*kms.ReplicateKeyOutput, error) {
	c.in = in
	return c.ReplicaAPI.ReplicateKey(ctx, in, opts...)
}

// A policy that shows late denies the break-glass role for a while. The denied call made nothing and is made again,
// for as long as a wait and no longer.
func TestADeniedReplicaIsAskedForAgain(t *testing.T) {
	s := testSettings()
	for _, times := range []int{3, 0} {
		w := newWorld()
		testAccountRules(w)
		w.Fail(kmstest.Fault{Action: "ReplicateKey", Code: codeDenied, Times: times})
		m, c := making(), &clock{}
		m.Tags.Test, m.BreakGlass = true, breakGlass(w, s.BreakGlassRole)
		_, err := adminOf(w, s.AdminRole, c).Birth(t.Context(), m)
		if times > 0 {
			if err != nil || w.Count("ReplicateKey") != times+1 || len(w.ARNs()) != 2 {
				t.Errorf("denied %d times: %v, %d calls", times, err, w.Count("ReplicateKey"))
			}
			continue
		}
		var b *BirthError
		if !errors.As(err, &b) || b.Step != "making the replica" || !errors.Is(err, ErrDenied) || len(b.Left) != 1 || c.spent > waitLimit+waitMost {
			t.Errorf("denied for ever: %v after %s", err, c.spent)
		}
		quiet(t, err)
	}
	// Any other failure is not tried again: it may have made the replica. And under the default policy of AWS the admin
	// role reads the replica by its own policy or not at all.
	for step, set := range map[string]func(*kmstest.World){
		"making the replica":      func(w *kmstest.World) { w.Fail(kmstest.Fault{Action: "ReplicateKey", After: true}) },
		"waiting for the replica": func(*kmstest.World) {},
	} {
		w := newWorld()
		set(w)
		m := making()
		m.Tags.Test, m.BreakGlass = true, breakGlass(w, s.BreakGlassRole)
		_, err := admin(w).Birth(t.Context(), m)
		var b *BirthError
		if !errors.As(err, &b) || b.Step != step || len(b.Left) != 2 || w.Count("ReplicateKey") != 1 {
			t.Errorf("%s: %v", step, err)
		}
		quiet(t, err)
	}
}

func TestTheBreakGlassRoleHasNoPartInTheBirthOfARoot(t *testing.T) {
	s := testSettings()
	for name, c := range map[string]struct {
		test  bool
		role  string
		empty bool
		is    func(error) bool
	}{
		"a root key":     {false, s.BreakGlassRole, false, func(err error) bool { return errors.Is(err, ErrBreakGlass) }},
		"no client":      {true, s.BreakGlassRole, true, func(err error) bool { return err != nil }},
		"the admin role": {true, s.AdminRole, false, func(err error) bool { var r *Refusal; return errors.As(err, &r) && r.Code == CodeSession }},
	} {
		w := newWorld()
		m := making()
		m.Tags.Test, m.BreakGlass = c.test, breakGlass(w, c.role)
		if c.empty {
			m.BreakGlass.Key = nil
		}
		_, err := admin(w).Birth(t.Context(), m)
		if !c.is(err) || len(writes(w)) != 0 {
			t.Errorf("%s: %v, writes %v", name, err, writes(w))
		}
		quiet(t, err)
	}
}

// For the key of a root, grants that were not read stop the birth.
func TestTheGrantsOfARootMustBeRead(t *testing.T) {
	s := testSettings()
	for _, test := range []bool{false, true} {
		w := newWorld()
		w.Deny(s.AdminRole, "kms:ListGrants")
		m := making()
		m.Tags.Test = test
		born, err := admin(w).Birth(t.Context(), m)
		if test {
			if err != nil || !slices.Equal(born.NotChecked, []string{"5", "6"}) {
				t.Errorf("a test key: %+v, %v", born, err)
			}
			continue
		}
		var n *NotRunError
		if born != nil || !errors.Is(err, ErrDenied) || !errors.As(err, &n) || n.Check != "5" {
			t.Errorf("a root key: %+v, %v", born, err)
		}
		quiet(t, err)
	}
	// Grants that are there, and a denial of another read, stop the birth of a test key too.
	for name, set := range map[string]func(*kmstest.World){
		"the tags are denied": func(w *kmstest.World) { w.Deny(s.AdminRole, "kms:ListResourceTags") },
		"no answer":           func(w *kmstest.World) { w.Fail(kmstest.Fault{Action: "ListGrants"}) },
	} {
		w := newWorld()
		set(w)
		m := making()
		m.Tags.Test = true
		if born, err := admin(w).Birth(t.Context(), m); born != nil || err == nil {
			t.Errorf("%s: %+v, %v", name, born, err)
		}
	}
}

// Every step can fail. The error says the step and what is left, and nothing is tried twice.
func TestABirthThatStopsSaysWhatItLeft(t *testing.T) {
	for name, c := range map[string]struct {
		fault   kmstest.Fault
		step    string
		left    int
		there   int // how many keys the account then has
		unknown bool
	}{
		"CreateKey is refused":            {kmstest.Fault{Action: "CreateKey", Code: "AccessDeniedException"}, "making the key", 0, 0, false},
		"CreateKey gets no answer":        {kmstest.Fault{Action: "CreateKey"}, "making the key", 0, 0, true},
		"CreateKey loses its answer":      {kmstest.Fault{Action: "CreateKey", After: true}, "making the key", 0, 1, true},
		"CreateKey fails inside":          {kmstest.Fault{Action: "CreateKey", Code: "KMSInternalException", After: true}, "making the key", 0, 1, true},
		"CreateKey answers nonsense":      {kmstest.Fault{Action: "CreateKey", Code: "what is this?", After: true}, "making the key", 0, 1, true},
		"CreateKey ends in a timeout":     {kmstest.Fault{Action: "CreateKey", Code: "RequestTimeoutException", After: true}, "making the key", 0, 1, true},
		"CreateKey is over a limit":       {kmstest.Fault{Action: "CreateKey", Code: "LimitExceededException"}, "making the key", 0, 0, false},
		"ReplicateKey ends in a timeout":  {kmstest.Fault{Action: "ReplicateKey", Code: "RequestTimeoutException", After: true}, "making the replica", 2, 2, false},
		"the key cannot be read":          {kmstest.Fault{Action: "DescribeKey", Region: testRegion, Code: "AccessDeniedException"}, "waiting for the key", 1, 1, false},
		"ReplicateKey is refused":         {kmstest.Fault{Action: "ReplicateKey", Code: "AccessDeniedException"}, "making the replica", 1, 1, false},
		"ReplicateKey gets no answer":     {kmstest.Fault{Action: "ReplicateKey"}, "making the replica", 2, 1, false},
		"ReplicateKey loses its answer":   {kmstest.Fault{Action: "ReplicateKey", After: true}, "making the replica", 2, 2, false},
		"the replica cannot be read":      {kmstest.Fault{Action: "DescribeKey", Region: testReplica}, "waiting for the replica", 2, 2, false},
		"the final policy is refused":     {kmstest.Fault{Action: "PutKeyPolicy", Code: "MalformedPolicyDocumentException"}, "writing the final key policy", 2, 2, false},
		"the final policy gets no answer": {kmstest.Fault{Action: "PutKeyPolicy", After: true}, "writing the final key policy", 2, 2, false},
		"the policy cannot be read back":  {kmstest.Fault{Action: "GetKeyPolicy", Code: "ThrottlingException"}, stepFinal, 2, 2, false},
		"the public key cannot be read":   {kmstest.Fault{Action: "GetPublicKey"}, "reading the key back", 2, 2, false},
		"the grants cannot be read":       {kmstest.Fault{Action: "ListGrants"}, "reading the key back", 2, 2, false},
		"the replica's tags cannot be read": {
			kmstest.Fault{Action: "ListResourceTags", Region: testReplica, Code: "AccessDeniedException"}, "reading the key back", 2, 2, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			w.Fail(c.fault)
			var journal []string
			born, err := admin(w).Birth(t.Context(), Making{Tags: testTags(), Made: func(arn string) error { journal = append(journal, arn); return nil }})
			var b *BirthError
			if born != nil || !errors.As(err, &b) {
				t.Fatalf("Birth() = %v, %v", born, err)
			}
			if b.Step != c.step || len(b.Left) != c.left || b.Unknown != c.unknown || !slices.Equal(b.Left, journal) {
				t.Errorf("step %q, left %v, unknown %v, journal %v; want %q, %d, %v", b.Step, b.Left, b.Unknown, journal, c.step, c.left, c.unknown)
			}
			if n := len(w.ARNs()); n != c.there {
				t.Errorf("the account has %d keys, want %d", n, c.there)
			}
			for _, action := range []string{"CreateKey", "ReplicateKey", "PutKeyPolicy"} {
				if n := w.Count(action); n > 1 {
					t.Errorf("%s was called %d times", action, n)
				}
			}
			for _, arn := range b.Left {
				if !strings.Contains(err.Error(), arn) {
					t.Errorf("the error does not name %s", arn)
				}
			}
			if c.unknown != strings.Contains(err.Error(), "look for its tags") {
				t.Errorf("the error does not say whether one more key may be there: %v", err)
			}
			quiet(t, err)
		})
	}
}

// A call that makes a key and fails made none only when the service says so in one of a few plain refusals. For every other answer, also one that nobody
// here has heard of, a key may stand.
func TestOnlyAPlainRefusalMadeNoKey(t *testing.T) {
	for _, code := range []string{"AccessDeniedException", "MalformedPolicyDocumentException", "LimitExceededException", "TagException", "UnsupportedOperationException",
		"ValidationException", "ThrottlingException", "ExpiredTokenException", "UnrecognizedClientException", "InvalidSignatureException", "NotFoundException",
		"KMSInvalidStateException", "DisabledException", "InvalidArnException"} {
		if lostAnswer(&CallError{Call: "CreateKey", Code: code}) {
			t.Errorf("%s: a key may have been made", code)
		}
	}
	for _, code := range []string{"", unknownCode, "KMSInternalException", "DependencyTimeoutException", "InternalFailure", "InternalServerError", "ServiceUnavailable",
		"ServiceUnavailableException", "RequestTimeoutException", "RequestTimeout", "BadGateway", "AlreadyExistsException", "SomethingNew"} {
		if !lostAnswer(&CallError{Call: "CreateKey", Code: code}) {
			t.Errorf("%s: no key was made", code)
		}
	}
	if !lostAnswer(&CallError{Call: "CreateKey", ended: context.DeadlineExceeded}) {
		t.Error("a call that ran out of time made no key")
	}
	if lostAnswer(errWaited) || lostAnswer(context.Canceled) {
		t.Error("a wait in which every call was refused may have made a key")
	}
}

func TestAJournalThatFailsStopsTheBirth(t *testing.T) {
	for entry, want := range map[int][]string{1: {"CreateKey " + testRegion}, 2: {"CreateKey " + testRegion, "ReplicateKey " + testRegion}} {
		w := newWorld()
		n := 0
		m := making()
		m.Made = func(string) error {
			if n++; n == entry {
				return errors.New("the disk is full at /home/alice")
			}
			return nil
		}
		_, err := admin(w).Birth(t.Context(), m)
		var b *BirthError
		if !errors.As(err, &b) || len(b.Left) != entry || !slices.Equal(writes(w), want) {
			t.Errorf("entry %d: %v, writes %v", entry, err, writes(w))
		}
		quiet(t, err)
	}
}

func TestABirthThatCannotStartMakesNoKey(t *testing.T) {
	s := testSettings()
	session := func(err error) { wantRefusal(t, err, "9", CodeSession) }
	is := func(want error) func(error) {
		return func(err error) {
			if !errors.Is(err, want) {
				t.Errorf("error %v, want %v", err, want)
			}
		}
	}
	for name, c := range map[string]struct {
		change func(*kmstest.World, *Admin, *Making)
		check  func(error)
	}{
		"another role":             {func(w *kmstest.World, a *Admin, _ *Making) { *a = adminOf(w, s.CeremonyRole, &clock{}) }, session},
		"an expired session":       {func(w *kmstest.World, _ *Admin, _ *Making) { w.Expire(s.AdminRole) }, session},
		"no answer on the session": {func(w *kmstest.World, _ *Admin, _ *Making) { w.Fail(kmstest.Fault{Action: "GetCallerIdentity"}) }, func(error) {}},
		"no tags":                  {func(_ *kmstest.World, _ *Admin, m *Making) { m.Tags = Tags{} }, is(ErrTags)},
		"no journal":               {func(_ *kmstest.World, _ *Admin, m *Making) { m.Made = nil }, func(error) {}},
		"no client":                {func(_ *kmstest.World, a *Admin, _ *Making) { a.Replica = nil }, func(error) {}},
		"settings":                 {func(_ *kmstest.World, a *Admin, _ *Making) { a.Settings.BreakGlassRole = "" }, is(ErrSettings)},
	} {
		w := newWorld()
		a, m := admin(w), making()
		c.change(w, &a, &m)
		_, err := a.Birth(t.Context(), m)
		if err == nil || len(writes(w)) != 0 {
			t.Errorf("%s: %v, writes %v", name, err, writes(w))
		}
		c.check(err)
		quiet(t, err)
	}
}

func TestABirthWaitsForFiveMinutesAndNoLonger(t *testing.T) {
	w := newWorld()
	w.Lag.Unseen = 1 << 30
	c := &clock{}
	_, err := adminOf(w, testSettings().AdminRole, c).Birth(t.Context(), making())
	if !errors.Is(err, errWaited) || c.spent < waitLimit || c.spent > waitLimit+waitMost {
		t.Errorf("waited %s, error %v", c.spent, err)
	}

	// A person who stops the program ends the wait at once.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := adminOf(w, testSettings().AdminRole, c)
	a.Pause = func(ctx context.Context, _ time.Duration) error { cancel(); return sleep(ctx, time.Hour) }
	if _, err := a.Birth(ctx, making()); !errors.Is(err, context.Canceled) {
		t.Errorf("error %v", err)
	}
}

// Someone writes another policy between the write and the read: the birth ends with an error, and the key is not used.
func TestABirthReadsBackWhatTheServiceHas(t *testing.T) {
	w := newWorld()
	a := admin(w)
	a.Key = &meddler{AdminAPI: a.Key, after: func(arn string) {
		setPolicy(w, arn, edit(t, func(d map[string]any, _ map[string]map[string]any) { add(d, allowTo(arns(alice), actSign)) }))
	}}
	_, err := a.Birth(t.Context(), making())
	var b *BirthError
	if !errors.As(err, &b) || b.Step != stepFinal || !errors.Is(err, errWaited) {
		t.Errorf("error %v", err)
	}
}

// meddler does something after the final policy was written, and keeps the first policy and the options of the calls
// that make a key.
type meddler struct {
	AdminAPI
	after func(arn string)
	first string
	opts  []func(*kms.Options)
}

func (m *meddler) CreateKey(ctx context.Context, in *kms.CreateKeyInput, opts ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	m.first, m.opts = *in.Policy, append(m.opts, opts...)
	return m.AdminAPI.CreateKey(ctx, in, opts...)
}

func (m *meddler) ReplicateKey(ctx context.Context, in *kms.ReplicateKeyInput, opts ...func(*kms.Options)) (*kms.ReplicateKeyOutput, error) {
	m.opts = append(m.opts, opts...)
	return m.AdminAPI.ReplicateKey(ctx, in, opts...)
}

func (m *meddler) PutKeyPolicy(ctx context.Context, in *kms.PutKeyPolicyInput, opts ...func(*kms.Options)) (*kms.PutKeyPolicyOutput, error) {
	out, err := m.AdminAPI.PutKeyPolicy(ctx, in, opts...)
	if m.after != nil {
		m.after(*in.KeyId)
	}
	return out, err
}

// The library must not repeat a call that makes a key: its own default is three tries.
func TestTheLibraryDoesNotRepeatACallThatMakesAKey(t *testing.T) {
	a := admin(newWorld())
	m := &meddler{AdminAPI: a.Key}
	a.Key = m
	if _, err := a.Birth(t.Context(), making()); err != nil {
		t.Fatal(err)
	}
	if len(m.opts) != 2 {
		t.Fatalf("%d options, want one for each of the two calls", len(m.opts))
	}
	for _, opt := range m.opts {
		var o kms.Options
		opt(&o)
		if o.Retryer == nil || o.Retryer.MaxAttempts() != 1 {
			t.Error("the library may repeat the call")
		}
	}
}

func TestTwoPoliciesThatSayTheSameAreTheSame(t *testing.T) {
	one := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["a","b"]},"Action":"kms:Sign"}]}`
	for text, want := range map[string]bool{
		one: true,
		`{"Statement":{"Action":["kms:Sign"],"Principal":{"AWS":["b","a"]},"Effect":"Allow"},"Version":"2012-10-17"}`:     true,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["a","b","c"]},"Action":"kms:Sign"}]}`: false,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["a","b"]},"Action":"kms:*"}]}`:        false,
		`{"Version":"2012-10-17"`: false,
		"":                        false,
	} {
		if got := samePolicy(one, text); got != want {
			t.Errorf("samePolicy(%s) = %v", text, got)
		}
	}
}
