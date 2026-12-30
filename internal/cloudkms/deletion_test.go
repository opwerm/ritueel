package cloudkms

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

func deletionOf(w *kmstest.World, principal string) Deletion {
	return Deletion{
		Key: w.Client(testRegion, principal), Replica: w.Client(testReplica, principal), Identity: w.Client(testRegion, principal),
	}
}

func deletion(w *kmstest.World) Deletion { return deletionOf(w, testSettings().DeletionRole) }

func markTest(w *kmstest.World, arns ...string) {
	for _, arn := range arns {
		w.Change(arn, func(k *kmstest.Key) { k.Tags[TagTest] = testValue })
	}
}

// addTestKey puts a test key and its replica into the account.
func addTestKey(t testing.TB, w *kmstest.World) (primary, replica string) {
	t.Helper()
	primary, replica = addRoot(t, w).KeyARN, testKeyARN(testReplica)
	markTest(w, primary, replica)
	return primary, replica
}

func mustOpenPolicy(t testing.TB) string {
	t.Helper()
	text, err := testSettings().openPolicy()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// The writes of the whole end, in order.
var endWrites = []string{
	"PutKeyPolicy " + testReplica, "PutKeyPolicy " + testRegion, "ScheduleKeyDeletion " + testReplica, "ScheduleKeyDeletion " + testRegion,
}

func bothWait(primary, replica string) []Ended {
	return []Ended{{replica, string(types.KeyStatePendingDeletion)}, {primary, string(types.KeyStatePendingReplicaDeletion)}}
}

func TestTheEndOfATestKeyGivesItBackAndSchedulesIt(t *testing.T) {
	for name, c := range map[string]struct {
		set       func(*kmstest.World)
		days, got int
	}{
		"30 days when nobody says another number": {func(*kmstest.World) {}, 0, 30},
		"7 days for a test run":                   {func(*kmstest.World) {}, 7, 7},
		"changes show late":                       {func(w *kmstest.World) { w.Lag.Policy = 3 }, 7, 7},
		"the policy is respelt":                   {func(w *kmstest.World) { w.Respell = true }, 7, 7},
		"the admin role is denied four calls":     {testAccountRules, 7, 7},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			primary, replica := addTestKey(t, w)
			c.set(w)
			d := deletion(w)
			d.WaitDays = c.days
			ended, err := admin(w).EndTestKey(t.Context(), d, primary)
			if err != nil {
				t.Fatal(err)
			}
			if want := bothWait(primary, replica); !slices.Equal(ended, want) {
				t.Errorf("ended %v, want %v", ended, want)
			}
			if got := writes(w); !slices.Equal(got, endWrites) {
				t.Errorf("the writes are %v, want %v", got, endWrites)
			}
			// Both policies were read back before the first deletion was asked for.
			last := map[string]string{}
			for _, call := range w.Calls() {
				if call.Action == "ScheduleKeyDeletion" {
					break
				}
				if call.Action == "PutKeyPolicy" || call.Action == "GetKeyPolicy" {
					last[call.Region] = call.Action
				}
			}
			if last[testRegion] != "GetKeyPolicy" || last[testReplica] != "GetKeyPolicy" {
				t.Errorf("the last call on each policy is %v, want a read", last)
			}
			for _, e := range ended {
				k, _ := w.Get(e.KeyARN)
				if k.Policy != mustOpenPolicy(t) || k.DeletionDays != c.got || string(k.State) != e.State {
					t.Errorf("%s: %s, %d days, policy %s", e.KeyARN, k.State, k.DeletionDays, k.Policy)
				}
				// The account has the key again: whoever its own policies allow can read it, or stop the deletion.
				if !w.Can(e.KeyARN, alice, "kms:CancelKeyDeletion", nil) {
					t.Error("the account did not get the key back")
				}
			}

			// A second run changes nothing and says the same.
			before := len(writes(w))
			again, err := admin(w).EndTestKey(t.Context(), d, primary)
			if err != nil || !slices.Equal(again, ended) || len(writes(w)) != before {
				t.Errorf("the second run: %v, %v, writes %v", again, err, writes(w)[before:])
			}
		})
	}
}

// Whatever call fails, once or with its answer lost, the same call of the package finishes the work, and no write that
// worked is made twice.
func TestAnEndThatStoppedIsFinishedByTheNextCall(t *testing.T) {
	stops := 0
	for _, action := range []string{"DescribeKey", "ListResourceTags", "GetKeyPolicy", "PutKeyPolicy", "ScheduleKeyDeletion", "GetCallerIdentity"} {
		for _, region := range []string{testRegion, testReplica} {
			for _, after := range []bool{false, true} {
				for skip := range 3 {
					w := newWorld()
					primary, replica := addTestKey(t, w)
					w.Fail(kmstest.Fault{Action: action, Region: region, After: after, Skip: skip, Times: 1})
					ended, err := admin(w).EndTestKey(t.Context(), deletion(w), primary)
					stopped := err != nil
					if stopped {
						stops++
						quiet(t, err)
						for _, e := range ended {
							if k, _ := w.Get(e.KeyARN); string(k.State) != e.State {
								t.Errorf("%s: %s is said to be %s and is %s", action, e.KeyARN, e.State, k.State)
							}
						}
						if ended, err = admin(w).EndTestKey(t.Context(), deletion(w), primary); err != nil {
							t.Fatalf("%s in %s, after %v, skip %d: the second call: %v", action, region, after, skip, err)
						}
					}
					if want := bothWait(primary, replica); !slices.Equal(ended, want) {
						t.Errorf("%s in %s, after %v, skip %d: ended %v", action, region, after, skip, ended)
					}
					// A call whose answer was lost worked, and is not made again. One that did not reach the service is.
					again := 0
					if stopped && !after && (action == "PutKeyPolicy" || action == "ScheduleKeyDeletion") {
						again = 1
					}
					if n := len(writes(w)); n != len(endWrites)+again {
						t.Errorf("%s in %s, after %v, skip %d: %d writes, want %d: %v", action, region, after, skip, n, len(endWrites)+again, writes(w))
					}
				}
			}
		}
	}
	if stops < 24 {
		t.Errorf("only %d of the faults stopped the end: the test looks at too little", stops)
	}
}

// A birth that stopped after its first call leaves a key with no replica. It can be ended too.
func TestATestKeyWithNoReplicaIsEnded(t *testing.T) {
	w := newWorld()
	w.Fail(kmstest.Fault{Action: "ReplicateKey", Code: "LimitExceededException"})
	m := making()
	m.Tags.Test = true
	_, err := admin(w).Birth(t.Context(), m)
	var b *BirthError
	if !errors.As(err, &b) || len(b.Left) != 1 {
		t.Fatalf("error %v", err)
	}
	ended, err := admin(w).EndTestKey(t.Context(), deletion(w), b.Left[0])
	if want := []Ended{{b.Left[0], string(types.KeyStatePendingDeletion)}}; err != nil || !slices.Equal(ended, want) {
		t.Errorf("EndTestKey() = %v, %v, want %v", ended, err, want)
	}
}

// ritueel never deletes the key of a root (record 0004, rule 11). It does not even change its policy.
func TestNoOtherKeyIsEnded(t *testing.T) {
	primary, replica := testKeyARN(testRegion), testKeyARN(testReplica)
	change := func(arn string, f func(*kmstest.Key)) func(*kmstest.World) {
		return func(w *kmstest.World) { markTest(w, primary, replica); w.Change(arn, f) }
	}
	for name, prepare := range map[string]func(*kmstest.World){
		"no tag":                       func(*kmstest.World) {},
		"the tag on the key alone":     func(w *kmstest.World) { markTest(w, primary) },
		"the tag on its replica alone": func(w *kmstest.World) { markTest(w, replica) },
		"another value":                change(primary, func(k *kmstest.Key) { k.Tags[TagTest] = "false" }),
		"another value on the replica": change(replica, func(k *kmstest.Key) { k.Tags[TagTest] = "TRUE" }),
		"one more replica":             func(w *kmstest.World) { markTest(w, primary, replica); copyTo(w, primary, "us-east-1") },
		"only a replica elsewhere": func(w *kmstest.World) {
			markTest(w, primary)
			w.Remove(replica)
			copyTo(w, primary, "us-east-1")
		},
		"a replica and not a primary": change(primary, func(k *kmstest.Key) { k.Kind = types.MultiRegionKeyTypeReplica }),
		"an answer for another key":   change(primary, func(k *kmstest.Key) { k.ID = "mrk-0" }),
	} {
		w := newWorld()
		addRoot(t, w)
		prepare(w)
		ended, err := admin(w).EndTestKey(t.Context(), deletion(w), primary)
		if !errors.Is(err, ErrNoTestKey) || ended != nil || len(writes(w)) != 0 {
			t.Errorf("%s: %v, %v, writes %v", name, ended, err, writes(w))
		}
	}
}

func TestAnEndThatCannotStartChangesNothing(t *testing.T) {
	s := testSettings()
	session := func(t *testing.T, err error) { wantRefusal(t, err, "9", CodeSession) }
	account := func(t *testing.T, err error) { wantRefusal(t, err, "1", CodeAccount) }
	some := func(t *testing.T, err error) { quiet(t, err) }
	for name, c := range map[string]struct {
		change func(*kmstest.World, *Admin, *Deletion, *string)
		check  func(*testing.T, error)
	}{
		"another role for the admin": {func(w *kmstest.World, a *Admin, _ *Deletion, _ *string) {
			a.Identity = w.Client(testRegion, s.CeremonyRole)
		}, session},
		"the admin role deletes":             {func(w *kmstest.World, _ *Admin, d *Deletion, _ *string) { *d = deletionOf(w, s.AdminRole) }, session},
		"another person deletes":             {func(w *kmstest.World, _ *Admin, d *Deletion, _ *string) { *d = deletionOf(w, alice) }, session},
		"an expired session of the deletion": {func(w *kmstest.World, _ *Admin, _ *Deletion, _ *string) { w.Expire(s.DeletionRole) }, session},
		"the ARN of the replica":             {func(_ *kmstest.World, _ *Admin, _ *Deletion, arn *string) { *arn = testKeyARN(testReplica) }, account},
		"an alias": {func(_ *kmstest.World, _ *Admin, _ *Deletion, arn *string) {
			*arn = strings.Replace(*arn, ":key/mrk-", ":alias/", 1)
		}, account},
		"6 days":      {func(_ *kmstest.World, _ *Admin, d *Deletion, _ *string) { d.WaitDays = 6 }, some},
		"31 days":     {func(_ *kmstest.World, _ *Admin, d *Deletion, _ *string) { d.WaitDays = 31 }, some},
		"-1 days":     {func(_ *kmstest.World, _ *Admin, d *Deletion, _ *string) { d.WaitDays = -1 }, some},
		"settings":    {func(_ *kmstest.World, a *Admin, _ *Deletion, _ *string) { a.Settings.DeletionRole = "" }, some},
		"no client":   {func(_ *kmstest.World, _ *Admin, d *Deletion, _ *string) { d.Replica = nil }, some},
		"no such key": {func(w *kmstest.World, _ *Admin, _ *Deletion, _ *string) { w.Remove(testKeyARN(testRegion)) }, some},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			primary, _ := addTestKey(t, w)
			a, d := admin(w), deletion(w)
			c.change(w, &a, &d, &primary)
			ended, err := a.EndTestKey(t.Context(), d, primary)
			if err == nil || ended != nil || len(writes(w)) != 0 {
				t.Errorf("EndTestKey() = %v, %v, writes %v", ended, err, writes(w))
			}
			c.check(t, err)
		})
	}
}

// A ceremony refuses a key that was given back to the account, whatever its tags say.
func TestAKeyThatWasGivenBackSignsNothing(t *testing.T) {
	w := newWorld()
	want := addRoot(t, w)
	markTest(w, testKeyARN(testRegion), testKeyARN(testReplica))
	want.Tags.Test = true
	for _, arn := range []string{testKeyARN(testRegion), testKeyARN(testReplica)} {
		setPolicy(w, arn, mustOpenPolicy(t))
	}
	c := ceremony(w)
	rep, err := c.Check(t.Context(), want)
	if err != nil {
		t.Fatal(err)
	}
	got := refusing(rep)
	if !slices.Contains(got["3a"], CodeExtraSigner) || !slices.Contains(got["4"], CodePolicyAdmin) || !slices.Contains(got["6"], CodeReplica) {
		t.Errorf("refused %v", got)
	}
	if key, err := c.Open(t.Context(), rep); key != nil || !errors.Is(err, ErrNotChecked) {
		t.Errorf("Open() = %v", err)
	}
}
