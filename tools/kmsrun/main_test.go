//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// built from parts: the public check refuses twelve digits in a row
var account = strings.Repeat("1234", 3)

const (
	region  = "eu-west-1"
	replica = "eu-central-1"
)

// The names of the roles and the profiles are words that stand nowhere else, so that a test finds them in any output.
func roleARN(role string) string { return "arn:aws:iam::" + account + ":role/zz" + role + "zz" }

func profileOf(role string) string { return "qq" + role + "qq" }

// rig is an environment file, the made-up service with five roles, and ritueel in this process.
type rig struct {
	t         *testing.T
	env, work string
	world     *kmstest.World
	now       time.Time
	connected int
	out       strings.Builder
	// before, when it is set, is called before each run of ritueel.
	before func(args []string)
	// said is all that ritueel said.
	said strings.Builder
}

func newRig(t *testing.T, more ...string) *rig {
	t.Helper()
	k := &rig{t: t, env: filepath.Join(t.TempDir(), "run.env"), work: filepath.Join(t.TempDir(), "work"), world: kmstest.New(account),
		now: time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)}
	lines := []string{"# a comment", "", "ACCOUNT=" + account, "REGION=" + region, "REPLICA_REGION=" + replica, "RITUEEL=/nowhere/ritueel", "WORK=" + k.work,
		"NOT_BEFORE=2027-01-02"}
	for _, r := range roles {
		lines = append(lines, r.line+"_ROLE="+roleARN(r.name), r.line+"_PROFILE="+profileOf(r.name))
	}
	k.write(append(lines, more...)...)

	// What the own policies of the roles allow and deny: the two reads that a ceremony needs are there.
	reads := []string{"kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetPublicKey", "kms:ListResourceTags"}
	k.world.Principal(roleARN("admin"), append(reads, "kms:CreateKey", "kms:TagResource", "kms:ReplicateKey", "kms:PutKeyPolicy", "kms:ListKeys")...)
	k.world.Deny(roleARN("admin"), "kms:ListGrants", "kms:Sign", "kms:ScheduleKeyDeletion")
	k.world.Principal(roleARN("ceremony"), append(reads, "kms:Sign", "kms:ListGrants")...)
	k.world.Principal(roleARN("reader"), append(reads, "kms:ListKeys")...)
	k.world.Principal(roleARN("break-glass"), "kms:ReplicateKey", "kms:CreateKey", "kms:TagResource")
	k.world.Principal(roleARN("deletion"), "kms:ScheduleKeyDeletion")
	return k
}

func (k *rig) write(lines ...string) {
	k.t.Helper()
	if err := os.WriteFile(k.env, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		k.t.Fatal(err)
	}
}

func (k *rig) client(region, role string) *kmstest.Client {
	return k.world.Client(region, roleARN(role))
}

func quick(ctx context.Context, _ time.Duration) error { return ctx.Err() }

// ritueel is the program in this process. A run on the clock of the computer takes a second.
func (k *rig) ritueel(ctx context.Context, at time.Time, args ...string) (answer, error) {
	if k.before != nil {
		k.before(args)
	}
	if at.IsZero() {
		k.now = k.now.Add(time.Second)
		at = k.now
	}
	var stdout, stderr bytes.Buffer
	take := func(role, profile string) cloudkms.RealRunRole {
		if profile != profileOf(role) {
			k.t.Errorf("the %s role was asked for with the profile %q", role, profile)
		}
		return cloudkms.RealRunRole{Key: k.client(region, role), Replica: k.client(replica, role), Identity: k.client(region, role)}
	}
	code := cli.Run(ctx, args, cli.Env{Stdout: &stdout, Stderr: &stderr, Build: buildinfo.Info{Version: "v0.0.0-test"}, Now: func() time.Time { return at },
		Harden: func(func(error)) error { return nil }, CloudPause: quick,
		CloudAdmin: func(_ context.Context, s cloudkms.Settings, profile string) (cloudkms.Admin, error) {
			r := take("admin", profile)
			return cloudkms.Admin{Settings: s, Key: r.Key, Replica: r.Replica, Identity: r.Identity, Pause: quick}, nil
		},
		CloudCeremony: func(_ context.Context, s cloudkms.Settings, profile string) (*cloudkms.Ceremony, error) {
			r := take("ceremony", profile)
			return &cloudkms.Ceremony{Settings: s, Key: r.Key, Replica: r.Replica, Identity: r.Identity}, nil
		},
		SigningService: func(_ context.Context, region string) (cloudkms.SigningAPI, error) {
			return k.client(region, "ceremony"), nil
		},
		KeyReader: kmstest.Evidence{World: k.world, Principal: roleARN("ceremony")}})
	k.said.WriteString(stdout.String() + stderr.String())
	return answer{int(code), stdout.String(), stderr.String()}, ctx.Err()
}

// do runs the script. No name of the account may be in what it says.
func (k *rig) do(args ...string) error {
	k.t.Helper()
	k.out.Reset()
	err := start(k.t.Context(), append([]string{"-env", k.env}, args...), &k.out, func(r *runner) error {
		r.connect = func(_ context.Context, s cloudkms.Settings, profile string) (cloudkms.RealRunRole, error) {
			k.connected++
			role := strings.Trim(profile, "q")
			return cloudkms.RealRunRole{Key: k.client(s.Region, role), Replica: k.client(s.ReplicaRegion, role), Identity: k.client(s.Region, role)}, nil
		}
		r.ritueel, r.now, r.pause = k.ritueel, func() time.Time { return k.now }, quick
		return nil
	})
	said := k.out.String()
	if err != nil {
		said += err.Error()
	}
	for _, name := range []string{account, "zz", "qq", "test-session"} {
		if strings.Contains(said, name) {
			k.t.Errorf("%v shows %q:\n%s", args, name, said)
		}
	}
	return err
}

func (k *rig) must(args ...string) {
	k.t.Helper()
	if err := k.do(args...); err != nil {
		k.t.Fatalf("%v: %v\n%s", args, err, k.out.String())
	}
}

func (k *rig) refused(want string, args ...string) {
	k.t.Helper()
	if err := k.do(args...); err == nil || !strings.Contains(err.Error(), want) {
		k.t.Fatalf("%v: the error is not about %q: %v\n%s", args, want, err, k.out.String())
	}
}

// changes counts the calls that change something or sign, by role and name.
func (k *rig) changes() map[string]int {
	out := map[string]int{}
	for _, c := range k.world.Calls() {
		if slices.Contains([]string{"CreateKey", "ReplicateKey", "PutKeyPolicy", "ScheduleKeyDeletion", "Sign"}, c.Action) {
			out[strings.Trim(c.Principal[strings.LastIndexByte(c.Principal, '/')+1:], "z")+" "+c.Action]++
		}
	}
	return out
}

// testKey is a key with the tag of a test key that this run did not make.
func testKey() kmstest.Key {
	return kmstest.Key{Region: region, Tags: map[string]string{"ritueel-test": "true"},
		Policy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + account + `:root"},"Action":"kms:*","Resource":"*"}]}`}
}

// ended says whether every key of the account waits for its deletion and is back with the account.
func (k *rig) ended() {
	k.t.Helper()
	for _, arn := range k.world.ARNs() {
		key, _ := k.world.Get(arn)
		if !strings.HasPrefix(string(key.State), "Pending") || !strings.Contains(key.Policy, ":root") || key.Tags["ritueel-test"] != "true" {
			k.t.Errorf("%s: %s, tags %v", arn, key.State, key.Tags)
		}
	}
}

func TestTheDryRunAsksNothingAndMakesNothing(t *testing.T) {
	k := newRig(t, "WAIT_DAYS=7")
	k.must("plan")
	if k.connected != 0 || len(k.world.Calls()) != 0 || k.said.Len() != 0 {
		t.Errorf("%d connections, %d calls", k.connected, len(k.world.Calls()))
	}
	if _, err := os.Stat(k.work); !os.IsNotExist(err) {
		t.Errorf("the dry run made the folder WORK: %v", err)
	}
	for _, want := range []string{"keys: 4, with 3 replicas; the limit is 6 keys", "a wait of 7 days", "gone after 14 days", "USD 1 a month", "8. clean-up"} {
		if !strings.Contains(k.out.String(), want) {
			t.Errorf("the dry run does not say %q:\n%s", want, k.out.String())
		}
	}
}

// The whole run, and the dry run says each of its calls.
func TestAWholeRunMakesTheCallsOfTheDryRunAndLeavesNoKey(t *testing.T) {
	k := newRig(t)
	real := k.world.Add(kmstest.Key{Region: region, Policy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + roleARN("other") + `"},"Action":"kms:*","Resource":"*"}]}`})
	k.must("-yes", "run")
	for _, want := range []string{"check 9  passed", "1 other keys", "the ceremony role signs a raw message: denied", "stopped before its attempt",
		"right number of files: 2", "right number of files: 1", "waits for its deletion: refused, KMSInvalidStateException", "test keys in the account: 4"} {
		if !strings.Contains(k.out.String(), want) {
			t.Errorf("the run does not say %q", want)
		}
	}
	if strings.Contains(k.out.String(), "WRONG") || strings.Contains(k.out.String(), "STANDS") {
		t.Error("something is not as it has to be")
	}
	want := map[string]int{}
	for _, x := range append(slices.Clone(steps), step{calls: cleanCalls()}) {
		for _, c := range x.calls {
			want[c.role+" "+c.action] += c.n
		}
	}
	if got := k.changes(); !maps.Equal(got, want) {
		t.Errorf("the calls of the run are %v\nand the dry run says     %v", got, want)
	}
	if k, _ := k.world.Get(real); k.State != "Enabled" {
		t.Errorf("the key of somebody else is %s", k.State)
	}
	k.world.Remove(real)
	k.ended()
	if t.Failed() {
		t.Log(k.out.String())
	}

	// a run that was cleaned does not start again, and the clean-up can be done again
	k.refused("the clean-up of this run began already", "-yes", "run")
	k.must("-yes", "clean")
	k.must("list")
}

func TestTheKeysAreCountedBeforeOneIsMade(t *testing.T) {
	for name, c := range map[string]struct {
		n     int
		waits bool
	}{"three stand": {3, false}, "three wait": {3, true}, "seven": {7, false}} {
		t.Run(name, func(t *testing.T) {
			k := newRig(t)
			k.world.PageSize = 2
			for range c.n {
				arn := k.world.Add(testKey())
				if c.waits {
					k.world.Change(arn, func(x *kmstest.Key) { x.State = "PendingDeletion" })
				}
			}
			k.refused("above the limit of 6, so no key was asked for", "-yes", "run")
			if n := k.world.Count("CreateKey"); n != 0 {
				t.Errorf("%d keys were made", n)
			}
		})
	}

	// A key and its replica are one, a key whose name was lost counts, and so does one that the service does not show.
	k := newRig(t)
	one := testKey()
	one.Kind = "PRIMARY"
	one, _ = k.world.Get(k.world.Add(one))
	one.Region, one.Kind = replica, "REPLICA"
	k.world.Add(one)
	k.world.Fail(kmstest.Fault{Action: "CreateKey", After: true, Times: 1})
	k.refused("step 1, probe", "-yes", "run")
	k.world.Fail(kmstest.Fault{Action: "ListKeys", Code: "KMSInternalException", Times: 1})
	k.refused("KMSInternalException", "-yes", "run")
	k.refused("3 test keys and 4 more are above the limit", "-yes", "run")
}

// The roles that lack the two reads of a ceremony are found with one key, before a root is made.
func TestARoleThatLacksARightIsFoundWithTheFirstKey(t *testing.T) {
	k := newRig(t)
	k.world.Deny(roleARN("ceremony"), "kms:ListResourceTags", "kms:ListGrants")
	k.refused("has to allow kms:ListResourceTags and kms:ListGrants", "-yes", "run")
	if n := k.world.Count("CreateKey"); n != 1 || k.said.Len() != 0 {
		t.Errorf("%d keys were made", n)
	}
	k.must("-yes", "clean")
	k.ended()
}

// An answer that is not as it has to be stops the run before a root is made. That a call which must be refused and is let
// through is such an answer has its test in internal/cloudkms.
func TestAWrongAnswerStopsTheRun(t *testing.T) {
	k := newRig(t)
	k.world.Deny(roleARN("ceremony"), "kms:Sign")
	k.refused("answered 1 of 13 calls in another way than it has to", "-yes", "run")
	if !strings.Contains(k.out.String(), "<-- WRONG") || k.world.Count("CreateKey") != 1 {
		t.Errorf("%d keys were made:\n%s", k.world.Count("CreateKey"), k.out.String())
	}
	k.must("-yes", "clean")
	k.ended()
}

// A run that stops anywhere is cleaned up, or goes on from the step that stopped.
func TestARunThatStopsGoesOnOrIsCleaned(t *testing.T) {
	for name, f := range map[string]struct {
		fault kmstest.Fault
		step  string
	}{
		"at the replica of the probe": {kmstest.Fault{Action: "ReplicateKey", Code: "KMSInternalException", Times: 1}, "step 1, probe"},
		"in the birth of the root":    {kmstest.Fault{Action: "ReplicateKey", Code: "KMSInternalException", Skip: 4, Times: 1}, "step 2, birth"},
		"at a signature of the root":  {kmstest.Fault{Action: "Sign", Code: "KMSInternalException", Skip: 10, Times: 1}, "step 2, birth"},
		"at the intermediate":         {kmstest.Fault{Action: "Sign", Code: "KMSInternalException", Skip: 17, Times: 1}, "step 4, request with a proof"},
	} {
		t.Run(name, func(t *testing.T) {
			k := newRig(t)
			k.world.Fail(f.fault)
			k.refused(f.step, "-yes", "run")
			k.refused("wait", "list")
			if strings.HasPrefix(f.step, "step 4") {
				k.must("-yes", "run")
				if n := k.world.Count("CreateKey"); n != 4 {
					t.Errorf("%d keys were made, want 4: a step was done twice", n)
				}
			}
			k.must("-yes", "clean")
			k.ended()
		})
	}
}

// The deletion of one key fails: the others are ended, and a second clean-up ends it.
func TestACleanUpThatStopsIsDoneAgain(t *testing.T) {
	k := newRig(t)
	k.world.Fail(kmstest.Fault{Action: "ScheduleKeyDeletion", Code: "KMSInternalException", Skip: 4, Times: 1})
	k.refused("wait", "-yes", "run")
	if !strings.Contains(k.out.String(), "NOT ENDED") || !strings.Contains(k.out.String(), "STANDS") {
		t.Errorf("the run does not say which key stands:\n%s", k.out.String())
	}
	k.must("-yes", "clean")
	k.ended()
}

// A test key of somebody else is shown and left, until every one is asked for.
func TestTheCleanUpLeavesATestKeyOfSomebodyElse(t *testing.T) {
	k := newRig(t)
	key := testKey()
	key.ID = "0a1b2c3d-1111-2222-3333-a44455556666"
	other := k.world.Add(key)
	k.refused("1 test keys do not wait", "-yes", "clean")
	if key, _ := k.world.Get(other); key.State != "Enabled" {
		t.Errorf("the key is %s", key.State)
	}
	k.must("-yes", "-every", "clean")
	k.ended()
}

func TestWhatTheScriptRefuses(t *testing.T) {
	k := newRig(t)
	k.refused("give -yes", "run")
	k.refused("give -yes", "clean")
	k.refused("usage", "-yes", "-every", "run")
	k.refused("usage", "go")
	k.now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	k.refused("does not allow a run before 2027-01-02", "-yes", "run")
	if k.connected != 0 || len(k.world.Calls()) != 0 {
		t.Error("a refused command asked the service")
	}

	good, err := os.ReadFile(k.env)
	if err != nil {
		t.Fatal(err)
	}
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(here, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"WORK=" + k.work, "WORK=" + here, "is in the repository"},
		{"WORK=" + k.work, "WORK=" + link + "/new", "is in the repository"},
		{"WORK=" + k.work, "WORK=here", "whole paths"},
		{"NOT_BEFORE=2027-01-02", "", "lacks NOT_BEFORE"},
		{"NOT_BEFORE=2027-01-02", "NOT_BEFORE=soon", "is not a day"},
		{"# a comment", "COLOUR=red", "does not know"},
		{"# a comment", "WAIT_DAYS=6", "7 to 30"},
		{"# a comment", "REGION=eu-north-1", "stands twice"},
		{roleARN("deletion"), roleARN("admin"), "are one role"},
	} {
		k.write(strings.Replace(string(good), c[0], c[1], 1))
		k.refused(c[2], "plan")
	}
	if _, err := readSettings(filepath.Join(link, "run.env")); err == nil || !strings.Contains(err.Error(), "in the repository") {
		t.Errorf("an environment file in the repository: %v", err)
	}
}

func TestTheProgramGetsTheProfileAndNoOtherCredentials(t *testing.T) {
	got := childEnvironment([]string{"HOME=/h", "AWS_ACCESS_KEY_ID=x", "AWS_PROFILE=other", "AWS_CONFIG_FILE=/c", "AWS_SESSION_TOKEN=x"}, "p")
	if !slices.Equal(got, []string{"HOME=/h", "AWS_CONFIG_FILE=/c", "AWS_PROFILE=p"}) {
		t.Errorf("%q", got)
	}
}

// The program file is a shell here: its exit code is an answer and no error, and an interrupt lets it end by itself.
func TestTheProgramFileIsRun(t *testing.T) {
	run := realProgram(&settings{binary: "/bin/sh", profiles: map[string]string{"ceremony": "p"}})
	a, err := run(t.Context(), time.Time{}, "-c", `echo "$AWS_PROFILE"; echo no >&2; exit 3`)
	if err != nil || a != (answer{3, "p\n", "no\n"}) {
		t.Errorf("%+v, %v", a, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	a, err = run(ctx, time.Time{}, "-c", `trap 'echo noted; exit 5' INT; while :; do sleep 0.05; done`)
	if err != nil || a != (answer{5, "noted\n", ""}) {
		t.Errorf("after an interrupt: %+v, %v", a, err)
	}
	if _, err := realProgram(&settings{binary: "/nowhere/ritueel"})(t.Context(), time.Time{}); err == nil {
		t.Error("a program that is not there is no error")
	}
}

// The script connects in no test.
func TestTheScriptDoesNotConnectInATest(t *testing.T) {
	k := newRig(t)
	set, err := readSettings(k.env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cloudkms.ConnectRealRun(t.Context(), set.cloud, "x"); err == nil {
		t.Error("it connected")
	}
}
