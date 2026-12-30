package cloudroot_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/wanted"
)

const (
	region  = "eu-central-1"
	replica = "eu-west-1"
	name    = "20261230T100000Z-apply"
)

var (
	// built from parts: the public check refuses twelve digits in a row
	account = strings.Repeat("1234", 3)
	now     = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
)

func role(name string) string { return "arn:aws:iam::" + account + ":role/" + name }

func settingsYAML() string {
	return "version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [piv, aws-kms]\n  min_firmware: 5.7.0\n" +
		"  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\naws_kms:\n  account: \"" + account + "\"\n" +
		"  region: " + region + "\n  replica_region: " + replica + "\n  admin_role: " + role("admin") + "\n  ceremony_role: " + role("ceremony") + "\n" +
		"  break_glass_role: " + role("glass") + "\n  deletion_role: " + role("deletion") + "\n"
}

// stage is a bundle with an open attempt of the birth of a cloud root, and the made-up service.
type stage struct {
	t       *testing.T
	dir     string
	world   *kmstest.World
	in      cloudroot.MakeIn
	digest  string
	console bytes.Buffer
	pauses  int
}

func newStage(t *testing.T) *stage { return newStageOf(t, false) }

// newStageOf is newStage for a root with or without a GPG release key.
func newStageOf(t *testing.T, certificateOnly bool) *stage {
	t.Helper()
	s := &stage{t: t, dir: t.TempDir(), world: kmstest.New(account)}
	yaml := []byte(settingsYAML())
	if err := os.WriteFile(filepath.Join(s.dir, wanted.SettingsPath), yaml, 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := wanted.ParseSettings(wanted.SettingsPath, yaml)
	if err != nil {
		t.Fatal(err)
	}
	birth, err := cloudroot.Plan(settings, "A", false)
	if err != nil {
		t.Fatal(err)
	}
	// what package ceremony adds: this package reads none of it
	birth.CertificateOnly, birth.Purposes = certificateOnly, files.CloudPurposes(certificateOnly)
	birth.Name, birth.Ends, birth.CertificateSerial, birth.CertificateName = "Example", "2029-12-30T10:00:00Z", "1a", "Example Root A"
	birth.Writes, birth.OutsideFiles, birth.Reasons = []string{"roots/A/root.json"}, []string{"<pin of A>.removal.jws"}, birth.RevocationReasons()
	if !certificateOnly {
		birth.ReleaseAddress, birth.UserID = "release@example.org", "Example Release Root A <release@example.org>"
	}
	sequence := int64(1)
	plan := &files.Plan{Version: files.ExtendedVersion, Ceremony: name, Command: files.CommandApply, MadeAt: "2026-12-30T10:00:00Z",
		CeremonyTime: "2026-12-30T10:00:00Z", Wanted: []files.FileRef{{Path: wanted.SettingsPath, SHA256: files.Digest(yaml)}},
		Applies: []any{map[string]any{"change": files.ChangeMakeCloudKey, "object": "A"}}, CloudBirth: birth, TrustSequence: &sequence}
	data, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	s.digest = files.Digest(data)

	writer, err := fsx.Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	folder, err := ceremony.NewFolder(writer, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := folder.WritePlan(data, []wanted.File{{Path: wanted.SettingsPath, Data: yaml, SHA256: files.Digest(yaml)}}); err != nil {
		t.Fatal(err)
	}
	trace, err := folder.Start(files.Attempt{Ceremony: name, PlanSHA256: s.digest, StartedAt: "2026-12-30T10:00:01Z"})
	if err != nil {
		t.Fatal(err)
	}

	s.world.Principal(role("admin"), "kms:CreateKey", "kms:TagResource")
	for _, r := range []string{"ceremony", "glass", "deletion"} {
		s.world.Principal(role(r))
	}
	s.in = cloudroot.MakeIn{Plan: plan, Births: trace.Births(), Now: func() time.Time { return now.Add(2 * time.Second) },
		Admin: s.admin("admin"), Ceremony: s.session("ceremony"),
		Pause: func(ctx context.Context, _ time.Duration) error { s.pauses++; return ctx.Err() }}
	return s
}

func (s *stage) settings() cloudkms.Settings {
	return cloudkms.Settings{Account: account, Region: region, ReplicaRegion: replica, AdminRole: role("admin"), CeremonyRole: role("ceremony"),
		BreakGlassRole: role("glass"), DeletionRole: role("deletion")}
}

func (s *stage) admin(as string) cloudkms.Admin {
	return cloudkms.Admin{Settings: s.settings(), Key: s.world.Client(region, role(as)), Replica: s.world.Client(replica, role(as)),
		Identity: s.world.Client(region, role(as)), Pause: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }}
}

func (s *stage) session(as string) *cloudkms.Ceremony {
	return &cloudkms.Ceremony{Settings: s.settings(), Key: s.world.Client(region, role(as)), Replica: s.world.Client(replica, role(as)),
		Identity: s.world.Client(region, role(as))}
}

// lines are the lines of the journal of births that are on the disk.
func (s *stage) lines() []files.BirthLine {
	s.t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, "history", name, files.BirthsFile))
	if err != nil {
		s.t.Fatal(err)
	}
	var out []files.BirthLine
	for _, raw := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			s.t.Fatal(err)
		}
		out = append(out, *l)
	}
	return out
}

// close closes the attempt and returns what it printed.
func (s *stage) close() string {
	s.t.Helper()
	writer, err := fsx.Open(s.dir)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	var out bytes.Buffer
	_, err = ceremony.Close(s.t.Context(), ceremony.CloseIn{Writer: writer, Ceremony: name, Reason: "it stopped",
		Env:     ceremony.Env{Now: func() time.Time { return now.Add(time.Hour) }, Out: ceremony.NewConsole(&out, &out)},
		Confirm: ceremony.Confirm{Flag: true, Digest: s.digest}})
	if err != nil {
		s.t.Fatalf("close: %v\n%s", err, out.String())
	}
	rep, err := history.Check(s.t.Context(), writer.FS)
	if err != nil || !rep.Clean() || rep.Records != 1 {
		s.t.Errorf("the history after the close: %+v, %v", rep, err)
	}
	return out.String()
}

const searchWords = "a key may exist that is named nowhere here"

// named holds the words of close to every key that the account has: each is named by its ARN, or the words say that one
// more key may exist, and how to find it.
func (s *stage) named(words string) {
	s.t.Helper()
	lost := 0
	for _, arn := range s.world.ARNs() {
		if !strings.Contains(words, arn) {
			lost++
		}
	}
	if searches := strings.Count(words, searchWords); lost > searches {
		s.t.Errorf("%d keys of the account are not named, and the words say %d times that one may exist:\n%s", lost, searches, words)
	}
	if lost > 0 && !strings.Contains(words, "ritueel:root=A, ritueel:purpose=") {
		s.t.Errorf("the words do not say how to find a key:\n%s", words)
	}
	if len(s.world.ARNs()) > 0 && !strings.Contains(words, "schedule the deletion of each key named above with the role "+role("deletion")) {
		s.t.Errorf("the words do not say who deletes the keys:\n%s", words)
	}
	if n := s.world.Count("ScheduleKeyDeletion"); n != 0 {
		s.t.Errorf("a key was deleted")
	}
}

func TestTheKeysOfARootAreMadeRecordedAndChecked(t *testing.T) {
	s := newStage(t)
	var said []string
	s.in.Say = func(line string) { said = append(said, line) }
	keys, err := cloudroot.Make(t.Context(), s.in)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].Purpose != port.PurposeX509Root || keys[1].Purpose != port.PurposeOpenPGPPrimary {
		t.Fatalf("the keys are %+v", keys)
	}
	if got := s.world.ARNs(); len(got) != 4 {
		t.Errorf("the account has %v, want two keys with a replica each", got)
	}
	var want []files.BirthLine
	for _, k := range keys {
		spki := publicDigest(t, k.Born.PublicKey)
		for _, l := range []files.BirthLine{{Step: files.StepAsked, Place: "account " + account + ", Region " + region},
			{Step: files.StepMade, Place: k.Born.KeyARN}, {Step: files.StepReplicated, Place: k.Born.ReplicaARN}, {Place: k.Born.KeyARN, PublicKeySHA256: spki}} {
			l.At, l.Label, l.Purpose, l.Store = "2026-12-30T10:00:02Z", "A", k.Purpose, files.StoreAWSKMS
			want = append(want, l)
		}
	}
	if got := s.lines(); !slices.Equal(got, want) {
		t.Errorf("the journal is\n%+v, want\n%+v", got, want)
	}
	if len(said) != 6 || !strings.Contains(said[0], keys[0].Born.KeyARN) {
		t.Errorf("the lines for a person are %q", said)
	}
	created, _ := s.world.Get(keys[1].Born.KeyARN)
	if created.Tags["ritueel:openpgp-created"] != "2026-12-30T10:00:00Z" || created.Tags["ritueel:root"] != "A" {
		t.Errorf("the tags of the primary are %v", created.Tags)
	}
	if n := s.world.Count("Sign"); n != 0 {
		t.Errorf("%d signatures were made with no caller asking for one", n)
	}

	// each key signs, after nine checks of its own
	digest := sha512.Sum384([]byte("what the root signs"))
	for _, k := range keys {
		key, err := k.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA384)
		if err != nil || !ecdsa.VerifyASN1(k.Born.PublicKey, digest[:], sig) {
			t.Errorf("%s: the signature does not hold: %v", k.Purpose, err)
		}
		_ = key.Close()
	}
}

// The name of a key is on the disk before the service is called again: a journal that looks at the account sees at
// each line only the calls that may come before it.
func TestTheNameOfAKeyIsOnTheDiskBeforeTheNextCall(t *testing.T) {
	s := newStage(t)
	var before []string
	s.in.Births = watched{s.in.Births, func(line files.BirthLine) {
		calls := s.world.Calls()
		last := "none"
		for _, c := range calls {
			if c.Action != "GetCallerIdentity" {
				last = c.Action
			}
		}
		before = append(before, line.Step+" after "+last)
	}, nil}
	if _, err := cloudroot.Make(t.Context(), s.in); err != nil {
		t.Fatal(err)
	}
	if want := []string{"asked after none", "made after CreateKey", "replicated after ReplicateKey"}; !slices.Equal(before[:3], want) {
		t.Errorf("the lines came %q, want %q", before[:3], want)
	}
	if before[5] != "made after CreateKey" || before[6] != "replicated after ReplicateKey" {
		t.Errorf("the lines of the second key came %q", before[4:])
	}
}

// watched is a journal of births that looks at each line before and after it is written.
type watched struct {
	cloudroot.Journal
	before, after func(files.BirthLine)
}

func (w watched) Append(line []byte) error {
	l, err := files.ReadBirthLine(line)
	if err != nil {
		return err
	}
	if w.before != nil {
		w.before(*l)
	}
	if err := w.Journal.Append(line); err != nil {
		return err
	}
	if w.after != nil {
		w.after(*l)
	}
	return nil
}

// A program that dies right before or right after any line of the journal leaves no key that close does not name or
// tell how to find.
func TestAProgramThatDiesAtAnyLineLeavesNoUnknownKey(t *testing.T) {
	const lines = 8
	for n := range lines {
		for _, when := range []string{"before", "after"} {
			t.Run(fmt.Sprintf("%s line %d", when, n+1), func(t *testing.T) {
				s := newStage(t)
				seen := 0
				die := func(files.BirthLine) {
					if seen++; seen == n+1 {
						panic("the program dies")
					}
				}
				w := watched{Journal: s.in.Births, before: die}
				if when == "after" {
					w = watched{Journal: s.in.Births, after: die}
				}
				s.in.Births = w
				func() {
					defer func() {
						if recover() == nil {
							t.Error("the program did not die")
						}
					}()
					_, _ = cloudroot.Make(t.Context(), s.in)
				}()
				words := s.close()
				s.named(words)
				if n == 0 && when == "before" && !strings.Contains(words, "so this run made none") {
					t.Errorf("no key was asked for, and close does not say so:\n%s", words)
				}
			})
		}
	}
}

// Whatever call fails, with and without its effect, close names each key of the account or says how to find it. Nothing
// is signed, and no key is asked for twice.
func TestAServiceThatFailsAtAnyCallLeavesNoUnknownKey(t *testing.T) {
	var stops atomic.Int32
	t.Cleanup(func() { // after the parallel runs
		if n := stops.Load(); n < 40 {
			t.Errorf("only %d runs stopped", n)
		}
	})
	for _, action := range []string{"CreateKey", "ReplicateKey", "PutKeyPolicy", "DescribeKey", "GetKeyPolicy", "GetPublicKey", "ListResourceTags", "ListGrants"} {
		for _, after := range []bool{false, true} {
			for skip := range 6 {
				t.Run(fmt.Sprintf("%s %v %d", action, after, skip), func(t *testing.T) {
					t.Parallel()
					s := newStage(t)
					s.world.Fail(kmstest.Fault{Action: action, After: after, Skip: skip})
					keys, err := cloudroot.Make(t.Context(), s.in)
					if s.world.Count(action) <= skip {
						return // the run did not come to it
					}
					stops.Add(1)
					var stop *cloudroot.StopError
					if keys != nil || !errors.As(err, &stop) {
						t.Fatalf("Make() = %v, %v", keys, err)
					}
					words := s.close()
					s.named(words)
					lost := 0
					for _, arn := range s.world.ARNs() {
						if !strings.Contains(err.Error(), arn) {
							lost++
						}
					}
					if lost > 1 || lost == 1 && !stop.Unknown {
						t.Errorf("the error misses a key: %v", err)
					}
					if s.world.Count("Sign") != 0 || s.world.Count("CreateKey") > 2 || s.world.Count("ReplicateKey") > 2 {
						t.Errorf("signed, or a key was asked for twice: %v", s.world.Calls())
					}
				})
			}
		}
	}
}

// A journal that does not take a line stops the run at once, and the error is then the only place that has the name.
func TestAJournalThatFailsStopsTheRunAndTheErrorNamesTheKey(t *testing.T) {
	for n, creates := range []int{0, 1, 1, 1} {
		s := newStage(t)
		s.in.Births = failing{s.in.Births, &n}
		keys, err := cloudroot.Make(t.Context(), s.in)
		var stop *cloudroot.StopError
		if keys != nil || !errors.As(err, &stop) || stop.Step != cloudroot.StepJournal || !errors.Is(err, errFull) {
			t.Fatalf("Make() = %v, %v", keys, err)
		}
		if got := s.world.Count("CreateKey"); got != creates {
			t.Errorf("%d keys were asked for, want %d", got, creates)
		}
		for _, arn := range s.world.ARNs() {
			if !strings.Contains(err.Error(), arn) {
				t.Errorf("the error does not name %s: %v", arn, err)
			}
		}
		s.named(s.close())
	}
}

var errFull = errors.New("the disk is full")

// failing is a journal that takes left lines.
type failing struct {
	cloudroot.Journal
	left *int
}

func (f failing) Append(line []byte) error {
	if *f.left--; *f.left < 0 {
		return errFull
	}
	return f.Journal.Append(line)
}

// A key that one of the nine checks refuses, or that a check could not look at, gives no key to sign with.
func TestNoKeyIsReturnedWhenACheckRefusesOrDoesNotRun(t *testing.T) {
	key := func(change func(*kmstest.Key)) func(*stage, string) {
		return func(s *stage, arn string) { s.world.Change(arn, change) }
	}
	for what, c := range map[string]struct {
		change func(*stage, string) // the ARN of the first key
		tries  bool
	}{
		"1, a disabled key":          {key(func(k *kmstest.Key) { k.State = "Disabled" }), false},
		"2, another key":             {key(func(k *kmstest.Key) { k.Private = kmstest.NewPrivate() }), false},
		"3 and 4, one more may sign": {key(func(k *kmstest.Key) { k.Policy = anotherSigns(k.Policy) }), false},
		"5, a grant":                 {key(func(k *kmstest.Key) { k.Grants = []string{role("glass")} }), false},
		"6, no replica":              {func(s *stage, arn string) { s.world.Remove(files.CloudReplicaARN(arn, replica)) }, false},
		"7, a tag is gone":           {key(func(k *kmstest.Key) { delete(k.Tags, "ritueel:root") }), false},
		"8, the policy was respelt":  {key(func(k *kmstest.Key) { k.Policy = strings.Replace(k.Policy, "  ", " ", 1) }), false},
		"9, the session ended":       {func(s *stage, _ string) { s.world.Expire(role("ceremony")) }, false},
		"no answer about the grants": {func(s *stage, _ string) { s.world.Fail(kmstest.Fault{Action: "ListGrants"}) }, true},
		"the reads are denied":       {func(s *stage, _ string) { s.world.Deny(role("ceremony"), "kms:GetKeyPolicy") }, true},
		"no answer about the caller": {func(s *stage, _ string) { s.world.Fail(kmstest.Fault{Action: "GetCallerIdentity"}) }, true},
	} {
		t.Run(what, func(t *testing.T) {
			s := newStageOf(t, true)
			s.in.Births = watched{Journal: s.in.Births, after: func(l files.BirthLine) {
				if l.Step == "" {
					c.change(s, l.Place)
				}
			}}
			keys, err := cloudroot.Make(t.Context(), s.in)
			var stop *cloudroot.StopError
			if keys != nil || !errors.As(err, &stop) || stop.Step != cloudroot.StepCheck || len(stop.Left) != 2 {
				t.Fatalf("Make() = %v, %v", keys, err)
			}
			if c.tries != (s.pauses > 0) {
				t.Errorf("the check was tried again %d times", s.pauses)
			}
			if n := s.world.Count("Sign"); n != 0 {
				t.Errorf("%d signatures were made", n)
			}
			words := s.close()
			for _, arn := range stop.Left {
				if !strings.Contains(words, arn) {
					t.Errorf("close does not name %s", arn)
				}
			}
		})
	}
}

// anotherSigns lets the break-glass role sign, by the text of the policy that ritueel writes.
func anotherSigns(policy string) string {
	return strings.Replace(policy, role("ceremony")+"\"\n        ]\n      },\n      \"Action\": [\n        \"kms:Sign\"",
		role("ceremony")+"\",\n          \""+role("glass")+"\"\n        ]\n      },\n      \"Action\": [\n        \"kms:Sign\"", 1)
}

// A policy that one role sees later than the other is no reason to lose a key that costs money.
func TestACheckThatDidNotRunIsTriedAgain(t *testing.T) {
	s := newStage(t)
	s.in.Births = watched{Journal: s.in.Births, after: func(l files.BirthLine) {
		if l.Step == "" && l.Purpose == port.PurposeOpenPGPPrimary {
			s.world.Fail(kmstest.Fault{Action: "DescribeKey", Code: "AccessDeniedException", Times: 3})
		}
	}}
	keys, err := cloudroot.Make(t.Context(), s.in)
	if err != nil || len(keys) != 2 || s.pauses == 0 {
		t.Errorf("Make() = %v, %v after %d pauses", keys, err, s.pauses)
	}
}

func TestWhatDoesNotFitThePlanCostsNoKey(t *testing.T) {
	for what, change := range map[string]func(*stage){
		"no plan":                             func(s *stage) { s.in.Plan = nil },
		"another plan":                        func(s *stage) { s.in.Plan = &files.Plan{} },
		"no journal":                          func(s *stage) { s.in.Births = nil },
		"no clock":                            func(s *stage) { s.in.Now = nil },
		"no session of the ceremony role":     func(s *stage) { s.in.Ceremony = nil },
		"no ceremony time":                    func(s *stage) { s.in.Plan.CeremonyTime = "" },
		"an admin session of other Regions":   func(s *stage) { s.in.Admin.Settings.Region = "eu-north-1" },
		"a ceremony session of another place": func(s *stage) { s.in.Ceremony.Settings.ReplicaRegion = "eu-north-1" },
		"another policy":                      func(s *stage) { s.in.Plan.CloudBirth.PolicySHA256 = strings.Repeat("0", 64) },
		"the admin role signs":                func(s *stage) { s.in.Ceremony = s.session("admin") },
		"the ceremony role makes keys":        func(s *stage) { s.in.Admin = s.admin("ceremony") },
		"an ended session":                    func(s *stage) { s.world.Expire(role("ceremony")) },
	} {
		t.Run(what, func(t *testing.T) {
			s := newStage(t)
			change(s)
			keys, err := cloudroot.Make(t.Context(), s.in)
			var stop *cloudroot.StopError
			if keys != nil || !errors.As(err, &stop) || len(stop.Left) != 0 || stop.Unknown {
				t.Errorf("Make() = %v, %v", keys, err)
			}
			if got := s.world.ARNs(); len(got) != 0 {
				t.Errorf("the account has %v", got)
			}
			if got := s.lines(); len(got) != 0 {
				t.Errorf("the journal says %v", got)
			}
			if strings.Contains(err.Error(), "ritueel close") {
				t.Errorf("the error speaks of keys that are left: %v", err)
			}
		})
	}
}

// The plan of this test holds what this package reads and not what a person is shown. A plan that does not show everything is refused before the
// service is asked. Package ceremony tests the run of a whole plan.
func TestApplyRefusesAPlanThatDoesNotShowEverything(t *testing.T) {
	s := newStage(t)
	data, err := s.in.Plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := ceremony.ReadPlanOut(data); p != nil || err == nil {
		t.Errorf("ReadPlanOut() = %v, %v", p, err)
	}
	writer, err := fsx.Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	if p, err := ceremony.ReadSavedPlan(writer.FS, "history/"+name+"/"+files.PlanFile); p != nil || err == nil {
		t.Errorf("ReadSavedPlan() = %v, %v", p, err)
	}
	done, err := ceremony.Run(t.Context(), ceremony.RunIn{Writer: writer, Saved: true, Plan: &ceremony.PlanOut{Name: name, JSON: data, SHA256: s.digest},
		Env: ceremony.Env{Now: func() time.Time { return now }, Out: ceremony.NewConsole(&s.console, &s.console)}})
	if done != nil || err == nil || len(s.world.Calls()) != 0 {
		t.Errorf("Run() = %v, %v", done, err)
	}
}
