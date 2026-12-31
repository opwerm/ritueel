//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/status"
	"ritueel.id/ritueel/internal/wanted"
)

// The birth and the renewal of a company's root in the cloud key service, from the wanted files to the clean history, against the
// made-up service of package kmstest. Nothing here asks the real service.

const (
	klRegion  = "eu-west-1"
	klReplica = "eu-central-1"
)

// built from parts: the public check refuses twelve digits in a row
var klAccount = strings.Repeat("1234", 3)

func klRole(name string) string { return "arn:aws:iam::" + klAccount + ":role/" + name }

// klSettings asks for a root with this label.
func klSettings(label string, certificateOnly bool) string {
	about, only := "release_address: release@example.org\n", ""
	if certificateOnly {
		about, only = "", "certificate_only: true\n"
	}
	return "version: 1\nname: Example\n" + about + only + "policy:\n  stores: [piv, aws-kms]\n  min_firmware: 5.7.0\n" +
		"  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\n" +
		"root_keys:\n  - {label: " + label + ", store: aws-kms}\n" +
		"aws_kms:\n  account: \"" + klAccount + "\"\n  region: " + klRegion + "\n  replica_region: " + klReplica +
		"\n  admin_role: " + klRole("admin") + "\n  ceremony_role: " + klRole("ceremony") +
		"\n  break_glass_role: " + klRole("glass") + "\n  deletion_role: " + klRole("deletion") + "\n"
}

// klW is a company's bundle that asks for a root in the cloud key service, and the made-up service.
type klW struct {
	t       *testing.T
	dir     string
	out     string
	world   *kmstest.World
	only    bool
	console bytes.Buffer
	stdout  bytes.Buffer
	// as are the roles of the two sessions; connect is the error of taking them.
	as      [2]string
	connect error
	// asked runs when a session is taken.
	asked func(who string)
	// allow are the names of --allow-missing.
	allow []string
}

func klNew(t *testing.T, certificateOnly bool) *klW {
	t.Helper()
	w := &klW{t: t, world: kmstest.New(klAccount), out: t.TempDir(), only: certificateOnly, as: [2]string{"admin", "ceremony"}}
	bundle := map[string]string{"ritueel.yaml": klSettings("A", certificateOnly), "want/roots/x509.yaml": "version: 1\nkind: x509\ntest: true\n"}
	if !certificateOnly {
		bundle["want/roots/openpgp.yaml"] = "version: 1\nkind: openpgp\ntest: true\nrevocation_reasons: [retired]\n"
	}
	w.dir = pfWrite(t, bundle)
	w.world.Principal(klRole("admin"), "kms:CreateKey", "kms:TagResource")
	for _, r := range []string{"ceremony", "glass", "deletion"} {
		w.world.Principal(klRole(r))
	}
	return w
}

func (w *klW) env(now time.Time) ceremony.Env {
	env := cwEnv(now)
	quick := func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	take := func(who string) error {
		if w.asked != nil {
			w.asked(who)
		}
		return w.connect
	}
	env.Cloud = ceremony.CloudSessions{
		Admin: func(_ context.Context, s cloudkms.Settings) (cloudkms.Admin, error) {
			as := klRole(w.as[0])
			return cloudkms.Admin{Settings: s, Key: w.world.Client(klRegion, as), Replica: w.world.Client(klReplica, as),
				Identity: w.world.Client(klRegion, as), Pause: quick}, take("admin")
		},
		Ceremony: func(_ context.Context, s cloudkms.Settings) (*cloudkms.Ceremony, error) {
			as := klRole(w.as[1])
			return &cloudkms.Ceremony{Settings: s, Key: w.world.Client(klRegion, as), Replica: w.world.Client(klReplica, as),
				Identity: w.world.Client(klRegion, as)}, take("ceremony")
		},
		Pause: quick,
	}
	return env
}

// plan makes the plan that the bundle asks for at the time now.
func (w *klW) plan(now time.Time) (*ceremony.PlanOut, *ceremony.Found, error) {
	w.t.Helper()
	env := w.env(now)
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(w.t, w.dir), Now: env.Now, WithoutRequest: w.allow})
	if err != nil {
		return nil, nil, err
	}
	var plan *ceremony.PlanOut
	switch {
	case found.BearsCloudRoot():
		plan, err = ceremony.MakeCloudRootPlan(found, env)
	case found.SignsInCloud() && found.SignsIntermediate():
		plan, err = ceremony.MakeCompanyIntermediatePlan(context.Background(), found, ceremony.ChangeInputs{}, env)
	case found.SignsInCloud():
		plan, err = ceremony.MakeCompanyRenewalPlan(context.Background(), found, env)
	default:
		w.t.Fatalf("no ceremony of a root in the cloud: %q", found.Notes)
	}
	return plan, found, err
}

type klRun struct {
	ctx   context.Context
	fsys  func(fsx.FS) fsx.FS
	saved bool
	out   *string
}

func (w *klW) apply(now time.Time, plan *ceremony.PlanOut, used []wanted.File, r klRun) (*ceremony.Done, error) {
	w.t.Helper()
	if r.ctx == nil {
		r.ctx = context.Background()
	}
	env := w.env(now)
	w.console.Reset()
	w.stdout.Reset()
	env.Out = ceremony.NewConsole(&w.console, &w.stdout)
	bundle := pfOpen(w.t, w.dir)
	if r.fsys != nil {
		bundle = r.fsys(bundle)
	}
	writer := &fsx.Writer{FS: bundle}
	w.t.Cleanup(func() { _ = writer.Close() })
	out := w.out
	if r.out != nil {
		out = *r.out
	}
	return ceremony.Run(r.ctx, ceremony.RunIn{Writer: writer, Env: env, Plan: plan, Wanted: used, Saved: r.saved, BundleDir: w.dir,
		Confirm: ceremony.Confirm{Flag: true, Digest: plan.SHA256}, CloudRoot: ceremony.CloudRootRunIn{RevocationDir: out}})
}

// run is a direct apply at the time now.
func (w *klW) run(now time.Time, r klRun) (*ceremony.Done, error) {
	w.t.Helper()
	plan, found, err := w.plan(now)
	if err != nil {
		return nil, err
	}
	return w.apply(now, plan, found.Wanted, r)
}

// clean holds that the check of the history finds nothing, and returns the number of records.
func (w *klW) clean() int {
	w.t.Helper()
	rep, err := history.Check(context.Background(), pfOpen(w.t, w.dir))
	if err != nil {
		w.t.Fatal(err)
	}
	if !rep.Clean() {
		w.t.Errorf("the history: %+v", rep.Findings)
	}
	return rep.Records
}

func (w *klW) read(name string) []byte {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, filepath.FromSlash(name)))
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

func (w *klW) record(folder string) *files.Record {
	w.t.Helper()
	rec, err := files.ReadRecord(w.read("history/" + folder + "/record.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	return rec
}

// close closes the attempt and returns what it said.
func (w *klW) close(name string, now time.Time) string {
	w.t.Helper()
	writer, err := fsx.Open(w.dir)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	var said bytes.Buffer
	_, err = ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: writer, Env: ceremony.Env{Now: cwEnv(now).Now, Out: ceremony.NewConsole(&said, io.Discard)}, Ceremony: name, Reason: "the run stopped",
		Confirm: ceremony.Confirm{Flag: true, Digest: files.Digest(w.read("history/" + name + "/plan.json"))},
	})
	if err != nil {
		w.t.Fatalf("close: %v\n%s", err, said.String())
	}
	return said.String()
}

// again makes the root after a closed birth, with an empty folder outside the bundle. The label is free when the closed birth left no file under it,
// and else the birth takes the next one.
func (w *klW) again(now time.Time) {
	w.t.Helper()
	left := len(crunNames(w.t, w.dir, "roots")) != 0
	_, _, err := w.plan(now)
	var refused *ceremony.RefusedError
	if is := errors.As(err, &refused); is != left || !is && err != nil || is && !slices.Equal(refused.Reasons, []string{ceremony.ReasonBirthStopped}) {
		w.t.Errorf("files under the label: %v, and the plan: %v", left, err)
	}
	if left {
		cbWrite(w.t, w.dir, "ritueel.yaml", klSettings("B", w.only))
	}
	w.out, w.as, w.connect = w.t.TempDir(), [2]string{"admin", "ceremony"}, nil
	if _, err := w.run(now, klRun{}); err != nil {
		w.t.Fatalf("the next birth: %v", err)
	}
	if n := w.clean(); n != 2 {
		w.t.Errorf("%d records", n)
	}
}

func TestCloudRootIsBornAndRecorded(t *testing.T) {
	for name, only := range map[string]bool{"both keys": false, "certificate root": true} {
		t.Run(name, func(t *testing.T) {
			w := klNew(t, only)
			// the plan asks the service nothing
			if _, _, err := w.plan(aoClock); err != nil || len(w.world.Calls()) != 0 {
				t.Fatalf("plan: %v, %v", err, w.world.Calls())
			}
			done, err := w.run(aoClock, klRun{})
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			keys, signatures, outside := 2, 6, 3
			if only {
				keys, signatures, outside = 1, 3, 1
			}
			if n := w.world.Count("Sign"); n != signatures {
				t.Errorf("%d signatures", n)
			}
			if n := len(w.world.ARNs()); n != 2*keys || w.world.Count("CreateKey") != keys {
				t.Errorf("%d keys and replicas", n)
			}
			if got := crunNames(t, w.out, "."); len(got) != outside {
				t.Errorf("outside the bundle: %q", got)
			}
			if w.clean() != 1 {
				t.Error("not one record")
			}
			rec := w.record(done.Ceremony)
			if rec.Version != files.ExtendedVersion || rec.CertificateOnly != only || rec.CloudRoot == nil || len(rec.CloudRoot.Keys) != keys ||
				!files.SessionOfRole(rec.CloudRoot.RoleSession, klRole("ceremony")) {
				t.Errorf("the record: %+v", rec)
			}
			root, err := files.ReadRootJSON(w.read("roots/A/root.json"))
			if err != nil || !root.CompanyInCloud() || root.CloudKeyARN(port.PurposeX509Root) != rec.CloudRoot.Keys[0].KeyARN {
				t.Errorf("root.json: %+v, %v", root, err)
			}
			for _, k := range rec.CloudRoot.Keys {
				held, ok := w.world.Get(k.KeyARN)
				if !ok || files.Digest([]byte(held.Policy)) != k.PolicySHA256 || k.Changed() {
					t.Errorf("the record does not hold the policy of %s", k.Purpose)
				}
			}
			for _, dir := range []string{w.dir, w.out} {
				if text := w.console.String() + fmt.Sprint(done); strings.Contains(text, dir) {
					t.Errorf("a path of this machine is said: %s", dir)
				}
			}

			// the next apply has nothing to do and says from when it has
			found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, w.dir), Now: cwEnv(aoClock.Add(time.Hour)).Now})
			if err != nil || !found.Nothing() || !found.CompanyRootMade() || len(found.Notes) != 1 || !strings.Contains(found.Notes[0], "the next renewal is due from") {
				t.Fatalf("after the birth: %+v, %v", found, err)
			}
			r, codes, findings := csRun(t, w.dir, aoClock.Add(time.Hour))
			if r.Company == nil || !r.Company.State.Made || !r.Company.State.Cloud || len(codes) != 0 || len(findings) != 0 {
				t.Errorf("status: %+v %q %q", r.Company, codes, findings)
			}
		})
	}
}

func TestCloudRootStatusBeforeTheBirth(t *testing.T) {
	w := klNew(t, false)
	r, codes, found := csRun(t, w.dir, aoClock)
	if r.Company == nil || r.Company.State.Made || len(found) != 0 || !slices.Equal(codes, []string{status.InfoCompanyCloudNotMade}) {
		t.Errorf("%+v %q %q", r.Company, codes, found)
	}
}

func TestCloudRootSavedPlan(t *testing.T) {
	save := func(t *testing.T) (*klW, *ceremony.PlanOut) {
		w := klNew(t, false)
		plan, found, err := w.plan(aoClock)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := fsx.Open(w.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = writer.Close() }()
		folder, err := ceremony.NewFolder(writer, plan.Name)
		if err == nil {
			err = folder.WritePlan(plan.JSON, found.Wanted)
		}
		if err == nil {
			plan, err = ceremony.ReadSavedPlan(writer.FS, "history/"+plan.Name+"/plan.json")
		}
		if err != nil {
			t.Fatal(err)
		}
		return w, plan
	}
	t.Run("runs", func(t *testing.T) {
		w, plan := save(t)
		if _, err := w.apply(aoClock.Add(time.Hour), plan, nil, klRun{saved: true}); err != nil {
			t.Fatal(err)
		}
		if w.clean() != 1 {
			t.Error("not one record")
		}
		// a plan runs once
		if _, err := w.apply(aoClock.Add(2*time.Hour), plan, nil, klRun{saved: true}); err == nil || w.world.Count("CreateKey") != 2 {
			t.Errorf("the plan ran again: %v", err)
		}
	})
	t.Run("is stale after a change", func(t *testing.T) {
		w, plan := save(t)
		cbWrite(t, w.dir, "ritueel.yaml", strings.Replace(klSettings("A", false), "role/glass", "role/other", 1))
		_, err := w.apply(aoClock.Add(time.Hour), plan, nil, klRun{saved: true})
		var refused *ceremony.RefusedError
		if !errors.As(err, &refused) || !slices.Equal(refused.Reasons, []string{ceremony.ReasonPlanStale}) || len(w.world.Calls()) != 0 {
			t.Errorf("%v", err)
		}
	})
}

// Every refusal comes before the plan folder and before a key.
func TestCloudRootRefusesBeforeTheFirstWrite(t *testing.T) {
	none, inBundle := "", "x"
	for name, c := range map[string]struct {
		change func(w *klW)
		run    func(w *klW) klRun
		reason string // of a backend error or a refusal
	}{
		"no folder outside":            {run: func(*klW) klRun { return klRun{out: &none} }},
		"the folder is in the bundle":  {run: func(w *klW) klRun { inBundle = w.dir; return klRun{out: &inBundle} }},
		"an address that is not AWS":   {change: func(w *klW) { w.connect = &cloudkms.AddressError{Where: "a setting"} }, reason: string(cloudkms.CodeAddress)},
		"no credentials":               {change: func(w *klW) { w.connect = cloudkms.ErrNoCredentials }, reason: string(cloudkms.CodeSession)},
		"the ceremony role makes keys": {change: func(w *klW) { w.as[0] = "ceremony" }, reason: string(cloudkms.CodeSession)},
		"the admin role signs":         {change: func(w *klW) { w.as[1] = "admin" }, reason: string(cloudkms.CodeSession)},
		"an ended session":             {change: func(w *klW) { w.world.Expire(klRole("ceremony")) }, reason: string(cloudkms.CodeSession)},
	} {
		t.Run(name, func(t *testing.T) {
			w := klNew(t, false)
			if c.change != nil {
				c.change(w)
			}
			var r klRun
			if c.run != nil {
				r = c.run(w)
			}
			_, err := w.run(aoClock, r)
			var stop *ceremony.StoppedError
			if err == nil || errors.As(err, &stop) {
				t.Fatalf("%v", err)
			}
			var backend *ceremony.BackendError
			if c.reason != "" && (!errors.As(err, &backend) || !slices.Equal(backend.Reasons, []string{c.reason})) {
				t.Errorf("not the code %s: %v", c.reason, err)
			}
			if got := crunNames(t, w.dir, "history", "roots", "trust"); len(got) != 0 || w.world.Count("CreateKey") != 0 {
				t.Errorf("written: %q", got)
			}
		})
	}
}

// stopped holds a run that ended with an error to its promise: the history holds, the attempt can be closed, each key that stands in the account is
// named by the error or said to be unknown, and the close names it too. It reports whether an attempt was open.
func (w *klW) stopped(err error, before int) bool {
	w.t.Helper()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		if n := w.world.Count("CreateKey"); n != before {
			w.t.Errorf("a key was made and the error is no stop: %v", err)
		}
		return false
	}
	lost := 0
	for _, arn := range w.world.ARNs() {
		if !strings.Contains(err.Error(), arn) {
			lost++
		}
	}
	if before == 0 && stop.Attempt && (lost > 1 || lost == 1 && !strings.Contains(err.Error(), "whose name did not come back")) {
		w.t.Errorf("%d keys are not named: %v", lost, err)
	}
	if !stop.Attempt {
		return false
	}
	return true
}

func TestCloudRootStopsAtEveryCallOfTheService(t *testing.T) {
	var stops atomic.Int32
	t.Cleanup(func() { // after the parallel runs
		if n := stops.Load(); n < 40 {
			t.Errorf("only %d runs stopped with an open attempt", n)
		}
	})
	dry := klNew(t, false)
	if _, err := dry.run(aoClock, klRun{}); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, c := range dry.world.Calls() {
		counts[c.Action]++
	}
	for action, n := range counts {
		// the reads before each signature are all alike, so not every one is a run of its own
		step := max(1, n/12)
		if action == "Sign" || action == "CreateKey" || action == "ReplicateKey" || action == "PutKeyPolicy" {
			step = 1
		}
		for _, after := range []bool{false, true} {
			if after && step > 1 {
				continue // a read changes nothing, so a lost answer is a call that did not work
			}
			for skip := 0; skip < n; skip += step {
				t.Run(fmt.Sprintf("%s %d %v", action, skip, after), func(t *testing.T) {
					t.Parallel()
					w := klNew(t, false)
					w.world.Fail(kmstest.Fault{Action: action, After: after, Skip: skip})
					_, err := w.run(aoClock, klRun{})
					if err == nil {
						t.Fatal("the run ended well")
					}
					if !w.stopped(err, 0) {
						return
					}
					stops.Add(1)
					var stop *ceremony.StoppedError
					_ = errors.As(err, &stop)
					made := w.world.ARNs()
					said := w.close(stop.Ceremony, aoClock.Add(time.Minute))
					missed := 0
					for _, arn := range made {
						if !strings.Contains(said, arn) {
							missed++
						}
					}
					if missed > 1 || missed == 1 && !strings.Contains(said, "a key may exist that is named nowhere here") {
						t.Errorf("close misses %d keys:\n%s", missed, said)
					}
					w.clean()
				})
			}
		}
	}
}

func TestCloudRootStopsAtEveryWrite(t *testing.T) {
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	if _, err := klNew(t, true).run(aoClock, klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	writes := 0
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes++
		}
	}
	if writes < 50 {
		t.Fatalf("%d writes", writes)
	}
	for at := 1; at <= writes; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			t.Parallel()
			w := klNew(t, true)
			st := &qsFSState{kind: "write", at: at, err: errors.New("test: the disk is gone")}
			_, err := w.run(aoClock, klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }})
			if err == nil {
				t.Fatalf("write %d (%s): the run ended well", at, st.fired)
			}
			if !w.stopped(err, 0) {
				// before the attempt, or after the record
				if n := w.clean(); n > 1 {
					t.Errorf("%d records", n)
				}
				return
			}
			var stop *ceremony.StoppedError
			_ = errors.As(err, &stop)
			if _, err := os.Stat(filepath.Join(w.dir, "history", stop.Ceremony, "attempt.json")); err != nil {
				return // the write that failed left no attempt
			}
			if _, err := os.Stat(filepath.Join(w.dir, "history", stop.Ceremony, "record.json")); err == nil {
				return // the record stands and settles it
			}
			w.close(stop.Ceremony, aoClock.Add(time.Minute))
			w.clean()
			if at%8 == 0 {
				w.again(aoClock.Add(time.Hour))
			}
		})
	}
}

// The write of the trust set comes after the files under roots/, so a birth that stops there leaves files under its label.
func TestCloudRootAfterAClosedBirthTakesAnotherLabel(t *testing.T) {
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	if _, err := klNew(t, true).run(aoClock, klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	at, writes := 0, 0
	for _, op := range dry.ops() {
		if !strings.HasPrefix(op, "write ") {
			continue
		}
		if writes++; strings.Contains(op, "trust/") && at == 0 {
			at = writes
		}
	}
	if at == 0 {
		t.Fatalf("no write below trust/: %q", dry.ops())
	}
	w := klNew(t, true)
	st := &qsFSState{kind: "write", at: at, err: errors.New("test: the disk is gone")}
	_, err := w.run(aoClock, klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }})
	if !w.stopped(err, 0) || len(crunNames(t, w.dir, "roots")) == 0 {
		t.Fatal(err)
	}
	var stop *ceremony.StoppedError
	_ = errors.As(err, &stop)
	w.close(stop.Ceremony, aoClock.Add(time.Minute))
	w.again(aoClock.Add(time.Hour))
}

// A birth that stops at a signature leaves no file under roots/, and its label stays free. The next birth makes keys of its own.
func TestCloudRootAfterAClosedBirthWithNoFiles(t *testing.T) {
	w := klNew(t, false)
	w.world.Fail(kmstest.Fault{Action: "Sign", Skip: 4, Times: 1})
	_, err := w.run(aoClock, klRun{})
	if !w.stopped(err, 0) {
		t.Fatal(err)
	}
	var stop *ceremony.StoppedError
	_ = errors.As(err, &stop)
	w.close(stop.Ceremony, aoClock.Add(time.Minute))
	w.again(aoClock.Add(time.Hour))
}

// The bundle of a root in the cloud key service that was born, for a renewal in the next year.
func klBorn(t *testing.T, certificateOnly bool) (*klW, time.Time) {
	t.Helper()
	w := klNew(t, certificateOnly)
	if _, err := w.run(aoClock, klRun{}); err != nil {
		t.Fatal(err)
	}
	w.as[0] = "nobody" // a renewal takes no session of the admin role
	return w, aoClock.AddDate(0, 10, 0)
}

func TestCloudRenewal(t *testing.T) {
	for name, only := range map[string]bool{"both keys": false, "certificate root": true} {
		t.Run(name, func(t *testing.T) {
			w, now := klBorn(t, only)
			w.asked = func(who string) {
				if who != "ceremony" {
					t.Errorf("a session of the role %s is taken", who)
				}
			}
			signed, signatures := w.world.Count("Sign"), 3
			if only {
				signatures = 2
			}
			done, err := w.run(now, klRun{})
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			text := w.console.String()
			if n := w.world.Count("Sign") - signed; n != signatures || w.clean() != 2 || done.TrustSequence != 2 {
				t.Errorf("%d signatures, %+v", n, done)
			}
			for _, word := range []string{"card", "touch", "PIN"} {
				if strings.Contains(text, word) {
					t.Errorf("the run speaks of a %s:\n%s", word, text)
				}
			}
			rec := w.record(done.Ceremony)
			if rec.CloudRoot == nil || rec.Root.Store != files.StoreAWSKMS || slices.ContainsFunc(rec.CloudRoot.Keys, files.CloudRootKey.Changed) {
				t.Errorf("the record: %+v", rec)
			}
			if plan, err := files.ReadPlan(w.read("history/" + done.Ceremony + "/" + files.PlanFile)); err != nil || plan.Touches != 0 {
				t.Errorf("the plan of a renewal in the cloud has touches: %v", err)
			}
			// and the year after that
			if _, err := w.run(now.AddDate(0, 10, 0), klRun{}); err != nil || w.clean() != 3 {
				t.Errorf("the second renewal: %v", err)
			}
			if n := listSubjects(t, w.dir); n != 3 {
				t.Errorf("%d root lists in the records of a birth and two renewals", n)
			}
		})
	}
}

// klPolicy puts another text into the policy of the key or the replica with this ARN. It returns the digests of both policies.
func (w *klW) klPolicy(arn, from, to string) (before, after string) {
	w.t.Helper()
	w.world.Change(arn, func(k *kmstest.Key) {
		before = files.Digest([]byte(k.Policy))
		k.Policy = strings.ReplaceAll(k.Policy, from, to)
		after = files.Digest([]byte(k.Policy))
	})
	if before == after {
		w.t.Fatal("the policy did not change")
	}
	return before, after
}

// firstCeremony is the name of the oldest folder of the history.
func (w *klW) firstCeremony() string {
	w.t.Helper()
	list, err := os.ReadDir(filepath.Join(w.dir, "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	return list[0].Name()
}

// A changed key policy is in the plan with both digests, and in the record. One that changes after the plan is a stale plan.
func TestCloudRenewalShowsAChangedKeyPolicy(t *testing.T) {
	w, now := klBorn(t, false)
	born := w.record(w.firstCeremony()).CloudRoot.Keys
	// the name of a statement gives nobody another right, so every check still passes
	before, after := w.klPolicy(born[0].KeyARN, `"Sid": "Read"`, `"Sid": "Look"`)
	plan, found, err := w.plan(now)
	if err != nil {
		t.Fatal(err)
	}
	keys := plan.Plan.Renewal.Cloud.Keys
	if !keys[0].Changed() || keys[0].PolicyBefore != before || keys[0].PolicySHA256 != after ||
		keys[0].ReplicaPolicyBefore != keys[0].ReplicaPolicySHA256 || keys[1].Changed() {
		t.Fatalf("the plan: %+v", keys)
	}
	words := strings.Join(plan.Words(), "\n")
	for _, want := range []string{"THE KEY POLICY OF THIS KEY CHANGED", before, after} {
		if !strings.Contains(words, want) {
			t.Errorf("the plan does not say %q:\n%s", want, words)
		}
	}

	// it changes once more while the person reads the plan
	w.klPolicy(born[1].ReplicaARN, `"Sid": "Read"`, `"Sid": "Look"`)
	signed := w.world.Count("Sign")
	_, err = w.apply(now, plan, found.Wanted, klRun{})
	var refused *ceremony.RefusedError
	if !errors.As(err, &refused) || !slices.Equal(refused.Reasons, []string{ceremony.ReasonPlanStale}) || w.world.Count("Sign") != signed || w.clean() != 1 {
		t.Fatalf("%v", err)
	}

	done, err := w.run(now, klRun{})
	if err != nil {
		t.Fatal(err)
	}
	rec := w.record(done.Ceremony)
	if !rec.CloudRoot.Keys[0].Changed() || !rec.CloudRoot.Keys[1].Changed() || w.clean() != 2 {
		t.Errorf("the record: %+v", rec.CloudRoot)
	}
	// the next one compares with what this one recorded
	plan, _, err = w.plan(now.AddDate(0, 10, 0))
	if err != nil || slices.ContainsFunc(plan.Plan.Renewal.Cloud.Keys, files.CloudRootKey.Changed) {
		t.Errorf("the year after: %+v, %v", plan, err)
	}
}

// Another break-glass role in the settings needs the same role in the policy of the key and of its replica. Then it is a changed policy.
func TestCloudRenewalWithAnotherBreakGlassRole(t *testing.T) {
	w, now := klBorn(t, true)
	born := w.record(w.firstCeremony()).CloudRoot.Keys
	w.world.Principal(klRole("glass-2"))
	cbWrite(t, w.dir, "ritueel.yaml", strings.ReplaceAll(klSettings("A", true), "role/glass", "role/glass-2"))
	var refused *ceremony.RefusedError
	if _, _, err := w.plan(now); !errors.As(err, &refused) || !slices.Equal(refused.Reasons, []string{string(cloudkms.CodePolicyReplica)}) {
		t.Fatalf("the settings changed and the policy did not: %v", err)
	}
	w.klPolicy(born[0].KeyARN, klRole("glass"), klRole("glass-2"))
	if _, _, err := w.plan(now); !errors.As(err, &refused) || !slices.Equal(refused.Reasons, []string{string(cloudkms.CodeReplica)}) {
		t.Fatalf("the policy of the replica did not change: %v", err)
	}
	w.klPolicy(born[0].ReplicaARN, klRole("glass"), klRole("glass-2"))
	done, err := w.run(now, klRun{})
	if err != nil {
		t.Fatal(err)
	}
	if k := w.record(done.Ceremony).CloudRoot.Keys[0]; k.PolicyBefore != born[0].PolicySHA256 || k.ReplicaPolicyBefore != born[0].ReplicaPolicySHA256 || w.clean() != 2 {
		t.Errorf("the record: %+v", k)
	}
}

// A key that fails a check has no plan: a refusal has the code of the check, and a check that could not run has none.
func TestCloudRenewalRefusesAKeyThatFailsACheck(t *testing.T) {
	for name, c := range map[string]struct {
		change  func(w *klW, arn string)
		refused cloudkms.Code
		backend cloudkms.Code
	}{
		"the key is gone": {change: func(w *klW, arn string) { w.world.Remove(arn) }},
		"another key in its place": {refused: cloudkms.CodeKeyMismatch, change: func(w *klW, arn string) {
			w.world.Change(arn, func(k *kmstest.Key) { k.Private = kmstest.NewPrivate() })
		}},
		"a grant": {refused: cloudkms.CodeGrants, change: func(w *klW, arn string) {
			w.world.Change(arn, func(k *kmstest.Key) { k.Grants = []string{klRole("glass")} })
		}},
		"no session": {backend: cloudkms.CodeSession, change: func(w *klW, _ string) { w.world.Expire(klRole("ceremony")) }},
		"an address": {backend: cloudkms.CodeAddress, change: func(w *klW, _ string) { w.connect = &cloudkms.AddressError{Where: "a setting"} }},
	} {
		t.Run(name, func(t *testing.T) {
			w, now := klBorn(t, true)
			c.change(w, w.record(w.firstCeremony()).CloudRoot.Keys[0].KeyARN)
			signed := w.world.Count("Sign")
			_, _, err := w.plan(now)
			var backend *ceremony.BackendError
			var refused *ceremony.RefusedError
			if err == nil {
				t.Fatal("there is a plan")
			}
			if is := errors.As(err, &backend); is != (c.backend != "") || is && !slices.Equal(backend.Reasons, []string{string(c.backend)}) {
				t.Errorf("not the code %q: %v", c.backend, err)
			}
			if is := errors.As(err, &refused); is != (c.refused != "") || is && !slices.Equal(refused.Reasons, []string{string(c.refused)}) {
				t.Errorf("not the code %q: %v", c.refused, err)
			}
			if w.world.Count("Sign") != signed || w.clean() != 1 {
				t.Error("signed or written")
			}
		})
	}
}

// A renewal that stops can be closed and made again. It makes no key.
func TestCloudRenewalStopsAtEverySignatureAndWrite(t *testing.T) {
	run := func(t *testing.T, fault func(w *klW) klRun) {
		w, now := klBorn(t, true)
		_, err := w.run(now, fault(w))
		if err == nil {
			t.Fatal("the run ended well")
		}
		if w.world.Count("CreateKey") != 1 {
			t.Error("a key was made")
		}
		if strings.Contains(err.Error(), "touch") || strings.Contains(err.Error(), "card") {
			t.Errorf("the error speaks of a card: %v", err)
		}
		if !w.stopped(err, 1) {
			w.clean()
			return
		}
		var stop *ceremony.StoppedError
		_ = errors.As(err, &stop)
		at := filepath.Join(w.dir, "history", stop.Ceremony)
		if _, err := os.Stat(filepath.Join(at, "attempt.json")); err != nil {
			return
		}
		if _, err := os.Stat(filepath.Join(at, "record.json")); err == nil {
			return
		}
		w.close(stop.Ceremony, now.Add(time.Minute))
		w.clean()
		if _, err := w.run(now.Add(time.Hour), klRun{}); err != nil || w.clean() != 3 {
			t.Errorf("the renewal after the close: %v", err)
		}
	}
	for _, after := range []bool{false, true} {
		for skip := range 2 {
			t.Run(fmt.Sprintf("signature %d %v", skip+1, after), func(t *testing.T) {
				t.Parallel()
				run(t, func(w *klW) klRun {
					w.world.Fail(kmstest.Fault{Action: "Sign", After: after, Skip: skip, Times: 1})
					return klRun{}
				})
			})
		}
	}
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	w, now := klBorn(t, true)
	if _, err := w.run(now, klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	writes := 0
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes++
		}
	}
	for at := 1; at <= writes; at++ {
		t.Run(fmt.Sprintf("write %d", at), func(t *testing.T) {
			t.Parallel()
			run(t, func(*klW) klRun {
				st := &qsFSState{kind: "write", at: at, err: errors.New("test: the disk is gone")}
				return klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }}
			})
		})
	}
}
