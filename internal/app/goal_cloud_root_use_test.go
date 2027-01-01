//go:build linux

package app

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// aCloudRoot is a rig whose certificate root in AWS KMS was made, with the program started again as on another day.
func aCloudRoot(t *testing.T) *rig {
	t.Helper()
	r := cloudRig(t)
	r.start()
	r.walk(finished)
	r.stop()
	r.start()
	r.mu.Lock()
	r.states = nil
	r.mu.Unlock()
	return r
}

func noCardLeft(t *testing.T, v View) {
	t.Helper()
	if slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftCardPlace }) {
		t.Errorf("a card is left to put back, and none was used: %+v", v.Left)
	}
}

// cloudRunDone reports whether the step of a ceremony in AWS KMS was shown as done.
func (r *rig) cloudRunDone(from int, run string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.states[from:], func(v View) bool {
		if v.Goal == nil {
			return false
		}
		step, ok := v.Goal.Steps[v.Goal.At].(*CloudRunStep)
		return ok && step.Run == run && v.Goal.Now.Phase == PhaseDone
	})
}

// "Sign an intermediate" with a root in AWS KMS: the request, the comparison, the sign-in, the typed name and the answer.
// No card is asked for.
func TestTheWholeGoalOfAnIntermediateFromARootInAWS(t *testing.T) {
	t.Parallel()
	r := aCloudRoot(t)
	r.files(requesttest.NewPlain(t, "mesh").Files())
	p := r.signPlan(wishToSign)
	if !p.CanStart || len(p.Rows) != 4 || !strings.Contains(asJSON(t, p), "AWS KMS") || strings.Contains(asJSON(t, p.Rows), "card") {
		t.Fatalf("the plan %s", asJSON(t, p))
	}
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
	signedIn, asked := false, false
	r.on = func(v View) {
		g := v.Goal
		if g == nil {
			return
		}
		switch step := g.Steps[g.At].base().Kind; step {
		case StepCloudSignIn:
			signedIn = true
		case StepCloudRun:
			asked = asked || g.Now.Ask != nil
		case "touch", StepCardBack:
			t.Errorf("a step for a card: %s", step)
		}
	}
	r.startSign()
	v := r.walk(over)
	if v.Just == nil || v.Just.Made != wayRoot {
		t.Fatalf("the end %s; said %q; faults %v", asJSON(t, v), r.person.said, r.faults)
	}
	if !signedIn || !asked {
		t.Errorf("signed in %v, asked %v", signedIn, asked)
	}
	noCardLeft(t, v)
	data, err := os.ReadFile(filepath.Join(r.keeper.dir, "places", "Blue stick", "mesh.cert.pem"))
	if err != nil {
		data, err = os.ReadFile(r.computer.at("Documents", "mesh.cert.pem"))
	}
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !slices.Equal(cert.PermittedDNSDomains, []string{"mesh.example.org"}) || !cert.IsCA {
		t.Errorf("the certificate %v", err)
	}
}

// "Renew for a year" of a root in AWS KMS: the same key gets a later last day, and no card is asked for.
func TestARenewalOfACertificateRootInAWS(t *testing.T) {
	t.Parallel()
	r := aCloudRoot(t)
	r.stop()
	r.tenMonthsOn()
	r.start()
	keys := r.cloud.ARNs()
	wish := `{"goal":"renew","key":"owner-1/root-main"}`
	p := r.preview(wish)
	if !p.CanStart || !strings.Contains(asJSON(t, p.Rows), "AWS KMS") || p.NotBuilt != "" {
		t.Fatalf("the plan %s", asJSON(t, p))
	}
	sawDay := false
	r.on = func(v View) {
		if g := v.Goal; g != nil {
			if step, ok := g.Steps[g.At].(*CloudRunStep); ok {
				sawDay = sawDay || slices.ContainsFunc(step.Facts, func(f CloudFact) bool { return f.Name == "New last day" })
			}
		}
	}
	from := len(r.states)
	r.wish(wish)
	last := r.walk(r.over())
	r.clean()
	noCardLeft(t, last)
	if !sawDay {
		t.Error("the page before the signature does not say the new last day")
	}
	if !slices.ContainsFunc(last.Left, func(l Left) bool { return l.Kind == leftInstallRoot && l.Renewed }) {
		t.Errorf("left to do: %+v", last.Left)
	}
	if !r.cloudRunDone(from, RunCloudRenew) {
		t.Errorf("no signature is shown as made; said %q", r.person.said)
	}
	if !slices.Equal(keys, r.cloud.ARNs()) {
		t.Errorf("the keys changed: %v, then %v", keys, r.cloud.ARNs())
	}
}

// Values that ritueel cannot use are said on the page, and nothing is written or made.
func TestSettingsOfAWSThatCannotBeUsedAreRefused(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	r.cloud.settings = strings.Replace(cloudSettingsAct(), `"replicaRegion":"`+cloudReplica, `"replicaRegion":"`+cloudRegion, 1)
	r.start()
	r.walk(func(View) bool { return len(r.person.said) > 0 })
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, "the replica Region is the Region of the key") {
		t.Errorf("said %q", said)
	}
	if book, err := r.keeper.Read(); err != nil || book.Plan != nil || len(book.Owners) != 0 {
		t.Errorf("a plan is kept: %+v, %v", book, err)
	}
	if keys := r.cloud.ARNs(); len(keys) != 0 {
		t.Errorf("keys were made: %v", keys)
	}
}

// A profile that gives a session of another role, and a name that is no name of a profile, are refused on the page.
func TestTheSignInRefusesAnotherRole(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		`{"do":"aws-profiles","admin":"ritueel-ceremony","ceremony":"ritueel-admin"}`: "gives no live session of the admin role",
		`{"do":"aws-profiles","admin":"two words","ceremony":"ritueel-ceremony"}`:     "Type the name of the profile for the admin role",
	} {
		r := cloudRig(t)
		r.cloud.profiles = typed
		r.start()
		v := r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
		if why := v.Goal.Now.Cloud.Problem; !strings.Contains(why, want) {
			t.Errorf("%s: the problem %q", typed, why)
		}
		if keys := r.cloud.ARNs(); len(keys) != 0 {
			t.Errorf("keys were made: %v", keys)
		}
		r.stop()
	}
}

// The window signs with test keys only, and says so for a root that is not marked as a test root.
func TestARootInAWSThatIsNoTestRootIsNotSignedWith(t *testing.T) {
	t.Parallel()
	real := &Facts{Root: &RootFacts{Cloud: true}}
	if p := cloudSignPlan(SignPlan{}, real, false); p.CanStart || p.Why != cloudRealRefused {
		t.Errorf("the plan of a signature %s", asJSON(t, p))
	}
	if p := asJSON(t, cloudRenewPreview(ChangesPreview{}, real, "")); !strings.Contains(p, "test keys only") {
		t.Errorf("the plan of a renewal %s", p)
	}
}

func setUpCloudRoot(t *testing.T) (*rig, func(View) bool) {
	t.Helper()
	r := cloudRig(t)
	r.start()
	return r, finished
}

func setUpCloudRenewal(t *testing.T) (*rig, func(View) bool) {
	t.Helper()
	r := aCloudRoot(t)
	r.stop()
	r.tenMonthsOn()
	r.start()
	r.wish(`{"goal":"renew","key":"owner-1/root-main"}`)
	return r, r.over()
}

// The program ends in the middle of the birth, with a key already made: the goal goes on after a new sign-in. It does not run
// beside other tests: the hook that sees the writes is one for the whole program.
func TestTheCertificateRootInAWSGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endOnce(t, setUpCloudRoot, 1, 1)
}

func TestARenewalInAWSGoesOnAfterAnEndOfTheProgram(t *testing.T) { endOnce(t, setUpCloudRenewal, 1, 1) }

func TestEveryEndOfTheProgramOfACertificateRootInAWS(t *testing.T) {
	endsAtEveryWrite(t, setUpCloudRoot)
}

func TestEveryEndOfTheProgramOfARenewalInAWS(t *testing.T) { endsAtEveryWrite(t, setUpCloudRenewal) }

func TestTheCertificateRootInAWSGoesOnAfterAStopAtEachMoment(t *testing.T) {
	from, stride, kill := momentsOf(t, 20)
	r := cloudRig(t)
	r.start()
	r.moments(from, stride, kill, finished)
	r.clean()
}
