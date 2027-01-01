//go:build linux

package app

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// cloudAsked is a state in which a ceremony in AWS KMS asks for the yes.
func cloudAsked(v View) bool {
	g := v.Goal
	if g == nil || !g.Open || g.Now.Ask == nil {
		return false
	}
	_, ok := g.Steps[g.At].(*CloudRunStep)
	return ok
}

// cloudFactsSeen collects the lines of the pages that ask for a yes.
func (r *rig) cloudFactsSeen() *[]CloudFact {
	var seen []CloudFact
	r.on = func(v View) {
		if cloudAsked(v) {
			seen = append(seen, v.Goal.Steps[v.Goal.At].(*CloudRunStep).Facts...)
		}
	}
	return &seen
}

func namesCeremonyRole(facts []CloudFact) bool {
	return slices.ContainsFunc(facts, func(f CloudFact) bool {
		return f.Name == "Ceremony role" && strings.Contains(f.Text, cloudRoleARN("ceremony"))
	})
}

// aCloudSignature is a rig that has a root in AWS KMS and a request of a service, with the goal to sign it started.
func aCloudSignature(t *testing.T, r *rig) {
	t.Helper()
	r.files(requesttest.NewPlain(t, "mesh").Files())
	r.signPlan(wishToSign)
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
	r.startSign()
}

// The page that asks for the yes of a signature and of a renewal names the role that signs.
func TestTheYesPagesOfARootInAWSNameTheCeremonyRole(t *testing.T) {
	t.Parallel()
	r := aCloudRoot(t)
	seen := r.cloudFactsSeen()
	aCloudSignature(t, r)
	r.walk(over)
	if !namesCeremonyRole(*seen) {
		t.Errorf("the page of the signature: %+v", *seen)
	}

	r = aCloudRoot(t)
	r.stop()
	r.tenMonthsOn()
	r.start()
	seen = r.cloudFactsSeen()
	r.wish(`{"goal":"renew","key":"owner-1/root-main"}`)
	r.walk(r.over())
	if !namesCeremonyRole(*seen) {
		t.Errorf("the page of the renewal: %+v", *seen)
	}
}

// refusedCloudRun walks a goal whose root in AWS KMS is not marked as a test root, in a program that makes test roots only,
// as one that was begun elsewhere: it is refused, and AWS is not asked for a yes or a key.
func refusedCloudRun(t *testing.T, r *rig) {
	t.Helper()
	signs := 0
	r.on = func(v View) {
		if cloudAsked(v) {
			signs++
		}
	}
	keys := len(r.cloud.ARNs())
	r.walk(func(View) bool {
		r.person.mu.Lock()
		defer r.person.mu.Unlock()
		return strings.Contains(strings.Join(r.person.said, " "), cloudRealRefused)
	})
	if signs > 0 || len(r.cloud.ARNs()) != keys {
		t.Errorf("asked for a yes %d times, %d keys then %d", signs, keys, len(r.cloud.ARNs()))
	}
}

// A goal that goes on with a root that is not marked as a test root is refused before anything is asked of AWS: the making,
// the signature and the renewal.
func TestAGoalThatGoesOnWithARealRootInAWSIsRefused(t *testing.T) {
	t.Parallel()
	t.Run("make", func(t *testing.T) {
		t.Parallel()
		r := cloudRig(t)
		r.real = true
		r.start()
		r.walk(cloudAsked)
		r.stop()
		r.real = false
		r.start()
		refusedCloudRun(t, r)
	})
	t.Run("sign", func(t *testing.T) {
		t.Parallel()
		r := cloudRig(t)
		r.real = true
		r.start()
		r.walk(finished)
		r.stop()
		r.start()
		aCloudSignature(t, r)
		r.walk(cloudAsked)
		r.stop()
		r.real = false
		r.start()
		refusedCloudRun(t, r)
	})
	t.Run("renew", func(t *testing.T) {
		t.Parallel()
		r := cloudRig(t)
		r.real = true
		r.start()
		r.walk(finished)
		r.stop()
		r.tenMonthsOn()
		r.start()
		r.wish(`{"goal":"renew","key":"owner-1/root-main"}`)
		r.walk(cloudAsked)
		r.stop()
		r.real = false
		r.start()
		refusedCloudRun(t, r)
	})
}

// A wrong replica Region is not seen before the key: the stop says that the values cannot be changed and what to do, and
// the words for the end of the plan name the keys that are left, also after the stopped run was closed. A new plan takes
// other values.
func TestAWrongValueOfAWSEndsThePlanAndNamesTheKeys(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	r.start()
	r.cloud.Fail(kmstest.Fault{Action: "Sign", Code: "AccessDeniedException", Times: 1})
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Phase == PhaseMissed })
	keys := r.cloud.ARNs()
	if said := strings.Join(r.person.said, " "); len(keys) == 0 || !strings.Contains(said, cloudFixedWords) {
		t.Fatalf("%d keys, said %q", len(keys), said)
	}
	r.walk(cloudAsked) // the stopped run is closed, and no run is open
	r.stop()
	r.start()
	v := r.view0()
	if v.Goal == nil || v.Goal.End == nil {
		t.Fatalf("no words for the end: %s", asJSON(t, v.Goal))
	}
	words := strings.Join(v.Goal.End.Stays, " ")
	for _, want := range keys {
		if !strings.Contains(words, want) {
			t.Errorf("the words of the end do not name %q: %s", want, words)
		}
	}
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	r.person.mu.Lock()
	r.person.said = nil
	r.person.mu.Unlock()
	r.walk(finished)
}

// A sign-in that fails while the root is made says that the values cannot be changed.
func TestTheSignInOfANewRootSaysThatTheValuesStay(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	r.cloud.signedOut = true
	r.start()
	v := r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
	if why := v.Goal.Now.Cloud.Problem; !strings.Contains(why, "end this plan and begin again") {
		t.Errorf("the problem %q", why)
	}
}
