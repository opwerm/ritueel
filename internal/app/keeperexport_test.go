//go:build linux

package app

import (
	"errors"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// CloudFaults are what the program hears while each goal of a root in AWS KMS is stopped, and what stands in them that no
// terminal may show.
func CloudFaults(t *testing.T) (faults []error, private []string) {
	denied := kmstest.Fault{Action: "Sign", Code: "AccessDeniedException", Times: 1}
	missed := func(v View) bool { return v.Goal != nil && v.Goal.Now.Phase == PhaseMissed }
	stopped := func(r *rig) {
		r.cloud.Fail(denied)
		r.walk(missed)
		private = append(private, r.cloud.ARNs()...)
		faults = append(faults, r.faults...)
		r.stop()
	}

	// the sign-in, with a cause that ritueel has no words for
	r := cloudRig(t)
	r.cloud.broken = errors.New("the AWS profile that was asked for is ritueel-admin: " + cloudRoleARN("admin") + " of " + cloudAccount)
	r.start()
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
	faults = append(faults, r.faults...)
	r.stop()

	r = cloudRig(t)
	r.start()
	stopped(r)

	r = aCloudRoot(t)
	aCloudSignature(t, r)
	stopped(r)

	r = aCloudRoot(t)
	r.stop()
	r.tenMonthsOn()
	r.start()
	r.wish(`{"goal":"renew","key":"owner-1/root-main"}`)
	stopped(r)

	// the signing key of a software key, stopped after the key is made, and refused at its making
	for _, action := range []string{"Sign", "CreateKey"} {
		r = aSoftwareKeyWithoutSigning(t)
		r.cloud.Fail(kmstest.Fault{Action: action, Code: "AccessDeniedException", Times: 1})
		r.wish(r.addSigningKey())
		r.walk(missed)
		private = append(private, r.cloud.ARNs()...)
		faults = append(faults, r.faults...)
		r.stop()
	}

	return faults, append(private, cloudAccount, "ritueel-admin", "ritueel-ceremony", "role/")
}

// CloudRootGoesOnWithKeeper walks the three goals of a root in AWS KMS and ends the program in the middle of each. open
// gives the keeper that the program has: the test is in app_test, because that package imports this one.
func CloudRootGoesOnWithKeeper(t *testing.T, open func(now func() time.Time) (Keeper, func())) {
	r := cloudRig(t)
	r.open = open
	r.start()

	// The birth: ended before the sign-in, and again after the key is made.
	at := func(kind string) func(View) bool {
		return func(v View) bool {
			g := v.Goal
			return g != nil && g.Open && g.Now.Phase == PhaseForm && g.Steps[g.At].base().Kind == kind
		}
	}
	endAt := func(title string, until func(View) bool) {
		t.Helper()
		r.walk(until)
		r.stop()
		r.start()
		v := r.view0()
		if v.Goal == nil || v.Goal.Title != title || v.Goal.Place != placeCloud {
			t.Fatalf("after the end of the program %q does not go on: %s", title, asJSON(t, v.Goal))
		}
	}
	endAt("Make my own certificate root", at(StepCloudSignIn))
	endAt("Make my own certificate root", at("files"))
	keys := len(r.cloud.ARNs())
	r.walk(finished)
	if n := len(r.cloud.ARNs()); n != keys || n == 0 {
		t.Fatalf("%d keys, then %d", keys, n)
	}
	book, err := r.keeping.Read()
	if err != nil || book.Plan != nil {
		t.Fatalf("after the birth: %+v, %v", book.Plan, err)
	}
	wish := func(goal string) string { return `{"goal":"` + goal + `","key":"` + book.Owners[0].ID + `/root-main"}` }

	// The renewal: ended before the typed name.
	asked := func(v View) bool { return at(StepCloudRun)(v) && v.Goal.Now.Ask != nil }
	planned := func() bool {
		b, err := r.keeping.Read()
		return err != nil || b.Plan != nil
	}
	// over says that the goal was led, and that neither it nor its plan is there any more.
	over := func() func(View) bool {
		seen := false
		return func(v View) bool {
			seen = seen || v.Goal != nil
			return seen && v.Goal == nil && !planned()
		}
	}
	r.stop()
	r.tenMonthsOn()
	r.start()
	r.wish(wish("renew"))
	endAt("Renew for a year", asked)
	r.walk(over())

	// A signature: ended before the typed name.
	r.files(requesttest.NewPlain(t, "mesh").Files())
	r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
	n, _ := r.view(0)
	if err := r.do(`{"do":"change","want":` + wish("sign") + `}`); err != nil {
		t.Fatal(err)
	}
	for {
		var v View
		if n, v = r.view(n); v.Goal != nil {
			break
		}
	}
	endAt("Sign an intermediate", asked)
	r.walk(over())
	if len(r.cloud.ARNs()) != keys {
		t.Errorf("keys: %d, then %d", keys, len(r.cloud.ARNs()))
	}
}

// SoftwareCloudGoesOnWithKeeper walks the goal of a software key with its signing key in AWS KMS with the keeper that open
// gives, and ends the program at the sign-in, and again after the key is bound.
func SoftwareCloudGoesOnWithKeeper(t *testing.T, open func(now func() time.Time) (Keeper, func())) {
	r := newRig(t)
	r.cloud = newCloud()
	r.want = softwareCloudWish
	r.open = open
	r.start()
	endAt := func(kind string, phase Phase) {
		t.Helper()
		r.walk(at(kind, phase))
		r.stop()
		r.start()
		if v := r.view0(); v.Goal == nil || v.Goal.Title != "Make a GPG key for my software" {
			t.Fatalf("after the end of the program the goal does not go on: %s", asJSON(t, v.Goal))
		}
	}
	endAt(StepSigningSettings, PhaseForm)
	endAt(StepCloudSignIn, PhaseForm)
	endAt(StepKeyring, PhaseForm)
	r.walk(r.oneKeyMade)
	if n := len(r.cloud.ARNs()); n != 1 {
		t.Fatalf("%d keys", n)
	}
	book, err := r.keeping.Read()
	if err != nil || book.Plan != nil {
		t.Fatalf("after the end: %+v, %v", book.Plan, err)
	}
}
