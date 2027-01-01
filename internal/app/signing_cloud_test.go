//go:build linux

package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/handoff"
)

// cloudKeyRig is a computer with two new root cards and a made-up account of AWS, on which the goal of a software key with its
// signing key in AWS KMS is about to start.
func cloudKeyRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.cloud = newCloud()
	r.want = softwareCloudWish
	r.start()
	return r
}

func setUpCloudSigningKey(t *testing.T) (*rig, func(View) bool) {
	r := cloudKeyRig(t)
	return r, r.oneKeyMade
}

func (r *rig) saidAll() string { return strings.Join(r.saidNow(), "\n") }

// made reports the goal with its signing key in AWS KMS: the key, what the release workflow needs and what stays.
func cloudKeyMade(t *testing.T, r *rig, v View) {
	t.Helper()
	softwareMade(t, r, v, 2)
	arns := r.cloud.ARNs()
	if len(arns) != 1 {
		t.Fatalf("the keys %v", arns)
	}
	e, ok := r.factsNow().cloudSigning()
	if !ok || e.ARN != arns[0] || e.Fingerprint == "" || e.SigningRole != cloudRoleARN("signing") {
		t.Fatalf("the signing key %+v %v", e, ok)
	}
	said := r.saidAll()
	for _, want := range []string{workflowTitle, arns[0], cloudRegion, cloudRoleARN("signing"), "audit trail", "ritueel revoke --lost " + e.Fingerprint} {
		if !strings.Contains(said, want) {
			t.Errorf("nobody read %q: %s", want, said)
		}
	}
	keys := v.Changes.Keys
	i := slices.IndexFunc(keys, func(k KeyFacts) bool { return k.Kind == "sign" })
	if i < 0 || keys[i].Cloud == nil || keys[i].Cloud.Key != arns[0] || keys[i].Cloud.Region != cloudRegion || keys[i].Cloud.Name != e.Name {
		t.Errorf("the keys %s", asJSON(t, keys))
	}
}

func TestTheWholeGoalOfASoftwareKeyWithASigningKeyInAWS(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	p := preview(t, r.s, softwareCloudWish)
	if !p.Plan.CanStart || !slices.Contains(p.NotBuilt, cloudUntried) || len(p.Have) != 3 {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	sure := ""
	r.on = func(v View) {
		if g := v.Goal; g != nil && g.Now.Ask != nil {
			if step, ok := g.Steps[g.At].(*TouchStep); ok && step.Run == RunCloudKey {
				sure = asJSON(t, step)
			}
		}
	}
	v := r.walk(finished)
	if !slices.ContainsFunc(v.Left, func(l Left) bool {
		return l.Kind == leftWorkflow && l.Region == cloudRegion && l.Role == cloudRoleARN("signing") && strings.HasPrefix(l.Key, "arn:aws:kms:")
	}) {
		t.Errorf("left %s", asJSON(t, v.Left))
	}
	v = r.walk(r.oneKeyMade)
	cloudKeyMade(t, r, v)
	for _, want := range []string{cloudAccount, cloudRegion, cloudRoleARN("signing"), cloudRoleARN("deletion"), "one touch", "USD 1 a month", "never run against"} {
		if !strings.Contains(sure, want) {
			t.Errorf("the page before the yes does not say %q: %s", want, sure)
		}
	}
	if len(r.faults) > 0 {
		t.Errorf("faults %v", r.faults)
	}
	// the made-up service gives the key another id in each run
	var swap []string
	for _, l := range v.Left {
		if l.Kind == leftWorkflow {
			swap = []string{l.Key, "arn:aws:kms:" + cloudRegion + ":" + cloudAccount + ":key/12ecc4be-4e7e-6b72-03cc-6846283aaf3d"}
		}
	}
	holdViewAs(t, "software-cloud-made", v, swap...)
	r.clean()
}

// The session of the admin role ends in the middle: the goal asks for the sign-in again, and the key that was left is named.
func TestASigningKeyWhoseSessionEndedAsksAgain(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.cloud.Fail(kmstest.Fault{Action: "Sign", Code: "ExpiredTokenException", Times: 1})
	v := r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Phase == PhaseMissed })
	if v.Goal.Now.Stop == nil || v.Goal.Now.Stop.Why != StopSignedOut {
		t.Fatalf("the stop %s", asJSON(t, v.Goal.Now))
	}
	arns := r.cloud.ARNs()
	if len(arns) != 1 {
		t.Fatalf("the keys %v", arns)
	}
	said := r.saidAll()
	for _, want := range []string{keysLeftTitle, arns[0], cloudAccount} {
		if !strings.Contains(said, want) {
			t.Errorf("nobody read %q: %s", want, said)
		}
	}
	signedIn := false
	r.on = func(v View) {
		signedIn = signedIn || v.Goal != nil && v.Goal.Now.Cloud != nil
	}
	v = r.walk(r.oneKeyMade)
	if !signedIn || len(r.cloud.ARNs()) != 2 {
		t.Errorf("signed in again %v, the keys %v", signedIn, r.cloud.ARNs())
	}
	r.clean()
}

// A key that was made and whose request stands after a stop is bound by the next try, with the question of the engine.
func TestAStoppedSigningKeyIsBoundByTheNextTry(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.walk(at("touch", PhaseRun, func(n Now) bool { return len(r.cloud.ARNs()) == 1 }))
	r.stop()
	r.start()
	r.walk(r.oneKeyMade)
	if n := len(r.cloud.ARNs()); n < 1 {
		t.Fatalf("%d keys", n)
	}
}

// A stopped ceremony that left the finished key: the yes page asks in the words of ritueel apply whether the person stopped
// it, and says of no new key.
func TestAFoundSigningKeyAsksInTheWordsOfApply(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	finished := func(View) bool {
		if len(r.keeper.book.Owners) == 0 || len(r.keeper.book.Owners[0].Bundles) == 0 {
			return false
		}
		found, err := filepath.Glob(filepath.Join(r.bundle(), "requests", "release-*", "*."+handoff.FileProof))
		return err == nil && len(found) > 0
	}
	r.walk(finished)
	r.stop()
	if !finished(View{}) {
		t.Fatal("no finished request stays after the stop")
	}
	sure := ""
	r.on = func(v View) {
		if g := v.Goal; g != nil && g.Now.Ask != nil {
			if step, ok := g.Steps[g.At].(*TouchStep); ok && step.Run == RunCloudKey {
				sure = strings.Join(step.Sure, "\n")
			}
		}
	}
	r.start()
	r.walk(r.oneKeyMade)
	for _, want := range []string{"If you did not stop this ceremony, do not confirm", "no new key is made", "it must show one CreateKey", "never run against"} {
		if !strings.Contains(sure, want) {
			t.Errorf("the page before the yes does not say %q: %s", want, sure)
		}
	}
	if strings.Contains(sure, "AWS KMS makes one key") {
		t.Errorf("the page says that a key is made: %s", sure)
	}
	if n := len(r.cloud.ARNs()); n != 1 {
		t.Errorf("%d keys", n)
	}
}

// addSigningKey is the wish of the button on the page of the key.
func (r *rig) addSigningKey() string {
	_, v := r.view(0)
	return `{"goal":"signing-key","key":"` + v.Owners[0].ID + softwareKeyEnd + `"}`
}

// aSoftwareKeyWithoutSigning is a computer with the main keys made and a signing key on a card left out.
func aSoftwareKeyWithoutSigning(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.want = strings.Replace(softwareCloudWish, `"signPlace":"cloud"`, `"signPlace":"file"`, 1)
	r.start()
	r.walk(r.oneKeyMade)
	r.stop()
	r.cloud = newCloud() // the program takes its sessions when it starts
	r.start()
	return r
}

func TestAddingASigningKey(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	wish := r.addSigningKey()
	p := r.preview(wish)
	if !p.CanStart || p.Warn != cloudUntried {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	r.wish(wish)
	v := r.walk(r.over())
	cloudKeyMade(t, r, v)
	if p := r.preview(wish); !p.CanStart || len(p.Rows) != 2 {
		t.Errorf("the preview after it %s", asJSON(t, p))
	}
	if len(r.faults) > 0 {
		t.Errorf("faults %v", r.faults)
	}
	r.clean()
}

// A wrong setting is said on the page, nothing is written, and the person types it again.
func TestWrongSettingsOfASigningKey(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.cloud.signing = strings.Replace(signingSettingsAct(), cloudRoleARN("signing"), cloudRoleARN("admin"), 1)
	v := r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Now.Signing != nil && v.Goal.Now.Signing.Problem != ""
	})
	if why := v.Goal.Now.Signing.Problem; !strings.Contains(why, "three different roles") {
		t.Errorf("the problem %q", why)
	}
	settings, err := os.ReadFile(filepath.Join(r.bundle(), "ritueel.yaml"))
	if err != nil || strings.Contains(string(settings), "signing_keys") {
		t.Errorf("the settings %s %v", settings, err)
	}
	r.cloud.signing = ""
	r.walk(r.oneKeyMade)
}

// A plan that is ended before AWS was asked for the key takes its entry out again.
func TestEndingThePlanBeforeAKeyTakesTheEntryOut(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.cloud.signedOut = true
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
	r.must(`{"do":"stop"}`)
	r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	r.must(`{"do":"end-plan"}`)
	v := r.walk(func(v View) bool { return v.Goal == nil })
	if notes := asJSON(t, v.Just); !strings.Contains(notes, "No signing key in AWS KMS is made") {
		t.Errorf("the end %s", notes)
	}
	settings, err := os.ReadFile(filepath.Join(r.bundle(), "ritueel.yaml"))
	if err != nil || strings.Contains(string(settings), "signing_keys") {
		t.Errorf("the settings %s %v", settings, err)
	}
	if len(r.cloud.ARNs()) != 0 {
		t.Errorf("keys %v", r.cloud.ARNs())
	}
}

// A person with keys that are not marked as test keys gets no signing key: the plan and the steps say so.
func TestNoSigningKeyForRealKeys(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	f := r.factsNow()
	f.Test = false
	if why := signingRefused(f); why != signingRealRefused {
		t.Errorf("refused %q", why)
	}
}

// The program ends at a write of the ceremony of the signing key, and the goal goes on after it.
func TestASoftwareKeyWithASigningKeyInAWSGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endOnce(t, setUpCloudSigningKey, 4, 1)
}

func TestTheSigningKeyGoesOnAfterAnEndInTheSetUp(t *testing.T) {
	endOnce(t, setUpCloudSigningKey, 4, 2)
}

func TestEveryEndOfTheProgramOfASoftwareKeyWithASigningKeyInAWS(t *testing.T) {
	endsAtEveryWrite(t, setUpCloudSigningKey)
}

// The added signing key has no plan file: after an end of the program the person presses the button again.
func setUpAddSigningKey(t *testing.T) (*rig, func(View) bool) {
	r := aSoftwareKeyWithoutSigning(t)
	r.wish(r.addSigningKey())
	seen := false
	return r, func(v View) bool {
		seen = seen || v.Goal != nil
		if v.Goal != nil || !seen {
			return false
		}
		if _, ok := r.factsNow().cloudSigning(); ok {
			return true
		}
		r.sent = false
		return false
	}
}

func TestAddingASigningKeyGoesOnAfterAnEndOfTheProgram(t *testing.T) {
	endOnce(t, setUpAddSigningKey, 1, 1)
}

func TestEveryEndOfTheProgramOfAddingASigningKey(t *testing.T) {
	endsAtEveryWrite(t, setUpAddSigningKey)
}

// The renewal of a key with its signing key in AWS KMS renews both, and Home and the key page keep the place.
func TestASoftwareKeyWithASigningKeyInAWSIsRenewed(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.walk(finished)
	v := r.walk(r.oneKeyMade)
	wish := `{"goal":"renew","key":"` + v.Owners[0].ID + softwareKeyEnd + `"}`
	before, _ := r.factsNow().cloudSigning()
	r.mu.Lock()
	r.now = r.factsNow().DayEnd.AddDate(0, -2, 0)
	r.mu.Unlock()
	r.stop()
	r.start()
	p := r.preview(wish)
	if !p.CanStart {
		t.Fatalf("the plan %s", asJSON(t, p))
	}
	r.wish(wish)
	v = r.walk(r.over())
	f := r.factsNow()
	if !f.DayEnd.After(r.clock().AddDate(1, 0, 0)) {
		t.Errorf("the signing key ends %s", f.DayEnd)
	}
	after, ok := f.cloudSigning()
	if !ok || after.ARN != before.ARN || after.Name != before.Name {
		t.Errorf("the signing key %+v, and before %+v", after, before)
	}
	keys := v.Changes.Keys
	i := slices.IndexFunc(keys, func(k KeyFacts) bool { return k.Kind == "sign" })
	if i < 0 || keys[i].Cloud == nil || keys[i].Cloud.Key != before.ARN || keys[i].Cloud.Region != cloudRegion {
		t.Errorf("the keys %s", asJSON(t, keys))
	}
	if len(r.faults) > 0 {
		t.Errorf("faults %v", r.faults)
	}
	r.clean()
}
