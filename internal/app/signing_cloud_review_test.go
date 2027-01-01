//go:build linux

package app

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
)

// These tests are the findings of the security review of the signing key in AWS KMS.

func missedStep(v View) bool { return v.Goal != nil && v.Goal.Now.Phase == PhaseMissed }

func settingsText(t *testing.T, r *rig) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.bundle(), "ritueel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeSettings(t *testing.T, r *rig, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.bundle(), "ritueel.yaml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// sureOfYes keeps the lines of the page before the yes of the signing key.
func (r *rig) sureOfYes(sure *string) {
	r.on = func(v View) {
		if g := v.Goal; g != nil && g.Now.Ask != nil {
			if step, ok := g.Steps[g.At].(*TouchStep); ok && step.Run == RunCloudKey {
				*sure = strings.Join(step.Sure, "\n")
			}
		}
	}
}

func leftKeys(v View) (out []Left) {
	for _, l := range v.Left {
		if l.Kind == leftSigningKey {
			out = append(out, l)
		}
	}
	return out
}

// requestMade says that the finished request of the signing key stands.
func (r *rig) requestMade(View) bool {
	if len(r.keeper.book.Owners) == 0 || len(r.keeper.book.Owners[0].Bundles) == 0 {
		return false
	}
	found, err := filepath.Glob(filepath.Join(r.bundle(), "requests", "release-*", "*."+handoff.FileProof))
	return err == nil && len(found) > 0
}

// ZZ1: a mistyped signing role. AWS makes no key, the settings come back with what was typed, and nobody reads that a key
// may be left.
func TestAMistypedSigningRoleCanBeCorrected(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]bool{"tried again": false, "stopped and started again": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := aSoftwareKeyWithoutSigning(t)
			wrong := cloudRoleARN("signign")
			r.cloud.signing = strings.Replace(signingSettingsAct(), cloudRoleARN("signing"), wrong, 1)
			r.wish(r.addSigningKey())
			r.walk(missedStep)
			if n := len(r.cloud.ARNs()); n != 0 {
				t.Fatalf("%d keys", n)
			}
			if said := r.saidAll(); strings.Contains(said, keysLeftTitle) || strings.Contains(said, "may exist") || !strings.Contains(said, noKeyWords) {
				t.Errorf("said %s", said)
			}
			r.cloud.signing = ""
			if stop {
				r.must(`{"do":"stop"}`)
				v := r.walk(func(v View) bool { return v.Goal == nil })
				if len(leftKeys(v)) != 0 {
					t.Errorf("left %s", asJSON(t, v.Left))
				}
				r.wish(r.addSigningKey())
			} else {
				r.must(`{"do":"again"}`)
			}
			v := r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Signing != nil })
			if got := v.Goal.Now.Signing.SigningRole; got != wrong {
				t.Errorf("the form shows %q", got)
			}
			r.walk(r.over())
			e, ok := r.factsNow().cloudSigning()
			if !ok || e.SigningRole != cloudRoleARN("signing") || len(r.cloud.ARNs()) != 1 {
				t.Errorf("the key %+v %v, keys %v", e, ok, r.cloud.ARNs())
			}
			if s := settingsText(t, r); strings.Contains(s, wrong) {
				t.Errorf("the settings keep the wrong role: %s", s)
			}
			r.clean()
		})
	}
}

// ZZ3, YY3: a key that a run left is named after the window closed, and no second key is made silently.
func TestAHalfMadeSigningKeyIsNamed(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.wish(r.addSigningKey())
	r.walk(func(View) bool { return len(r.cloud.ARNs()) == 1 })
	r.stop() // the window is closed while AWS works
	first := r.cloud.ARNs()[0]
	r.start()
	_, v := r.view(0)
	left := leftKeys(v)
	if len(left) != 1 || left[0].Key != first || left[0].Role != cloudRoleARN("deletion") || left[0].Region != cloudRegion || left[0].Why != signingUnused {
		t.Fatalf("left %s", asJSON(t, v.Left))
	}
	if p := r.preview(r.addSigningKey()); !strings.Contains(asJSON(t, p), first) {
		t.Errorf("the plan does not name the key: %s", asJSON(t, p))
	}
	sure := ""
	r.sureOfYes(&sure)
	r.wish(r.addSigningKey())
	v = r.walk(r.over())
	for _, want := range []string{first, "makes a second key", cloudRoleARN("deletion"), signingNoPlan} {
		if !strings.Contains(sure, want) {
			t.Errorf("the page before the yes does not say %q: %s", want, sure)
		}
	}
	if left := leftKeys(v); len(left) != 1 || left[0].Key != first {
		t.Errorf("left after the second key %s", asJSON(t, v.Left))
	}
	if n := countKind(v, leftWorkflow); n != 1 {
		t.Errorf("%d lines of the workflow", n)
	}
	// the goal that only says it again adds no second line
	r.wish(r.addSigningKey())
	if n := countKind(r.walk(r.over()), leftWorkflow); n != 1 {
		t.Errorf("%d lines of the workflow", n)
	}
}

func countKind(v View, kind string) (n int) {
	for _, l := range v.Left {
		if l.Kind == kind {
			n++
		}
	}
	return n
}

// ZZ3b, YY10: the words of a stop and of the ended plan name the key, what becomes of it, and who deletes it and how.
func TestTheStopAndTheEndNameTheKeyThatIsLeft(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.cloud.Fail(kmstest.Fault{Action: "Sign", Code: "AccessDeniedException", Times: 1})
	r.walk(missedStep)
	arn := r.cloud.ARNs()[0]
	said := r.saidAll()
	for _, want := range []string{arn, "the next try makes a second one", cloudRoleARN("deletion"), "schedule-key-deletion"} {
		if !strings.Contains(said, want) {
			t.Errorf("the stop does not say %q: %s", want, said)
		}
	}
	if strings.Contains(said, `\x20`) {
		t.Errorf("escaped characters on a page: %s", said)
	}
	r.must(`{"do":"stop"}`)
	v := r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	end := asJSON(t, v.Goal.End)
	if !strings.Contains(end, arn) || !strings.Contains(end, cloudRoleARN("deletion")) || strings.Contains(end, "goes on with it. Or") {
		t.Errorf("the end %s", end)
	}
	r.must(`{"do":"end-plan"}`)
	v = r.walk(func(v View) bool { return v.Goal == nil })
	if left := leftKeys(v); len(left) != 1 || left[0].Key != arn {
		t.Errorf("left %s", asJSON(t, v.Left))
	}
}

// ZZ4b: the page names the entry that the engine binds.
func TestThePageShowsTheEntryThatIsMade(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.cloud.Principal(cloudRoleARN("other"))
	entry := func(name, role string) wanted.SigningKey {
		return wanted.SigningKey{Name: name, Account: cloudAccount, Region: cloudRegion, AdminRole: cloudRoleARN("admin"), SigningRole: cloudRoleARN(role), DeletionRole: cloudRoleARN("deletion")}
	}
	block := signingBlock(entry("zeta", "signing"))
	writeSettings(t, r, settingsText(t, r)+block+strings.TrimPrefix(signingBlock(entry("alpha", "other")), "signing_keys:\n"))
	r.stop()
	r.start()
	if e, _ := r.factsNow().pendingSigning(); e.Name != "alpha" {
		t.Fatalf("the page takes %q", e.Name)
	}
	sure := ""
	r.sureOfYes(&sure)
	// the values of that entry are sent as they stand
	r.cloud.signing = strings.Replace(signingSettingsAct(), cloudRoleARN("signing"), cloudRoleARN("other"), 1)
	r.wish(r.addSigningKey())
	r.walk(r.over())
	e, _ := r.factsNow().cloudSigning()
	if e.Name != "alpha" || !strings.Contains(sure, cloudRoleARN("other")) {
		t.Errorf("bound %q, and the page said %s", e.Name, sure)
	}
}

// ZZ7: an edit between the page and the button: the page is built again.
func TestAnEditBeforeTheYesBuildsThePageAgain(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.cloud.Principal(cloudRoleARN("other"))
	sure, edited := "", false
	r.on = func(v View) {
		if g := v.Goal; g != nil && g.Now.Ask != nil {
			if step, ok := g.Steps[g.At].(*TouchStep); ok && step.Run == RunCloudKey {
				sure = strings.Join(step.Sure, "\n")
				if !edited {
					edited = true
					writeSettings(t, r, strings.Replace(settingsText(t, r), cloudRoleARN("signing"), cloudRoleARN("other"), 1))
				}
			}
		}
	}
	r.wish(r.addSigningKey())
	r.walk(r.over())
	e, _ := r.factsNow().cloudSigning()
	if !edited || e.SigningRole != cloudRoleARN("other") || !strings.Contains(sure, e.SigningRole) {
		t.Errorf("edited %v, bound %q, and the last page said %s", edited, e.SigningRole, sure)
	}
}

// ZZ8: after a wrong admin role, Continue leads back to the settings.
func TestAWrongAdminRoleCanBeCorrected(t *testing.T) {
	t.Parallel()
	r := cloudKeyRig(t)
	r.cloud.signing = strings.Replace(signingSettingsAct(), cloudRoleARN("admin"), cloudRoleARN("admni"), 1)
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
	r.cloud.signing = ""
	r.must(`{"do":"stop"}`)
	r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	r.must(`{"do":"continue"}`)
	v := r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Open && (v.Goal.Now.Signing != nil || v.Goal.Now.Cloud != nil)
	})
	if v.Goal.Now.Signing == nil {
		t.Fatalf("no settings: %s", asJSON(t, v.Goal.Now))
	}
	r.walk(r.oneKeyMade)
}

// ZZ9, YY11: a finished key that cannot be bound is said with the reason and the way out, and both ways work.
func TestAFinishedKeyThatCannotBeBoundHasAWayOut(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		damage func(*kmstest.Key)
		// restore undoes the damage, and nil takes the request away in its place.
		restore func(k *kmstest.Key, was kmstest.Key)
		keys    int
	}{
		{"the policy was changed and is set back", func(k *kmstest.Key) {
			k.Policy = strings.ReplaceAll(k.Policy, "role/ritueel-signing", "role/ritueel-glass")
		},
			func(k *kmstest.Key, was kmstest.Key) { k.Policy = was.Policy }, 1},
		{"the key waits for its deletion", func(k *kmstest.Key) { k.State = types.KeyStatePendingDeletion }, nil, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := cloudKeyRig(t)
			r.walk(r.requestMade)
			r.stop()
			arn := r.cloud.ARNs()[0]
			var was kmstest.Key
			r.cloud.Change(arn, func(k *kmstest.Key) { was = *k; c.damage(k) })
			r.start()
			r.walk(missedStep)
			said := r.saidAll()
			for _, want := range []string{arn, "The reason:", "requests/release-", "does not say yet that your main key signed for this key"} {
				if !strings.Contains(said, want) {
					t.Errorf("nobody read %q: %s", want, said)
				}
			}
			if c.restore != nil {
				r.cloud.Change(arn, func(k *kmstest.Key) { c.restore(k, was) })
			} else {
				found, err := filepath.Glob(filepath.Join(r.bundle(), "requests", "release-*"))
				if err != nil || len(found) != 1 {
					t.Fatalf("requests %v %v", found, err)
				}
				if err := os.RemoveAll(found[0]); err != nil {
					t.Fatal(err)
				}
			}
			r.must(`{"do":"again"}`)
			v := r.walk(r.oneKeyMade)
			if n := len(r.cloud.ARNs()); n != c.keys {
				t.Errorf("%d keys", n)
			}
			if _, ok := r.factsNow().cloudSigning(); !ok {
				t.Errorf("no signing key: %s", r.saidAll())
			}
			if left := leftKeys(v); len(left) != c.keys-1 {
				t.Errorf("left %s", asJSON(t, v.Left))
			}
			r.clean() // the history is clean
		})
	}
}

// XX2, UU, VV: a stopped "Add a signing key" that made nothing leaves no entry, and one that stays blocks no renewal.
func TestAStoppedSigningKeyLeavesNoEntryAndBlocksNoRenewal(t *testing.T) {
	t.Parallel()
	for name, stays := range map[string]bool{"stopped by the person": false, "the window was closed": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := aSoftwareKeyWithoutSigning(t)
			r.cloud.signedOut = true
			r.wish(r.addSigningKey())
			r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
			if !stays {
				r.must(`{"do":"stop"}`)
				r.walk(func(v View) bool { return v.Goal == nil })
			}
			r.stop()
			if got := strings.Contains(settingsText(t, r), "signing_keys"); got != stays {
				t.Fatalf("the entry stays %v", got)
			}
			r.cloud.signedOut = false
			r.start()
			r.faults = nil // the end of the window is heard as one
			renew := strings.Replace(r.addSigningKey(), `"signing-key"`, `"renew"`, 1)
			if p := r.preview(renew); p.CanStart || !strings.Contains(p.Why, "Nothing is due yet") {
				t.Errorf("before it is due %s", asJSON(t, p))
			}
			r.stop()
			r.tenMonthsOn()
			r.start()
			if p := r.preview(renew); !p.CanStart || strings.Contains(p.Lead, "0001") || !strings.Contains(p.Lead, "standby key is confirmed until ") {
				t.Errorf("when it is due %s", asJSON(t, p))
			}
			if p := r.preview(r.addSigningKey()); p.CanStart || p.Why != signingRenewFirst {
				t.Errorf("adding while a renewal is due %s", asJSON(t, p))
			}
			r.wish(renew)
			r.walk(r.over())
			if p := r.preview(r.addSigningKey()); !p.CanStart {
				t.Errorf("after the renewal %s", asJSON(t, p))
			}
			if len(r.faults) > 0 {
				t.Errorf("faults %v", r.faults)
			}
			r.clean()
		})
	}
}

// YY5: an entry that was written by hand and is sent as it stands is used.
func TestAHandWrittenEntrySentUnchangedIsUsed(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	k := wanted.SigningKey{Name: "mine", Account: cloudAccount, Region: cloudRegion, AdminRole: cloudRoleARN("admin"), SigningRole: cloudRoleARN("signing"), DeletionRole: cloudRoleARN("deletion")}
	text := settingsText(t, r) + signingBlock(k) + "# by hand\n"
	writeSettings(t, r, text)
	r.stop()
	r.start()
	r.wish(r.addSigningKey())
	r.walk(r.over())
	e, ok := r.factsNow().cloudSigning()
	if !ok || e.Name != "mine" || settingsText(t, r) != text {
		t.Errorf("%+v %v %s", e, ok, r.saidAll())
	}
}

// ZZ6: an ended signing key does not count. It is said to be ended, and a new one takes the place of its entry.
func TestAnEndedSigningKeyIsNotOfferedAsGood(t *testing.T) {
	// not parallel: the goal that ends the key is in the list of goals only while this test runs
	before := goals
	goals = append(slices.Clone(goals), endSigningGoal{})
	t.Cleanup(func() { goals = before })
	for name, byHand := range map[string]bool{"the entry of ritueel": false, "an entry by hand": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := cloudKeyRig(t)
			r.walk(r.oneKeyMade)
			old, _ := r.factsNow().cloudSigning()
			r.wish(strings.Replace(r.addSigningKey(), `"signing-key"`, `"zz-end"`, 1))
			r.walk(r.over())
			if e, ok := r.factsNow().cloudSigning(); ok || len(r.factsNow().Software.Signing) != 0 {
				t.Fatalf("the ended key counts: %+v %+v", e, r.factsNow().Software.Signing)
			}
			if byHand {
				writeSettings(t, r, settingsText(t, r)+"# by hand\n")
				r.stop()
				r.start()
				if p := r.preview(r.addSigningKey()); p.CanStart || p.Why != endedWords(old.Name) {
					t.Fatalf("the plan %s", asJSON(t, p))
				}
				writeSettings(t, r, strings.TrimSuffix(strings.TrimSuffix(settingsText(t, r), "# by hand\n"), signingBlock(old.SigningKey)))
				r.stop()
				r.start()
			}
			p := r.preview(r.addSigningKey())
			if !p.CanStart || len(p.Rows) != 4 || !byHand && !strings.Contains(p.Lead, old.Name+" is ended") {
				t.Fatalf("the plan %s", asJSON(t, p))
			}
			r.wish(r.addSigningKey())
			r.walk(r.over())
			e, ok := r.factsNow().cloudSigning()
			if !ok || e.Name == old.Name || e.ARN == old.ARN {
				t.Errorf("the new key %+v %v: %s", e, ok, r.saidAll())
			}
			if s := settingsText(t, r); strings.Contains(s, "name: "+old.Name+"\n") {
				t.Errorf("the entry of the ended key stays: %s", s)
			}
		})
	}
}

// endSigningGoal ends the signing key, as ritueel revoke --lost does. Only the tests have it.
type endSigningGoal struct{}

func (endSigningGoal) ID() string               { return "zz-end" }
func (endSigningGoal) Resume(Plan) (Job, error) { return nil, nil }
func (endSigningGoal) Read(m window.Message) (Job, error) {
	w, ok := readChange(m)
	if !ok || w.Goal != "zz-end" {
		return nil, nil
	}
	return &endSigningJob{addKeyJob{owner: strings.TrimSuffix(w.Key, softwareKeyEnd)}}, nil
}

type endSigningJob struct{ addKeyJob }

func (j *endSigningJob) Preview(*Facts) (any, error) { return ChangesPreview{CanStart: true}, nil }
func (j *endSigningJob) Outline(f *Facts) Outline {
	e, _ := f.cloudSigning()
	step := &TouchStep{Base: Base{Kind: "touch", Title: "end"}, Cards: []string{"root-a"}, Card: "root-a"}
	return Outline{Title: "end", Way: waySoftware, Place: placeCards, Parts: []string{"end"}, Later: true, Steps: []Work{{View: step, Do: func(ctx context.Context, l *Leader) error {
		return l.Ceremony(ctx, Ceremony{Kind: next.CardRevocation, Phase: PhaseRun, Name: f.Name, Step: step,
			Keys: &ceremony.NamedKeys{End: []ceremony.EndKey{{Fingerprint: e.Fingerprint, Reason: openpgp.Compromised}}}})
	}}}}
}
