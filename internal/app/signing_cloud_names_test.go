//go:build linux

package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// These tests are the findings of the second security review of the signing key in AWS KMS: which key a text is about.

// createdTag is the tag that tells two keys with one description apart.
const createdTag = "ritueel:openpgp-created"

// askedNames are the names that the history of the bundle asked AWS for, in its order.
func askedNames(t *testing.T, r *rig) (names []string) {
	t.Helper()
	plans, err := filepath.Glob(filepath.Join(r.bundle(), "history", "*", files.PlanFile))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(plans)
	for _, path := range plans {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := files.ReadPlan(raw)
		if err != nil || plan.CloudSigningKey == nil || plan.CloudSigningKey.KeyARN != "" {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(path), files.BirthsFile)); err != nil || len(b) == 0 {
			continue
		}
		sub, _ := plan.CloudSigningSubkey()
		names = append(names, sub.Entry)
	}
	return names
}

func (r *rig) stopGoal() View {
	r.t.Helper()
	r.must(`{"do":"stop"}`)
	return r.walk(func(v View) bool { return v.Goal == nil })
}

func (r *rig) restart() {
	r.t.Helper()
	r.stop()
	r.start()
	r.mu.Lock()
	r.faults = nil // the end of the window is heard as one
	r.mu.Unlock()
}

// closeWords are the words of every close of the history, as the person read them before the yes.
func closeWords(t *testing.T, r *rig) string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(r.bundle(), "history", "*-close-*", files.TranscriptFile))
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, path := range found {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, string(b))
	}
	return strings.Join(all, "\n")
}

var (
	refusedOnce  = kmstest.Fault{Action: "CreateKey", Code: "AccessDeniedException", Times: 1}
	refusedTwice = kmstest.Fault{Action: "CreateKey", Code: "AccessDeniedException", Times: 2}
	lostWithKey  = kmstest.Fault{Action: "CreateKey", After: true, Times: 1}
	lostNoKey    = kmstest.Fault{Action: "CreateKey", Code: "KMSInternalException", Times: 1}
	endedSession = kmstest.Fault{Action: "Sign", Code: "ExpiredTokenException", Times: 1}
)

// N1: whatever became of a request, the next key gets a name that AWS never heard, so that no description fits two keys.
func TestANewSigningKeyGetsANameThatAWSNeverHeard(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		fault kmstest.Fault
		asks  int
		// again tries again in the same goal, and else the person stops and starts ritueel again.
		again bool
	}{
		"refused, and tried again":             {refusedOnce, 2, true},
		"refused, and started again":           {refusedOnce, 2, false},
		"refused twice":                        {refusedTwice, 3, true},
		"a lost answer, and tried again":       {lostWithKey, 2, true},
		"a lost answer, and started again":     {lostWithKey, 2, false},
		"no key and no answer, started again":  {lostNoKey, 2, false},
		"the session ended, and signed in new": {endedSession, 2, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := aSoftwareKeyWithoutSigning(t)
			r.cloud.Fail(c.fault)
			r.wish(r.addSigningKey())
			r.walk(missedStep)
			if !c.again {
				r.stopGoal()
				r.restart()
				r.wish(r.addSigningKey())
			}
			r.walk(r.over())
			names := askedNames(t, r)
			if len(names) != c.asks {
				t.Fatalf("AWS was asked for %q", names)
			}
			if slices.Sort(names); len(slices.Compact(slices.Clone(names))) != len(names) {
				t.Errorf("one name for two keys: %q", names)
			}
			if e, ok := r.factsNow().cloudSigning(); !ok || !slices.Contains(names, e.Name) {
				t.Errorf("the bound key %+v %v, asked %q", e, ok, names)
			}
			r.clean()
		})
	}
}

// N1, N8: every text about a key whose name did not come back says that it only may be there, gives the tag that no other key
// has, and says that it is not the key that is bound.
func TestALeftKeyWithoutANameIsNeverTheGoodOne(t *testing.T) {
	t.Parallel()
	for name, fault := range map[string]kmstest.Fault{"a key was made": lostWithKey, "no key was made": lostNoKey} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := aSoftwareKeyWithoutSigning(t)
			r.cloud.Fail(fault)
			r.wish(r.addSigningKey())
			r.walk(missedStep)
			if n := len(r.factsNow().Software.Left); n != 1 {
				t.Fatalf("%d runs are left", n)
			}
			plans, _ := filepath.Glob(filepath.Join(r.bundle(), "history", "*", files.PlanFile))
			slices.Sort(plans)
			raw, err := os.ReadFile(plans[len(plans)-1])
			if err != nil {
				t.Fatal(err)
			}
			plan, err := files.ReadPlan(raw)
			if err != nil {
				t.Fatal(err)
			}
			created := plan.CeremonyTime
			for _, arn := range r.cloud.ARNs() {
				if k, _ := r.cloud.Get(arn); k.Tags[createdTag] != created {
					t.Fatalf("the tags %v, and the plan %s", k.Tags, created)
				}
			}
			tells := func(where, text string) {
				t.Helper()
				for _, want := range []string{createdTag, created, "may "} {
					if !strings.Contains(text, want) {
						t.Errorf("%s does not say %q: %s", where, want, text)
					}
				}
			}
			tells("the stop", r.saidAll())
			r.stopGoal()
			r.restart()
			tells("the plan", asJSON(t, r.preview(r.addSigningKey())))
			sure := ""
			r.sureOfYes(&sure)
			r.wish(r.addSigningKey())
			v := r.walk(r.over())
			tells("the page before the yes", sure)
			tells("the close", closeWords(t, r))
			good, ok := r.factsNow().cloudSigning()
			if !ok {
				t.Fatal("no key is bound")
			}
			r.restart()
			for where, view := range map[string]View{"after the goal": v, "after a start": r.view0()} {
				left := leftKeys(view)
				if len(left) != 1 || left[0].Key != "" {
					t.Fatalf("%s: left %s", where, asJSON(t, view.Left))
				}
				text := asJSON(t, left)
				if !strings.Contains(text, created) || !strings.Contains(text, good.ARN) {
					t.Errorf("%s: the line does not tell the keys apart: %s", where, text)
				}
			}
			words := strings.Join(r.factsNow().Software.Left[0].words(), " ")
			tells("the end of a plan", words)
			if !strings.Contains(words, "not "+good.ARN) {
				t.Errorf("the words do not say which key it is not: %s", words)
			}
		})
	}
}

// Point 2: a refusal that was heard stays known after a restart, and nothing says that a key may be left.
func TestARefusalIsKnownAfterARestart(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.cloud.Fail(refusedOnce)
	r.wish(r.addSigningKey())
	r.walk(missedStep)
	if v := r.stopGoal(); len(leftKeys(v)) != 0 {
		t.Errorf("left %s", asJSON(t, v.Left))
	}
	r.restart()
	if left := leftKeys(r.view0()); len(left) != 0 {
		t.Errorf("after a start: left %s", asJSON(t, left))
	}
	if p := asJSON(t, r.preview(r.addSigningKey())); strings.Contains(p, "left") {
		t.Errorf("the plan %s", p)
	}
	if said := closeWords(t, r); said == "" || strings.Contains(said, "may exist") || strings.Contains(said, "costs money") {
		t.Errorf("the close says %s", said)
	}
	if strings.Contains(settingsText(t, r), "signing_keys") {
		t.Error("the entry stays") // N6
	}
	r.clean()
}

// N1 (3): a key that a record names as bound is never called left, also when somebody took its request away.
func TestABoundKeyIsNeverCalledLeft(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.wish(r.addSigningKey())
	r.walk(r.requestMade)
	r.stop()
	r.start()
	r.wish(r.addSigningKey())
	r.walk(r.over())
	good, ok := r.factsNow().cloudSigning()
	if !ok || len(r.cloud.ARNs()) != 1 {
		t.Fatalf("the key %+v %v", good, ok)
	}
	if closeWords(t, r) == "" {
		t.Fatal("no stopped run is in the history")
	}
	if left := leftKeys(r.view0()); len(left) != 0 {
		t.Errorf("left %s", asJSON(t, left))
	}
	// the record alone says it: neither the request nor the list of the names is asked
	if err := os.RemoveAll(filepath.Join(r.bundle(), "requests", good.Name)); err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(r.bundle())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	sw := SoftwareFacts{}
	if err := sw.signingHistory(fsys, nil); err != nil {
		t.Fatal(err)
	}
	if len(sw.Left) != 0 || !slices.Equal(sw.Good, []string{good.ARN}) || !slices.Equal(sw.Asked, []string{good.Name}) {
		t.Errorf("the history says: left %+v, good %q, asked %q", sw.Left, sw.Good, sw.Asked)
	}
}

// The page refuses a View with a member or a word that it does not know. So these are the lines as the program sends them,
// and ui/src/app/areas/aws/signing.test.tsx reads the same text.
func TestTheLinesOfALeftKeyHaveTheFormOfThePage(t *testing.T) {
	t.Parallel()
	const arn = "arn:aws:kms:" + cloudRegion + ":" + cloudAccount + ":key/"
	plan := files.CloudSigningPlan{Account: cloudAccount, Region: cloudRegion, DeletionRole: cloudRoleARN("deletion")}
	named := SigningLeftover{Name: "release-2026", Plan: plan, ARN: arn + "left", Created: "2026-12-30T10:00:00Z"}
	stands, apply, entry := named, named, named
	stands.Finished, stands.Stands = true, true
	apply.Finished, apply.Stands, apply.Beside = true, true, true
	entry.Finished = true
	lost := named
	lost.ARN, lost.Not = "", []string{arn + "good"}
	s := &Sitting{bundles: []*Facts{{Software: &SoftwareFacts{Left: []SigningLeftover{lost, stands, apply, entry, named}}}}}
	var got []string
	for _, l := range s.signingLeft() {
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, string(raw))
	}
	page, err := os.ReadFile("../../ui/src/app/areas/aws/signing.test.tsx")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("%d lines", len(got))
	}
	for _, line := range got {
		if !strings.Contains(string(page), "'"+line+"'") {
			t.Errorf("the test of the page does not read this line: %s", line)
		}
	}
}

// N1, with two owners in one account: a key of one is never left for the other, and no name is given twice.
func TestTwoOwnersInOneAccount(t *testing.T) {
	t.Parallel()
	const at = "arn:aws:kms:" + cloudRegion + ":" + cloudAccount + ":key/"
	place := files.CloudSigningPlan{Account: cloudAccount, Region: cloudRegion, DeletionRole: cloudRoleARN("deletion")}
	now := func() time.Time { return time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC) }
	mine := &Facts{Dir: t.TempDir(), now: now, Software: &SoftwareFacts{Good: []string{at + "a"}, Asked: []string{"release-2026-12"},
		Left: []SigningLeftover{{Name: "release-2026-12", Plan: place, Created: "2026-12-29T00:00:00Z"}, {Name: "x", ARN: at + "b", Plan: place}}}}
	mine.Software.Left[0].isNot(mine.Software.Good)
	other := &Facts{Dir: t.TempDir(), now: now, Software: &SoftwareFacts{Bound: []string{"release-2026-12-2"},
		Good: []string{at + "b", "arn:aws:kms:eu-west-1:" + cloudAccount + ":key/c"}}}
	tellApart([]*Facts{{}, mine, other})
	left := mine.Software.Left
	if len(left) != 1 || left[0].ARN != "" || !slices.Equal(left[0].Not, []string{at + "a", at + "b"}) {
		t.Errorf("left %+v", left)
	}
	if words := strings.Join(left[0].words(), " "); !strings.Contains(words, "It is not "+at+"a or "+at+"b, which a main key signed for.") {
		t.Errorf("the words %s", words)
	}
	if name := signingName(mine); name != "release-2026-12-3" {
		t.Errorf("the next name is %q", name)
	}
}

// N5: a run that stopped before AWS was asked blames neither AWS nor the settings.
func TestNoKeyForAReasonThatIsNotOfAWS(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err         error
		want        string
		known, form bool
	}{
		"the journal was not written": {errors.New("no space left"), "before it asked AWS", false, false},
		"another call":                {&cloudkms.CallError{Call: "GetCallerIdentity"}, "GetCallerIdentity", true, false},
		"a refusal":                   {&cloudkms.CallError{Call: "CreateKey", Code: "AccessDeniedException"}, "AccessDeniedException", true, true},
	} {
		words, form, known := noKeyReason(c.err)
		if !strings.Contains(words, c.want) || !strings.Contains(words, "o key was made") || form != c.form || known != c.known || !c.form && strings.Contains(words, "AWS refused to make") {
			t.Errorf("%s: %q %v %v", name, words, form, known)
		}
	}
}

// N2: a finished request whose entry was taken out of ritueel.yaml is not gone on with, and nobody gets two keys silently.
func TestAFinishedKeyWithoutItsEntryIsNamed(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	before := settingsText(t, r)
	r.wish(r.addSigningKey())
	r.walk(r.requestMade)
	r.stop()
	first, with := r.cloud.ARNs()[0], settingsText(t, r)
	writeSettings(t, r, before)
	r.start()
	left := leftKeys(r.view0())
	if len(left) != 1 || left[0].Key != first || left[0].Why == signingStands {
		t.Fatalf("left %s", asJSON(t, left))
	}
	if p := asJSON(t, r.preview(r.addSigningKey())); !strings.Contains(p, first) || !strings.Contains(p, "ritueel.yaml") {
		t.Errorf("the plan does not name the first key and its entry: %s", p)
	}
	sure := ""
	r.sureOfYes(&sure)
	r.wish(r.addSigningKey())
	r.walk(func(View) bool { return sure != "" })
	if !strings.Contains(sure, first) || !strings.Contains(sure, "AWS KMS makes one key") {
		t.Errorf("the page before the yes: %s", sure)
	}
	// with its entry back, the first key is bound and no other is made
	r.stop()
	writeSettings(t, r, with)
	r.start()
	if left := leftKeys(r.view0()); len(left) != 1 || left[0].Why != signingStands {
		t.Errorf("with the entry back: left %s", asJSON(t, left))
	}
	r.on = nil
	r.wish(r.addSigningKey())
	r.walk(r.over())
	if e, _ := r.factsNow().cloudSigning(); e.ARN != first || len(r.cloud.ARNs()) != 1 {
		t.Errorf("bound %q of %q", e.ARN, r.cloud.ARNs())
	}
}

// The entry of a finished key was changed: the plan says which settings the key was made with, and both ways out work.
func TestAChangedEntryOfAFinishedKeyIsSaidWithItsOldSettings(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	without := settingsText(t, r)
	r.wish(r.addSigningKey())
	r.walk(r.requestMade)
	r.stop()
	first, with := r.cloud.ARNs()[0], settingsText(t, r)
	// a person changes the signing role and the deletion role
	writeSettings(t, r, strings.NewReplacer(cloudRoleARN("signing"), cloudRoleARN("other"), cloudRoleARN("deletion"), cloudRoleARN("gone")).Replace(with))
	r.start()
	p := r.preview(r.addSigningKey())
	if p.CanStart {
		t.Fatalf("the plan can start: %s", asJSON(t, p))
	}
	for _, want := range []string{first, "signing_role: " + cloudRoleARN("signing"), "deletion_role: " + cloudRoleARN("deletion"),
		"Or take the entry release-2026-12 out of signing_keys", "the line signing_keys: too", "another key"} {
		if !strings.Contains(p.Why, want) {
			t.Errorf("no %q in %q", want, p.Why)
		}
	}
	for _, not := range []string{"admin_role", "region: ", "account: ", cloudRoleARN("other")} {
		if strings.Contains(p.Why, not) {
			t.Errorf("%q in %q", not, p.Why)
		}
	}

	// the first way: the old settings again
	r.stop()
	writeSettings(t, r, with)
	r.start()
	if p := r.preview(r.addSigningKey()); !p.CanStart || !strings.Contains(p.Lead, first) {
		t.Errorf("with the old settings: %s", asJSON(t, p))
	}

	// the other way: without the entry a new key is made, and the plan names the old one with the settings of its entry
	r.stop()
	writeSettings(t, r, without)
	r.start()
	p = r.preview(r.addSigningKey())
	if words := asJSON(t, p); !p.CanStart || !strings.Contains(words, first) || !strings.Contains(words, "signing_role: "+cloudRoleARN("signing")) {
		t.Errorf("without the entry: %s", words)
	}
	r.wish(r.addSigningKey())
	r.walk(r.over())
	if e, ok := r.factsNow().cloudSigning(); !ok || e.ARN == first || e.Name != "release-2026-12-2" || len(r.cloud.ARNs()) != 2 {
		t.Errorf("bound %v %q with the name %s, of %q", ok, e.ARN, e.Name, r.cloud.ARNs())
	}
}

// The program ended after the new set of files and before the record: the main key signed for the key already, and the
// history does not say it. No text may say that it did not sign.
func TestAKeyThatWasSignedForWithoutARecordIsNotCalledUnsigned(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.wish(r.addSigningKey())
	r.walk(r.over())
	e, _ := r.factsNow().cloudSigning()
	r.stop()
	records, err := filepath.Glob(filepath.Join(r.bundle(), "history", "*", files.RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(records)
	if err := os.Remove(records[len(records)-1]); err != nil {
		t.Fatal(err)
	}
	r.start()
	p := asJSON(t, r.preview(r.addSigningKey()))
	if !strings.Contains(p, e.ARN) || strings.Contains(p, "did not sign") {
		t.Errorf("the plan of %s: %s", e.ARN, p)
	}
	if words := strings.Join(boundRefused(e, &ceremony.RefusedError{}), " "); strings.Contains(words, "did not sign") {
		t.Errorf("a refusal says %s", words)
	}
}

// The start holds the signing keys of all owners beside each other: an older copy of the folder, from before the key was
// signed for, does not call the good key left.
func TestAnOldCopyOfAnotherOwnerDoesNotCallTheGoodKeyLeft(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.wish(r.addSigningKey())
	r.walk(r.requestMade)
	r.stop()
	old := r.bundle() + "-old"
	if err := os.CopyFS(old, os.DirFS(r.bundle())); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.wish(r.addSigningKey())
	r.walk(r.over())
	good, ok := r.factsNow().cloudSigning()
	if !ok {
		t.Fatal("no key is bound")
	}
	r.stop()
	second := r.keeper.book.Owners[0]
	second.ID, second.Name, second.Bundles = "owner-2", "Second", []string{old}
	r.keeper.book.Owners = append(r.keeper.book.Owners, second)
	r.start()
	v := r.view0()
	r.s.mu.Lock()
	n := 0
	for _, f := range r.s.bundles {
		if f.Software != nil {
			n++
		}
	}
	r.s.mu.Unlock()
	if len(v.Owners) != 2 || n != 2 {
		t.Fatalf("%d owners with %d folders of a software key", len(v.Owners), n)
	}
	for _, l := range leftKeys(v) {
		if l.Key == good.ARN {
			t.Errorf("the good key is called left: %s", asJSON(t, l))
		}
	}
}

// Once another key signs, "Add a signing key" goes on with no left key: no line may say that it does.
func TestALeftKeyBesideAKeyThatSigns(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	before := settingsText(t, r)
	r.wish(r.addSigningKey())
	r.walk(r.requestMade)
	r.stop()
	first, with := r.cloud.ARNs()[0], settingsText(t, r)
	writeSettings(t, r, before)
	r.cloud.Principal(cloudRoleARN("other")) // each key has a signing role of its own
	r.cloud.signing = strings.Replace(signingSettingsAct(), cloudRoleARN("signing"), cloudRoleARN("other"), 1)
	r.start()
	r.wish(r.addSigningKey())
	r.walk(r.over())
	goesOn := func(want bool) {
		t.Helper()
		k := r.factsNow().Software.Left
		if len(k) != 1 || k[0].ARN != first {
			t.Fatalf("left %+v", k)
		}
		words := strings.Join(k[0].words(), " ")
		if strings.Contains(words, "“Add a signing key”") || strings.Contains(words, "ritueel apply") != want || !strings.Contains(words, cloudRoleARN("deletion")) {
			t.Errorf("the words %s", words)
		}
		if l := leftKeys(r.view0()); len(l) != 1 || l[0].Why == signingStands || l[0].Why == signingEntry || (l[0].Why == signingUnused) == want {
			t.Errorf("the line %s", asJSON(t, l))
		}
	}
	goesOn(false)
	// the entry is put back by hand, beside that of the key that signs
	r.stop()
	entry := strings.TrimPrefix(strings.TrimPrefix(with, before), "signing_keys:\n")
	writeSettings(t, r, settingsText(t, r)+entry)
	r.start()
	goesOn(true)
}

// The plan of a finished key that is only to be signed for says so, and of no new key.
func TestThePlanOfAFinishedKeyMakesNoKey(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.cloud.Fail(kmstest.Fault{Action: "Sign", Code: "AccessDeniedException", Times: 1})
	r.wish(r.addSigningKey())
	r.walk(missedStep)
	first := r.cloud.ARNs()[0]
	r.must(`{"do":"again"}`)
	r.walk(r.requestMade)
	r.restart()
	p := r.preview(r.addSigningKey())
	text := asJSON(t, p)
	if !p.CanStart || strings.Contains(text, "a second key") || strings.Contains(text, "AWS KMS makes it") || !strings.Contains(text, "no new key is made") {
		t.Errorf("the plan %s", text)
	}
	r.wish(r.addSigningKey())
	v := r.walk(r.over())
	if left := leftKeys(v); len(left) != 1 || left[0].Key != first {
		t.Errorf("left %s", asJSON(t, left))
	}
}

// N3: a renewal that became due while a stopped run stood is said as that, and can be done then.
func TestARenewalThatIsDueAfterAStoppedKeyIsSaid(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	r.wish(r.addSigningKey())
	r.walk(func(View) bool { return len(r.cloud.ARNs()) == 1 })
	r.stop()
	r.tenMonthsOn()
	r.start()
	if p := asJSON(t, r.preview(r.addSigningKey())); !strings.Contains(p, "stopped") {
		t.Errorf("the plan does not say that a stopped run is closed first: %s", p)
	}
	r.wish(r.addSigningKey())
	r.walk(func(v View) bool { return missedStep(v) || v.Goal == nil && len(r.saidNow()) > 0 })
	said := r.saidAll()
	if strings.Contains(said, "outside this window") || !strings.Contains(said, signingRenewFirst) {
		t.Errorf("said %s", said)
	}
	renew := strings.Replace(r.addSigningKey(), `"signing-key"`, `"renew"`, 1)
	if p := r.preview(renew); !p.CanStart {
		t.Fatalf("the renewal %s", asJSON(t, p))
	}
	r.wish(renew)
	r.walk(r.over())
	if p := r.preview(r.addSigningKey()); !p.CanStart {
		t.Errorf("after the renewal %s", asJSON(t, p))
	}
}

// N4: the form reads an entry that was written by hand again each time, and asks for another name when AWS heard the old one.
func TestAHandWrittenEntryCanBeCorrectedWhileTheFormStands(t *testing.T) {
	t.Parallel()
	r := aSoftwareKeyWithoutSigning(t)
	k := wanted.SigningKey{Name: "mine", Account: cloudAccount, Region: cloudRegion, AdminRole: cloudRoleARN("admin"), SigningRole: cloudRoleARN("signign"), DeletionRole: cloudRoleARN("deletion")}
	writeSettings(t, r, settingsText(t, r)+signingBlock(k)+"# by hand\n")
	r.restart()
	r.cloud.signing = strings.Replace(signingSettingsAct(), cloudRoleARN("signing"), cloudRoleARN("signign"), 1)
	r.wish(r.addSigningKey())
	r.walk(missedStep)
	r.cloud.signing = ""
	r.must(`{"do":"again"}`)
	v := r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Now.Signing != nil && v.Goal.Now.Signing.Problem != ""
	})
	if why := v.Goal.Now.Signing.Problem; !strings.Contains(why, "by hand") || !strings.Contains(why, "another name") {
		t.Errorf("the form says %q", why)
	}
	corrected := strings.Replace(settingsText(t, r), cloudRoleARN("signign"), cloudRoleARN("signing"), 1)
	writeSettings(t, r, strings.Replace(corrected, "name: mine\n", "name: mine-2\n", 1))
	r.walk(r.over())
	e, ok := r.factsNow().cloudSigning()
	if !ok || e.Name != "mine-2" || e.SigningRole != cloudRoleARN("signing") || !strings.HasSuffix(settingsText(t, r), "# by hand\n") {
		t.Errorf("the key %+v %v, the settings %s", e, ok, settingsText(t, r))
	}
}

// N5: a refusal is said with what AWS said, and only a mistake in the settings sends the person to the settings.
func TestARefusalOfAWSIsSaidWithItsReason(t *testing.T) {
	t.Parallel()
	for code, c := range map[string]struct {
		want string
		form bool
	}{
		"AccessDeniedException":            {noKeyWords, true},
		"MalformedPolicyDocumentException": {noKeyWords, true},
		"LimitExceededException":           {"limit", false},
		"ThrottlingException":              {"too many calls", false},
		"TagException":                     {"TagException", false},
	} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			r := aSoftwareKeyWithoutSigning(t)
			r.cloud.Fail(kmstest.Fault{Action: "CreateKey", Code: code, Times: 1})
			r.wish(r.addSigningKey())
			r.walk(missedStep)
			said := r.saidAll()
			if !strings.Contains(said, c.want) || !strings.Contains(said, code) || !strings.Contains(said, "o key was made") || strings.Contains(said, noKeyWords) != c.form {
				t.Errorf("said %s", said)
			}
			form := false
			r.on = func(v View) { form = form || v.Goal != nil && v.Goal.Now.Signing != nil }
			r.must(`{"do":"again"}`)
			r.walk(r.over())
			if form != c.form {
				t.Errorf("the settings were asked again: %v", form)
			}
		})
	}
}

// N6: an entry that no key belongs to does not stay when the goal is stopped, and the plan says it when the window was closed.
func TestTheEntryOfAStoppedKeyIsNoSecret(t *testing.T) {
	t.Parallel()
	t.Run("a lost answer, and stopped", func(t *testing.T) {
		t.Parallel()
		r := aSoftwareKeyWithoutSigning(t)
		r.cloud.Fail(lostWithKey)
		r.wish(r.addSigningKey())
		r.walk(missedStep)
		r.stopGoal()
		if strings.Contains(settingsText(t, r), "signing_keys") {
			t.Error("the entry stays")
		}
	})
	t.Run("the window closed at the sign-in", func(t *testing.T) {
		t.Parallel()
		r := aSoftwareKeyWithoutSigning(t)
		r.cloud.signedOut = true
		r.wish(r.addSigningKey())
		r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
		r.restart()
		e, ok := r.factsNow().pendingSigning()
		if p := asJSON(t, r.preview(r.addSigningKey())); !ok || !strings.Contains(p, "the entry "+e.Name) {
			t.Errorf("the plan does not name the entry %q: %s", e.Name, p)
		}
	})
}

// N7: the line of the release workflow is that of the key that signs, and an ended key has none.
func TestTheWorkflowLineOfAnEndedKeyGoes(t *testing.T) {
	// not parallel: the goal that ends the key is in the list of goals only while this test runs
	before := goals
	goals = append(slices.Clone(goals), endSigningGoal{})
	t.Cleanup(func() { goals = before })
	r := cloudKeyRig(t)
	r.walk(r.oneKeyMade)
	r.wish(strings.Replace(r.addSigningKey(), `"signing-key"`, `"zz-end"`, 1))
	if n := countKind(r.walk(r.over()), leftWorkflow); n != 0 {
		t.Errorf("%d lines for the ended key", n)
	}
	r.wish(r.addSigningKey())
	v := r.walk(r.over())
	e, _ := r.factsNow().cloudSigning()
	for _, l := range v.Left {
		if l.Kind == leftWorkflow && l.Key != e.ARN {
			t.Errorf("a line for %s, and %s signs", l.Key, e.ARN)
		}
	}
	if n := countKind(v, leftWorkflow); n != 1 {
		t.Errorf("%d lines", n)
	}
}
