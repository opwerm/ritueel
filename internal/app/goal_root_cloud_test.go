//go:build linux

package app

import (
	"cmp"
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

const (
	cloudAccount = "111122223333"
	cloudRegion  = "eu-central-1"
	cloudReplica = "eu-west-1"
	cloudWish    = `{"way":"root","place":"cloud","days":0,"old":false,"cloudSign":false}`
)

func cloudRoleARN(name string) string {
	return "arn:aws:iam::" + cloudAccount + ":role/ritueel-" + name
}

// cloudSettingsAct is what the person types on the page of the account and the roles.
func cloudSettingsAct() string {
	return `{"do":"aws-settings","account":"` + cloudAccount + `","region":"` + cloudRegion + `","replicaRegion":"` + cloudReplica +
		`","adminRole":"` + cloudRoleARN("admin") + `","ceremonyRole":"` + cloudRoleARN("ceremony") + `","breakGlassRole":"` +
		cloudRoleARN("glass") + `","deletionRole":"` + cloudRoleARN("deletion") + `"}`
}

func quickPause(ctx context.Context, _ time.Duration) error { return ctx.Err() }

// cloudWorld is a made-up account of AWS, and the profiles of the person: each gives a session of one role.
type cloudWorld struct {
	*kmstest.World
	// signedOut is set for a person whose profiles have no credentials.
	signedOut bool
	// broken is what a profile gives in place of a session.
	broken error
	// settings, signing and profiles are what the person types on the pages, when it is not the right thing.
	settings, signing, profiles string
}

func newCloud() *cloudWorld {
	w := &cloudWorld{World: kmstest.New(cloudAccount)}
	w.Principal(cloudRoleARN("admin"), "kms:CreateKey", "kms:TagResource")
	for _, name := range []string{"ceremony", "glass", "deletion", "signing"} {
		w.Principal(cloudRoleARN(name))
	}
	return w
}

// connect are the sessions of the profiles "ritueel-admin" and "ritueel-ceremony". A rig with no account has none.
func (w *cloudWorld) connect() CloudConnect {
	if w == nil {
		return CloudConnect{}
	}
	role := func(profile string) (string, error) {
		if w.broken != nil {
			return "", w.broken
		}
		name, ok := strings.CutPrefix(profile, "ritueel-")
		if w.signedOut || !ok || name != "admin" && name != "ceremony" {
			return "", cloudkms.ErrNoCredentials
		}
		return cloudRoleARN(name), nil
	}
	return CloudConnect{
		Admin: func(_ context.Context, s cloudkms.Settings, profile string) (cloudkms.Admin, error) {
			as, err := role(profile)
			if err != nil {
				return cloudkms.Admin{}, err
			}
			return cloudkms.Admin{Settings: s, Key: w.Client(cloudRegion, as), Replica: w.Client(cloudReplica, as),
				Identity: w.Client(cloudRegion, as), Pause: quickPause}, nil
		},
		Ceremony: func(_ context.Context, s cloudkms.Settings, profile string) (*cloudkms.Ceremony, error) {
			as, err := role(profile)
			if err != nil {
				return nil, err
			}
			return &cloudkms.Ceremony{Settings: s, Key: w.Client(cloudRegion, as), Replica: w.Client(cloudReplica, as),
				Identity: w.Client(cloudRegion, as)}, nil
		},
		SigningAdmin: func(_ context.Context, s cloudkms.SigningSettings, profile string) (cloudkms.SigningAdmin, error) {
			as, err := role(profile)
			if err != nil {
				return cloudkms.SigningAdmin{}, err
			}
			client := w.Client(s.Region, as)
			return cloudkms.SigningAdmin{Settings: s, Key: client, Identity: client, Pause: quickPause}, nil
		},
		Pause: quickPause,
	}
}

// signingSettingsAct is what the person types on the page of the signing key.
func signingSettingsAct() string {
	return `{"do":"aws-signing-settings","account":"` + cloudAccount + `","region":"` + cloudRegion + `","adminRole":"` +
		cloudRoleARN("admin") + `","signingRole":"` + cloudRoleARN("signing") + `","deletionRole":"` + cloudRoleARN("deletion") + `"}`
}

// cloudStep does what a page of a goal with a key in AWS KMS asks for, and reports false for any other state.
func (r *rig) cloudStep(g *GoalView, act func(string)) bool {
	if r.cloud == nil || !g.Open || g.Now.Phase != PhaseForm || g.Now.Ask != nil {
		return false
	}
	switch g.Steps[g.At].base().Kind {
	case StepCloudSettings:
		act(cmp.Or(r.cloud.settings, cloudSettingsAct()))
	case StepSigningSettings:
		act(cmp.Or(r.cloud.signing, signingSettingsAct()))
	case StepCloudSignIn:
		if c := g.Now.Cloud; c != nil && len(c.Sessions) > 0 {
			act(`{"do":"aws-yes"}`)
		} else {
			act(cmp.Or(r.cloud.profiles, `{"do":"aws-profiles","admin":"ritueel-admin","ceremony":"ritueel-ceremony"}`))
		}
	case "root-away":
		if len(g.Now.Places) == 0 && len(g.Steps[g.At].(*AwayStep).Cards) > 0 {
			return false
		}
		act(`{"do":"root-away","there":[]}`)
	default:
		return false
	}
	return true
}

func cloudRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.cloud = newCloud()
	r.want = cloudWish
	return r
}

// The whole goal "a certificate root" with its key in AWS KMS, on a made-up service: the account, the sign-in, the birth
// and the file.
func TestTheWholeGoalOfACertificateRootInAWS(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	s := r.start()
	p := preview(t, s, cloudWish)
	if !p.Plan.CanStart || !strings.Contains(p.Also, "USD 1 a month") || !strings.Contains(strings.Join(p.NotBuilt, " "), "test root only") {
		t.Fatalf("the preview %s", asJSON(t, p))
	}
	sawSession, sawMake := "", ""
	r.on = func(v View) {
		g := v.Goal
		if g == nil {
			return
		}
		if g.Now.Cloud != nil && len(g.Now.Cloud.Sessions) == 2 {
			sawSession = asJSON(t, g.Now.Cloud)
		}
		if step, ok := g.Steps[g.At].(*CloudRunStep); ok && g.Now.Ask != nil {
			sawMake = asJSON(t, step)
		}
	}
	v := r.walk(finished)
	if v.Just.Made != wayRoot {
		t.Fatalf("made %q", v.Just.Made)
	}
	if !strings.Contains(sawSession, "assumed-role/ritueel-admin") {
		t.Errorf("the sessions that the person saw: %s", sawSession)
	}
	for _, want := range []string{cloudAccount, cloudReplica, cloudRoleARN("deletion"), "USD 1 a month"} {
		if !strings.Contains(sawMake, want) {
			t.Errorf("the page before the key does not say %q: %s", want, sawMake)
		}
	}
	settings, err := os.ReadFile(filepath.Join(r.bundle(), "ritueel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(settings), "ritueel-admin\"\n  profile") || strings.Contains(string(settings), "profile") {
		t.Errorf("a profile stands in the settings: %s", settings)
	}
	file := filepath.Join(r.keeper.dir, "places", "Blue stick", "quokka-lab-root.pem")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		n++
	}
	if n != 1 {
		t.Errorf("%d certificates in the file", n)
	}
	if len(r.faults) > 0 {
		t.Errorf("faults %v", r.faults)
	}
	holdView(t, "cloud-root-made", v)
}

// A person who is not signed in reads so, and nothing is made.
func TestTheSignInSaysThatThereIsNoSession(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	r.cloud.signedOut = true
	r.start()
	v := r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Cloud != nil && v.Goal.Now.Cloud.Problem != "" })
	if why := v.Goal.Now.Cloud.Problem; !strings.Contains(why, "no session with the profile ritueel-admin") {
		t.Errorf("the problem %q", why)
	}
	if keys := r.cloud.ARNs(); len(keys) != 0 {
		t.Errorf("keys were made: %v", keys)
	}
}

// A session that ends between the sign-in and the birth makes no key, and the goal asks to sign in again.
func TestASessionThatEndsAsksForTheSignInAgain(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	r.start()
	ended, again := false, false
	r.on = func(v View) {
		g := v.Goal
		if g == nil {
			return
		}
		switch step := g.Steps[g.At].base().Kind; {
		case step == StepCloudRun && g.Now.Ask != nil && !ended:
			ended = true
			r.cloud.signedOut = true
		case g.Now.Phase == PhaseMissed && g.Now.Stop != nil && g.Now.Stop.Why == StopSignedOut:
			r.cloud.signedOut = false
		case ended && step == StepCloudSignIn:
			again = true
		}
	}
	r.walk(finished)
	if !ended || !again {
		t.Errorf("ended %v, asked again %v; said %q", ended, again, r.person.said)
	}
}

// A birth that AWS refuses in the middle names every key that is left, with its account, Region and ARN, before anything
// else; the same words stand in the close and in the words of a plan that is ended.
func TestAStopNamesTheKeysThatAreLeft(t *testing.T) {
	t.Parallel()
	r := cloudRig(t)
	r.start()
	r.cloud.Fail(kmstest.Fault{Action: "Sign", Code: "AccessDeniedException", Times: 1})
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Now.Phase == PhaseMissed })
	keys := r.cloud.ARNs()
	if len(keys) == 0 {
		t.Fatalf("no key was made; said %q", r.person.said)
	}
	said := strings.Join(r.person.said, " ")
	for _, want := range append(keys, keysLeftTitle, "account "+cloudAccount, "Region "+cloudRegion, "costs money") {
		if !strings.Contains(said, want) {
			t.Errorf("the words at the stop do not name %q: %s", want, said)
		}
	}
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
	// the goal goes on: the stopped run is closed after a yes, and the root gets another label
	r.walk(finished)
}

func (r *rig) view0() View {
	r.t.Helper()
	_, v := r.view(0)
	return v
}
