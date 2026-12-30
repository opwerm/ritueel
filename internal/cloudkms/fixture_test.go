package cloudkms

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/keystore/port"
)

// The other people of the test account, and one of another account.
var (
	alice    = "arn:aws:iam::" + testAccount + ":user/alice"
	ci       = roleARN(testAccount, "ci")
	stranger = roleARN(otherAccount, "reader")
)

// newWorld is an account where everyone outside the four roles may do everything by their identity policy. So what
// they cannot do is the work of the key policy.
func newWorld() *kmstest.World {
	w := kmstest.New(testAccount)
	s := testSettings()
	w.Principal(s.AdminRole, "kms:CreateKey", "kms:TagResource")
	w.Principal(s.CeremonyRole)
	w.Principal(s.BreakGlassRole, "kms:CreateKey", "kms:TagResource")
	w.Principal(s.DeletionRole)
	w.Principal(alice, "kms:*")
	w.Principal(ci, "kms:*")
	w.Principal(stranger, "kms:*")
	return w
}

func testTags() Tags { return Tags{Root: "acme-root", Purpose: port.PurposeX509Root} }

// addRoot puts a right key and its replica into the account, and returns what the bundle says about it.
func addRoot(t testing.TB, w *kmstest.World) Want {
	t.Helper()
	k := kmstest.Key{
		ID: "mrk-" + strings.Repeat("ab", 16), Region: testRegion, Private: kmstest.NewPrivate(),
		Kind: types.MultiRegionKeyTypePrimary, Policy: mustPolicy(t, testSettings()), Tags: testTags().values(),
	}
	w.Add(k)
	k.Region, k.Kind, k.Tags = testReplica, types.MultiRegionKeyTypeReplica, maps.Clone(k.Tags)
	w.Add(k)
	return Want{KeyARN: testKeyARN(testRegion), PublicKey: &k.Private.PublicKey, Tags: testTags()}
}

func reader(w *kmstest.World) Reader {
	s := testSettings()
	return Reader{Settings: s, Key: w.Client(testRegion, s.CeremonyRole), Replica: w.Client(testReplica, s.CeremonyRole)}
}

func ceremonyOf(w *kmstest.World, principal string) *Ceremony {
	return &Ceremony{
		Settings: testSettings(), Key: w.Client(testRegion, principal), Replica: w.Client(testReplica, principal),
		Identity: w.Client(testRegion, principal),
	}
}

func ceremony(w *kmstest.World) *Ceremony { return ceremonyOf(w, testSettings().CeremonyRole) }

// clock counts the time that a birth would have waited.
type clock struct{ spent time.Duration }

func (c *clock) pause(ctx context.Context, d time.Duration) error {
	c.spent += d
	return ctx.Err()
}

func adminOf(w *kmstest.World, principal string, c *clock) Admin {
	return Admin{
		Settings: testSettings(), Key: w.Client(testRegion, principal), Replica: w.Client(testReplica, principal),
		Identity: w.Client(testRegion, principal), Pause: c.pause,
	}
}

func admin(w *kmstest.World) Admin { return adminOf(w, testSettings().AdminRole, &clock{}) }

// wantRefusal holds the error to a refusal of one check with one code.
func wantRefusal(t testing.TB, err error, check string, code Code) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) || r.Check != check || r.Code != code {
		t.Errorf("error %v, want check %s to refuse with %s", err, check, code)
	}
	quiet(t, err)
}

// quiet holds an error to fixed words: nothing of the service's text, no name of a principal and no ARN but that of
// a key that a birth left.
func quiet(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		return
	}
	text := err.Error()
	for _, part := range []string{"arn:aws:iam", "arn:aws:sts", "explicit text", "read tcp", "root-ceremony", "root-admin", "alice"} {
		if strings.Contains(text, part) {
			t.Errorf("the error holds text of the service (%q): %s", part, text)
		}
	}
}

// refusing are the checks of the report that refused, with their codes.
func refusing(rep *Report) map[string][]Code {
	out := map[string][]Code{}
	for _, res := range rep.Results {
		for _, r := range res.Refusals {
			if !slices.Contains(out[res.Check], r.Code) {
				out[res.Check] = append(out[res.Check], r.Code)
			}
		}
	}
	return out
}

func outcome(rep *Report, check string) Outcome {
	for _, res := range rep.Results {
		if res.Check == check {
			return res.Outcome
		}
	}
	return ""
}

func checksOf(rep *Report) []string {
	var out []string
	for _, res := range rep.Results {
		out = append(out, res.Check)
	}
	return out
}
