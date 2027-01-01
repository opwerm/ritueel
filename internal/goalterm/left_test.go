package goalterm

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/cloudkms"
)

// The line of a left key at the terminal is true of that key alone: with no name it says that a key may be there, gives the
// tag and the good key that it is not, and it never tells the person to delete a key before it says which one.
func TestTheLineOfALeftKeyIsTrueOfThatKey(t *testing.T) {
	const good = "arn:aws:kms:eu-central-1:111122223333:key/good"
	left := app.Left{Kind: "signing-key-left", Region: "eu-central-1", Account: "111122223333", Name: "release-2026",
		Role: "arn:aws:iam::111122223333:role/deletion", Created: "2026-12-30T10:00:00Z", Not: good, Why: "unused"}
	named := func(why string) app.Left {
		l := left
		l.Key, l.Created, l.Not, l.Why = "arn:aws:kms:eu-central-1:111122223333:key/left", "", "", why
		return l
	}
	for name, c := range map[string]struct {
		left     app.Left
		has, not []string
	}{
		"no name": {left, []string{"may have left a key", "a signing key of ritueel: release-2026", cloudkms.TagOpenPGPCreated, left.Created,
			"It is not " + good, "When you find a key with both", "When no key has both, nothing is left"}, []string{"cannot use"}},
		"stands": {named("stands"), []string{"key/left", "ritueel keys make software goes on with it", "When you do not want it"}, []string{"may have left", "does not use"}},
		"apply":  {named("apply"), []string{"Another signing key signs already", "only ritueel apply goes on with", "When you do not want it"}, []string{"make software"}},
		"entry":  {named("entry"), []string{"The entry release-2026", "Put it back as it was", "When you do not want it"}, []string{"cannot use", "does not use"}},
		"unused": {named("unused"), []string{"ritueel does not use it"}, []string{"cannot use", "goes on"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := signingKeyLeft(c.left)
			for _, w := range append(c.has, "waiting period of 30 days", left.Role, left.Region) {
				if !strings.Contains(got, w) {
					t.Errorf("no %q in: %s", w, got)
				}
			}
			for _, w := range c.not {
				if strings.Contains(got, w) {
					t.Errorf("%q in: %s", w, got)
				}
			}
		})
	}
}
