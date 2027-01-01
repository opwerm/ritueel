//go:build linux

package app_test

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/appcmd"
)

// No fault line of any goal of a root in AWS KMS, which "ritueel app" writes in its terminal, names the account, a key, a
// role or a profile.
func TestNoFaultLineOfARootInAWSNamesTheAccount(t *testing.T) {
	t.Parallel()
	faults, private := app.CloudFaults(t)
	line := (&appcmd.Computer{}).Goals().Fault
	raw, said := "", ""
	for _, err := range faults {
		raw += err.Error() + "\n"
		said += line(err) + "\n"
	}
	if !strings.Contains(raw, "arn:aws:kms:") || !strings.Contains(raw, "111122223333") {
		t.Fatalf("no fault named a key and the account, so this test shows nothing: %s", raw)
	}
	for _, p := range private {
		if strings.Contains(said, p) {
			t.Errorf("a fault line holds %q: %s", p, said)
		}
	}
	t.Logf("the causes:\n%s\nthe lines:\n%s", raw, said)
}

// The other tests of the window keep the list and the plan in memory. This one has the keeper of the program, which writes
// them into files: a goal or an answer that is not in the plan file is lost when the program ends.
func TestARootInAWSGoesOnWithTheKeeperOfTheProgram(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	app.CloudRootGoesOnWithKeeper(t, func(now func() time.Time) (app.Keeper, func()) {
		keeper, release, err := (&appcmd.Computer{}).Goals().Keeper(home, "", now, func(err error) { t.Error(err) })
		if err != nil {
			t.Fatal(err)
		}
		return keeper, release
	})
}

// The same for the signing key in AWS KMS of a software key: the plan file holds where the signing key lives.
func TestASoftwareKeyWithASigningKeyInAWSGoesOnWithTheKeeperOfTheProgram(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	app.SoftwareCloudGoesOnWithKeeper(t, func(now func() time.Time) (app.Keeper, func()) {
		keeper, release, err := (&appcmd.Computer{}).Goals().Keeper(home, "", now, func(err error) { t.Error(err) })
		if err != nil {
			t.Fatal(err)
		}
		return keeper, release
	})
}
