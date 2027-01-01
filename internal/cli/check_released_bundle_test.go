//go:build linux || darwin

package cli

import (
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/ceremonytest"
	"ritueel.id/ritueel/internal/testrepo"
)

// The bundles in testdata/released-files were written by the released versions of ritueel (its README says how):
// one first apply of an X.509 test root each. "check history" of this build must pass on them.
func TestTheBundlesOfTheReleasedVersionsStillPassCheckHistory(t *testing.T) {
	for version, end := range map[string]string{"0.1.0": "26ae55d7", "0.2.0": "182d11c0"} {
		t.Run(version, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ca")
			ceremonytest.Copy(t, testrepo.Path(t, "testdata", "released-files", version, "bundle"), dir)
			want := "history: 1 ceremony records, end " + end + "\n"
			r := checkHistoryOf(t, dir)
			if r.code != ExitOK || r.stdout != want || r.stderr != "" {
				t.Fatalf("check history: exit %d, stdout %q, stderr %q; want exit 0 and %q", r.code, r.stdout, r.stderr, want)
			}
		})
	}
}
