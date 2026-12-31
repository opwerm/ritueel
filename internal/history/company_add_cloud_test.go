//go:build linux || darwin

package history_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// A root in the cloud key service gets no second key: a record of an added key beside such a root is a finding. No ceremony
// writes one, so it is made by hand.
func TestAKeyAddedBesideACloudRootIsFound(t *testing.T) {
	b, _ := crBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	coClean(t, b)
	was := added.Record.PrevRecordSHA256
	arn := func(n string) string {
		return "arn:aws:kms:eu-west-1:" + strings.Repeat("1234", 3) + ":key/mrk-" + strings.Repeat(n, 16)
	}
	b.EditRoot("A", func(r *files.RootJSON) {
		r.Version, r.Store = files.ExtendedVersion, files.StoreAWSKMS
		r.StoreRef = &files.StoreRef{X509ARN: arn("ab"), OpenPGPARN: arn("cd")}
	})
	b.Write()
	// the record of the birth changed, so the plan of the adding names the new one
	crPlan(b, added, was, added.Record.PrevRecordSHA256)
	b.Write()
	const want = "the root of this company is in the cloud key service, and it gets no second key"
	if got := coReport(t, b); !strings.Contains(got, want) {
		t.Errorf("no finding says %q:\n%s", want, got)
	}
}
