//go:build linux || darwin

package history

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The closed set of a birth of one key holds copies of the vouch files of the set before it, and nothing else that the
// plan does not write.
func TestTheFilesOfAClosedSetOfAOneKeyBirth(t *testing.T) {
	SeveralMainKeysForTest(t)
	const name = "2-3fa9c1d2"
	set := "trust/" + name + "/"
	for file, want := range map[string]bool{
		"vouches/openpgp-D-by-B.pgp": true,  // the plan writes it
		"vouches/openpgp-B-by-A.pgp": true,  // a copy
		"vouches/openpgp-B-by-D.pgp": false, // the new key certifies nothing
		"vouches/openpgp-D-by-C.pgp": false, // the plan names another certifier
		"vouches/other.pgp":          false,
	} {
		ck := &checker{
			col:         newCollector(MaxFindingsPerCode),
			listed:      map[string]*anchorWant{name: {closes: "c", attempt: "d"}},
			closedPaths: map[string][]string{name: {set + file}},
			closedPlan: map[string]closedPlan{"c": {sequence: 2, birth: &files.MainKeyBirthPlan{
				Certifier: &files.MainKeyCertifier{Label: "B"}, Keys: []files.MainKeyPlan{{Label: "D"}},
			}}},
		}
		if _, err := ck.closedBirthSet(name); err != nil {
			t.Fatal(err)
		}
		if got := len(ck.col.list) == 0; got != want {
			t.Errorf("%s: %+v", file, ck.col.list)
		}
	}
}
