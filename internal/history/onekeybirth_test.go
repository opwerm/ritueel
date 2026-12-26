//go:build linux || darwin

package history

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func TestAClosedSetOfAOneKeyBirthIsAFinding(t *testing.T) {
	SeveralMainKeysForTest(t)
	const name = "2-3fa9c1d2"
	ck := &checker{
		col:    newCollector(MaxFindingsPerCode),
		listed: map[string]*anchorWant{name: {closes: "c", attempt: "d"}},
		closedPlan: map[string]closedPlan{"c": {sequence: 2, birth: &files.MainKeyBirthPlan{
			Keys: []files.MainKeyPlan{{Label: "D"}},
		}}},
	}
	if _, err := ck.closedBirthSet(name); err != nil {
		t.Fatal(err)
	}
	wantOne(t, &Report{Findings: ck.col.list}, PersonalSetInvalid, "trust/"+name, files.OneKeyBirthNotBuilt)
}
