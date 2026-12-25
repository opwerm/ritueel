package ceremony

import "testing"

// PlanCardSetups sets the switch of the set-up of a card for one test.
func PlanCardSetups(t testing.TB, on bool) {
	t.Helper()
	was := planCardSetups
	planCardSetups = on
	t.Cleanup(func() { planCardSetups = was })
}
