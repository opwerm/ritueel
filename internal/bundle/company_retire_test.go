//go:build linux || darwin

package bundle_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The old root key is gone from the newest set only once its end is complete. Until then no root is read from the new set,
// and after ritueel close the set before it is the root again, with the old key.
func TestAnEndedRootKeyIsGoneOnlyAfterACompletedCeremony(t *testing.T) {
	ends := func() (*companytest.Bundle, *companytest.Ceremony) {
		b := adBundle(t)
		b.Add("C", "B", companytest.Addition{})
		adHolds(t, b, "before", 3, 2)
		return b, b.Retire("A", companytest.Retirement{})
	}
	b, c := ends()
	adHolds(t, b, "complete", 2, 3)
	c.Record = nil
	b.Write()
	adRefused(t, b, "open", "is of the end of a root key that is not finished (history/"+c.Folder+" has an attempt and no record)", "finish or close it")

	for name, keep := range map[string]func(string) bool{
		"everything stands": func(string) bool { return true },
		"no list":           func(p string) bool { return !strings.Contains(p, "root-list") },
		"nothing":           func(string) bool { return false },
	} {
		b, c := ends()
		b.Close(c, keep)
		adHolds(t, b, name, 3, 2)
		next := b.Renew("B", companytest.Renewal{})
		adHolds(t, b, name+", and a renewal after it", 3, next.Sequence)
	}

	// a closing record of another attempt lets no older set be read
	b, c = ends()
	b.Close(c, func(string) bool { return true })
	b.Files[c.Path(files.PlanFile)] = append(b.Files[c.Path(files.PlanFile)], '\n')
	b.Write()
	adRefused(t, b, "the plan is not the one of the attempt")
}
