package ceremony

import (
	"slices"
	"testing"
)

// The places that the revoked keys left empty: as many as are missing, the last revoked first of all, and none that the
// holder gave up on purpose.
func TestLoTheEmptyPlaces(t *testing.T) {
	gone := func(label, at string) CompanyRevokedKey {
		return CompanyRevokedKey{Label: label, Ceremony: at + "-revoke"}
	}
	ended := func(label, at, by string) CompanyRetiredKey {
		return CompanyRetiredKey{Label: label, Ceremony: at + "-apply", ReplacedBy: by}
	}
	for name, c := range map[string]struct {
		active  int
		revoked []CompanyRevokedKey
		retired []CompanyRetiredKey
		want    []string
	}{
		"nothing is lost":                        {active: 2},
		"one of two":                             {active: 1, revoked: []CompanyRevokedKey{gone("A", "20270101T000000Z")}, want: []string{"A"}},
		"the place is taken":                     {active: 2, revoked: []CompanyRevokedKey{gone("A", "20270101T000000Z")}},
		"the first was replaced, the second not": {active: 1, revoked: []CompanyRevokedKey{gone("A", "20270101T000000Z"), gone("B", "20280101T000000Z")}, want: []string{"B"}},
		"a key that the holder gave up later":    {active: 1, revoked: []CompanyRevokedKey{gone("A", "20270101T000000Z")}, retired: []CompanyRetiredKey{ended("B", "20280101T000000Z", "")}},
		"a loss after that":                      {active: 1, revoked: []CompanyRevokedKey{gone("A", "20290101T000000Z")}, retired: []CompanyRetiredKey{ended("B", "20280101T000000Z", "")}, want: []string{"A"}},
		"a key that was replaced later":          {active: 1, revoked: []CompanyRevokedKey{gone("A", "20270101T000000Z")}, retired: []CompanyRetiredKey{ended("B", "20280101T000000Z", "C")}, want: []string{"A"}},
	} {
		s := &CompanyState{Keys: make([]CompanyStateKey, c.active), Revoked: c.revoked, Retired: c.retired}
		if got := s.EmptyPlaces(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
