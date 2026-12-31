package history_test

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// A key that is signed again renews its intermediate (record 0007, rules 11 and 17).

func ihAgain(t *testing.T, r *requesttest.Request, stem string) companytest.Renewal {
	t.Helper()
	return companytest.Renewal{Request: requesttest.Of(t, stem, r.Key, "mesh.example.org"), Delegation: "mesh", Names: []string{"mesh.example.org"}}
}

func TestIhAKeyIsSignedAgainForItsDelegation(t *testing.T) {
	b, _, r := ihSigned(t)
	b.Renew("B", ihAgain(t, r, "mesh-2027"))
	coClean(t, b)
}

func TestIhAKeyIsCertifiedAgainAfterARevocation(t *testing.T) {
	b, _, r := ihSigned(t)
	b.Revoke("A", files.ReasonCompromised)
	b.Renew("B", ihAgain(t, r, "mesh-2027"))
	coClean(t, b)
}

func TestIhAKeyThatCanBeCopiedIsSignedForThreeYears(t *testing.T) {
	b, _, r := ihSigned(t)
	const elevenMonths = 335 * 24 * time.Hour
	for range 3 {
		b.Renew("B", companytest.Renewal{After: elevenMonths})
	}
	c := b.Renew("A", ihAgain(t, r, "mesh-2030"))
	crFinding(t, b, c, "more than three years")
}

func TestIhAnotherStemWithoutAnEarlierCertificate(t *testing.T) {
	b, _ := crBorn(t)
	r := requesttest.New(t, "mesh-2027", "mesh.example.org")
	c := b.Renew("A", companytest.Renewal{Request: r, Delegation: "mesh", Names: []string{"mesh.example.org"}})
	crFinding(t, b, c, "no earlier ceremony signed its key")
}
