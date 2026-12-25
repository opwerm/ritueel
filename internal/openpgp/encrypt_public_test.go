package openpgp_test

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// A card takes only a live encryption subkey of the certificate, and it may give up a revoked one.
func TestCertificateEncryptionKeyAndARevokedOne(t *testing.T) {
	b := fkNamed(t, "p384")
	e := encMake(t, b, adTime, adTime.Add(time.Hour))
	fp := e.sub.Fingerprint()
	k, a := encIssuer(t, b, e.cert)
	planned, err := openpgp.PlanSubkeyRevocation(k, adTime.Add(2*time.Hour), fp, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a, planned)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := openpgp.MergeLoose(e.cert, fkDigest(e.cert), rev)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		cert        []byte
		fingerprint string
		revokedToo  bool
		held        bool
	}{
		"live":                          {e.cert, fp, false, true},
		"live, revoked allowed":         {e.cert, fp, true, true},
		"revoked":                       {revoked, fp, false, false},
		"revoked, allowed":              {revoked, fp, true, true},
		"before the subkey was bound":   {e.before, fp, true, false},
		"a subkey that does not exist":  {e.cert, strings.Repeat("0", 40), true, false},
		"the primary is not a subkey":   {e.cert, e.primary, true, false},
		"a subkey of another key usage": {e.cert, k.Subkeys[0].Fingerprint, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			point, created, ends, held, err := openpgp.CertificateEncryptionKey(c.cert, fkDigest(c.cert), c.fingerprint, c.revokedToo)
			if err != nil || held != c.held {
				t.Fatalf("held %v, want %v (%v)", held, c.held, err)
			}
			if held != !ends.IsZero() || held && !ends.After(created) {
				t.Errorf("held %v, ends %v", held, ends)
			}
			if held && (len(point) != openpgp.EncryptionScalarLen || !created.Equal(adTime.Add(59*time.Minute))) {
				t.Errorf("a point of %d bytes, created %v", len(point), created)
			}
			if !held && point != nil {
				t.Error("a point with no key")
			}
		})
	}
}
