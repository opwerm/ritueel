package openpgp_test

import (
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// A certification that stands in a set stays readable after the issuer or the target is revoked; no new one is made.
func TestAStoredCertificationIsReadAfterAKeyIsRevoked(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	file, err := openpgp.CertificationFile(w.certify(t)...)
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string][2]*openpgp.ForeignKey{
		"a revoked issuer": {revokedKey(t, w.iss), w.tgt.k},
		"a revoked target": {w.iss.k, revokedKey(t, w.tgt)},
		"both revoked":     {revokedKey(t, w.iss), revokedKey(t, w.tgt)},
	} {
		if _, err := openpgp.ReadCertificationFile(file, keys[0], keys[1]); !errors.Is(err, openpgp.ErrCertification) {
			t.Errorf("%s: ReadCertificationFile: %v", name, err)
		}
		if certs, err := openpgp.ReadStoredCertificationFile(file, keys[0], keys[1]); err != nil || len(certs) != 2 {
			t.Errorf("%s: ReadStoredCertificationFile: %d, %v", name, len(certs), err)
		}
		if plan, err := openpgp.PlanCertification(keys[0], keys[1], w.params()); !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%s: PlanCertification: %v", name, err)
		}
	}
	// the signature is still verified
	bad := slices.Clone(file)
	bad[len(bad)-1] ^= 1
	if _, err := openpgp.ReadStoredCertificationFile(bad, revokedKey(t, w.iss), w.tgt.k); !errors.Is(err, openpgp.ErrCertification) {
		t.Errorf("a signature that does not verify: %v", err)
	}
	other := makePerson(t, personParams(ceremony))
	if _, err := openpgp.ReadStoredCertificationFile(file, revokedKey(t, other), w.tgt.k); !errors.Is(err, openpgp.ErrCertification) {
		t.Errorf("another issuer: %v", err)
	}
}

func TestAStoredCertificationIsReadAfterAUserIDIsRetired(t *testing.T) {
	t.Parallel()
	w := newCertWorld(t)
	const more = "Example Person <person@more.example.org>"
	live := w.withUserID(t, more, func(*sigSpec) {})
	p := openpgp.CertificationParams{CeremonyTime: w.at, UserIDs: []string{more}}
	plan, err := openpgp.PlanCertification(w.iss.k, live, p)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := openpgp.Certify(rand.Reader, w.iss.a, plan)
	if err != nil {
		t.Fatal(err)
	}
	file, err := openpgp.CertificationFile(certs...)
	if err != nil {
		t.Fatal(err)
	}

	self := w.selfSpec(more, w.at.Add(-time.Minute))
	revocation := w.selfSpec(more, w.at.Add(time.Minute))
	revocation.Type = 0x30
	revocation.Hashed = []sub{revocation.Hashed[0], {Type: 29, Data: []byte{32}}, revocation.Hashed[2]}
	retired, err := fkReadCertificate(slices.Concat(w.tgt.cert, wrap(13, []byte(more)), self.build(t), revocation.build(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.ReadCertificationFile(file, w.iss.k, retired); !errors.Is(err, openpgp.ErrCertification) {
		t.Errorf("ReadCertificationFile: %v", err)
	}
	if _, err := openpgp.PlanCertification(w.iss.k, retired, p); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("PlanCertification: %v", err)
	}
	if got, err := openpgp.ReadStoredCertificationFile(file, w.iss.k, retired); err != nil || len(got) != 1 {
		t.Errorf("ReadStoredCertificationFile: %d, %v", len(got), err)
	}
	// the user ID must be in the certificate
	if _, err := openpgp.ReadStoredCertificationFile(file, w.iss.k, w.tgt.k); !errors.Is(err, openpgp.ErrCertification) {
		t.Errorf("a certificate without the user ID: %v", err)
	}
}
