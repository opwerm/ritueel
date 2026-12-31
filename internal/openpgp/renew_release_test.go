package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// The extension of a release key that a ceremony plans, signs and merges is the self-signature that ExtendPrimary makes, and
// ReadKeyring reads the certificate after each of them.
func TestTheExtensionOfAReleaseKeyIsThatOfExtendPrimary(t *testing.T) {
	k := genKey(t)
	p := openpgp.PrimaryParams{Key: k, CreationTime: ceremony, CeremonyTime: ceremony, ExpiresAt: ceremony.AddDate(3, 0, 0),
		UserID: "Quokka Tools Release Root B <releases@example.org>"}
	cert, err := openpgp.NewPrimary(rand.Reader, p)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 3; n++ {
		key, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		a, err := openpgp.NewAdoptedIssuer(key, k)
		if err != nil {
			t.Fatal(err)
		}
		p.CeremonyTime = ceremony.AddDate(2*n, 0, 0)
		p.ExpiresAt = p.CeremonyTime.AddDate(3, 0, 0)
		params, err := openpgp.ReleaseExtension(key, p.CeremonyTime, p.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := openpgp.PlanAdoption(key, params)
		if err != nil {
			t.Fatal(err)
		}
		want, err := openpgp.PrimarySelfSignedBytes(k.Public(), p)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Signatures) != 1 || plan.Signatures[0].TBSSHA256 != sha256.Sum256(want) || plan.Signatures[0].Primary {
			t.Fatalf("year %d: the plan %+v is not that of ExtendPrimary", n, plan.Signatures)
		}
		ext, err := openpgp.ExtendAdopted(rand.Reader, a, params)
		if err != nil {
			t.Fatal(err)
		}
		after, err := openpgp.MergeRenewal(cert, ext)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(after, cert) {
			t.Errorf("year %d: the certificate does not start with the one before it", n)
		}
		if _, err := openpgp.ReadKeyring(after, []openpgp.KeyringEntry{{Label: "B", Fingerprint: key.Primary.Fingerprint}}); err != nil {
			t.Errorf("year %d: ReadKeyring: %v", n, err)
		}
		cert = after
	}
}

func TestTheExtensionOfAReleaseKeyIsRefused(t *testing.T) {
	person, err := fkReadCertificate(makePerson(t, personParams(ceremony)).cert)
	if err != nil {
		t.Fatal(err)
	}
	k := genKey(t)
	cert, err := openpgp.NewPrimary(rand.Reader, openpgp.PrimaryParams{Key: k, CreationTime: ceremony, CeremonyTime: ceremony,
		ExpiresAt: ceremony.AddDate(3, 0, 0), UserID: "Quokka Tools Release Root B <releases@example.org>"})
	if err != nil {
		t.Fatal(err)
	}
	release, err := fkReadCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	at := ceremony.AddDate(1, 0, 0)
	params, err := openpgp.ReleaseExtension(person, at, at.AddDate(3, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.PlanAdoption(person, params); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("the key of a person: %v", err)
	}
	if _, err := openpgp.ReleaseExtension(nil, at, at.AddDate(3, 0, 0)); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("no key: %v", err)
	}
	if _, err := openpgp.ReleaseExtension(release, at, ceremony.AddDate(3, 0, 0)); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("the end that it has: %v", err)
	}
	if params, err = openpgp.ReleaseExtension(release, at, at.AddDate(3, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.PlanAdoption(release, params); err != nil {
		t.Errorf("the good one: %v", err)
	}
	for name, change := range map[string]func(*openpgp.AdoptionParams){
		"a primary user ID": func(p *openpgp.AdoptionParams) {
			p.PrimaryUserID = "Quokka Tools Release Root B <releases@example.org>"
		},
		"a new user ID": func(p *openpgp.AdoptionParams) {
			p.Adding = []openpgp.NewIdentity{{Name: "A Person", Address: "a@example.org"}}
		},
		"a revocation":  func(p *openpgp.AdoptionParams) { p.Reasons = []openpgp.Reason{openpgp.Retired} },
		"an early time": func(p *openpgp.AdoptionParams) { p.CeremonyTime = ceremony },
		"a long life":   func(p *openpgp.AdoptionParams) { p.ExpiresAt = at.AddDate(3, 0, 1) },
	} {
		p := params
		change(&p)
		if _, err := openpgp.PlanAdoption(release, p); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
