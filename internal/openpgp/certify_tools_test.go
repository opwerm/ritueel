package openpgp_test

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// What gpg says about a new primary of a person and about its certification. Each gpg runs in a home of its own,
// with no card daemon (verifier.NewGPGHome). The primary signs no data, so gpgv and sqv have nothing to verify.

// gpgSigs are the lines of the signatures that gpg checked on the key: the validity mark, the issuer key ID and
// the class, by user ID.
func gpgSigs(t testing.TB, h *verifier.GPGHome, fp string) map[string][]string {
	t.Helper()
	listing, _ := gpgMust(t, h, nil, "--with-colons", "--check-sigs", fp)
	out := map[string][]string{}
	uid := ""
	for _, line := range strings.Split(string(listing), "\n") {
		f := strings.Split(line, ":")
		switch f[0] {
		case "uid":
			uid = f[9]
			out[uid] = nil
		case "sig":
			out[uid] = append(out[uid], f[1]+" "+f[4]+" "+f[10])
		}
	}
	return out
}

func keyIDOf(fp string) string { return strings.ToUpper(fp[24:]) }

func TestGpgShowsTheCertificationAsGood(t *testing.T) {
	t.Parallel()
	now := nowSec()
	tgt := makePerson(t, personParams(now.Add(-time.Hour)))
	params := openpgp.CertificationParams{CeremonyTime: now.Add(-time.Minute), UserIDs: []string{personHome, personWork}}
	check := func(t *testing.T, issuer *openpgp.ForeignKey, a *openpgp.AdoptedIssuer, issuerCert []byte) {
		certs := certify(t, issuer, a, tgt.k, params)
		merged, err := openpgp.MergeCertifications(tgt.cert, certs...)
		if err != nil {
			t.Fatal(err)
		}
		file, err := openpgp.CertificationFile(certs...)
		if err != nil {
			t.Fatal(err)
		}
		fp := tgt.k.Primary.Fingerprint
		want := "! " + keyIDOf(issuer.Primary.Fingerprint) + " 10x"
		// The certificate with the certification in it, and the file of its own with a plain import, into a home
		// that has the target already and into one that has not.
		for name, imports := range map[string][][]byte{
			"the certificate":                  {merged},
			"the file onto the target":         {tgt.cert, file},
			"the file with no target in there": {file},
		} {
			h := verifier.NewGPGHome(t)
			gpgMust(t, h, issuerCert, "--import")
			for _, in := range imports {
				gpgMust(t, h, in, "--import")
			}
			sigs := gpgSigs(t, h, fp)
			for _, text := range params.UserIDs {
				if !strings.Contains(strings.Join(sigs[text], "\n"), want) {
					t.Errorf("%s: %q has the signatures %q, want %q", name, text, sigs[text], want)
				}
			}
		}
	}
	t.Run("a primary of a person", func(t *testing.T) {
		t.Parallel()
		iss := makePerson(t, personParams(now.Add(-time.Hour)))
		check(t, iss.k, iss.a, iss.cert)
	})
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		t.Parallel()
		ak := adMake(t, b)
		check(t, ak.k, ak.a, ak.k.Certificate())
	})
}

// A new primary is taken by gpg with both user IDs, certify only, and its revocation revokes it.
func TestGpgTakesAPersonsPrimaryAndItsRevocation(t *testing.T) {
	t.Parallel()
	now := nowSec()
	m := makePerson(t, personParams(now.Add(-time.Hour)))
	fp := m.k.Primary.Fingerprint
	h := verifier.NewGPGHome(t)
	gpgMust(t, h, m.cert, "--import")
	sigs := gpgSigs(t, h, fp)
	for _, text := range []string{personHome, personWork} {
		if want := "! " + keyIDOf(fp) + " 13x"; len(sigs[text]) != 1 || sigs[text][0] != want {
			t.Errorf("%q: %q, want %q", text, sigs[text], want)
		}
	}
	pub := func() []string {
		listing, _ := gpgMust(t, h, nil, "--with-colons", "--list-keys", fp)
		for _, l := range strings.Split(string(listing), "\n") {
			if strings.HasPrefix(l, "pub:") {
				return strings.Split(l, ":")
			}
		}
		t.Fatal("no pub line")
		return nil
	}
	if f := pub(); f[1] == "r" || f[3] != "19" || f[11] != "cC" || f[16] != "nistp384" {
		t.Errorf("the pub line %q", f)
	}
	rev, err := openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{Key: m.s, CreationTime: m.p.CreationTime, CeremonyTime: m.p.CeremonyTime}, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	gpgMust(t, h, fkWithKeySig(t, m.cert, rev), "--import")
	if f := pub(); f[1] != "r" {
		t.Errorf("after the revocation the pub line is %q", f)
	}
}
