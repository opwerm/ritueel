package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

func TestMergeSubkeyRevocations(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		sm, am := abRequest(t, b, abSubAt, nil), abRequest(t, b, abSubAt, nil)
		cert := abMerge(t, k.Certificate(), abBind(t, a, sm.adopted("sign", adTime)), abBind(t, a, am.adopted("authenticate", adTime)))
		held, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := k.OpenSecret(nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(secret.Wipe)
		issuer, err := openpgp.NewAdoptedIssuer(held, secret.Signer())
		if err != nil {
			t.Fatal(err)
		}
		revoke := func(fp string, at time.Time) *openpgp.SubkeyRevocation {
			t.Helper()
			plan, err := openpgp.PlanSubkeyRevocation(held, at, fp, openpgp.Superseded)
			if err != nil {
				t.Fatal(err)
			}
			out, err := openpgp.RevokeAdoptedSubkey(rand.Reader, issuer, plan)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		at := adTime.Add(time.Hour)
		s, au := revoke(sm.fpHex(), at), revoke(am.fpHex(), at)
		out, err := openpgp.MergeSubkeyRevocations(cert, au, s)
		if err != nil {
			t.Fatal(err)
		}
		// Each revocation stands after the binding of its subkey, the last two packets and the two before them.
		if err := openpgp.CertExtends(cert, out); err != nil || !bytes.HasSuffix(out, au.Signature()) ||
			len(out) != len(cert)+len(s.Signature())+len(au.Signature()) || !bytes.Contains(out, append(s.Signature(), wrap(tagSubkey, am.body())...)) {
			t.Fatalf("the certificate is not the old one with the revocations in their places: %v", err)
		}
		after, err := fkReadCertificate(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, sub := range after.Subkeys {
			if want := sub.Fingerprint == sm.fpHex() || sub.Fingerprint == am.fpHex(); want && !sub.Revoked {
				t.Errorf("%s is not revoked", sub.Fingerprint)
			}
		}

		refused := func(what string, cert []byte, says string, revocations ...*openpgp.SubkeyRevocation) {
			t.Helper()
			got, err := openpgp.MergeSubkeyRevocations(cert, revocations...)
			if got != nil || err == nil || !strings.Contains(err.Error(), says) || !errors.Is(err, openpgp.ErrMerge) && !errors.Is(err, openpgp.ErrParams) {
				t.Errorf("%s: %v, want %q", what, err, says)
			}
		}
		refused("nothing", cert, "nothing to merge")
		refused("nil", cert, "revocation 1 is empty", s, nil)
		refused("zero", cert, "revocation 0 is empty", &openpgp.SubkeyRevocation{})
		refused("twice", cert, "of revocation 1 is given twice", s, s)
		refused("two revocations of one subkey", cert, "of revocation 1 is given twice", s, revoke(sm.fpHex(), at.Add(time.Hour)))

		// The certificate with a revocation of its primary, which stands right after the primary.
		plan, err := openpgp.PlanKeyRevocation(held, at, openpgp.Superseded)
		if err != nil {
			t.Fatal(err)
		}
		dead, err := openpgp.RevokeAdoptedKey(rand.Reader, issuer, plan)
		if err != nil {
			t.Fatal(err)
		}
		primary := len(wrap(tagPublicKey, splitPackets(t, cert)[0].Body))
		refused("a revoked primary", slices.Concat(cert[:primary], dead.Signature(), cert[primary:]), "the primary key is revoked", s)

		if err := openpgp.CheckPlacedForTest(out, out); err != nil {
			t.Error(err)
		}
		if err := openpgp.CheckPlacedForTest(out, cert); !errors.Is(err, openpgp.ErrMerge) {
			t.Errorf("another certificate than the verified one: %v", err)
		}
		refused("revoked already", out, "revoked already", revoke(sm.fpHex(), at.Add(time.Hour)))
		refused("a subkey that is not there", k.Certificate(), "not in the certificate", s)
		refused("flipped", cert, "not a certificate that the reader writes", openpgp.SubkeyRevocationWithForTest(s, func(sig []byte) []byte {
			sig[len(sig)-1] ^= 1
			return sig
		}))
		other := au.Signature()
		refused("the signature of the other subkey", cert, "not a certificate that the reader writes",
			openpgp.SubkeyRevocationWithForTest(s, func([]byte) []byte { return other }))
	})
}
