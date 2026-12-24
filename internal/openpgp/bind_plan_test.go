package openpgp_test

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// The plan of a binding is made with no signer: it says what the binding will be, and refuses what the binding refuses.

func TestThePlanOfAnAdoptedBindingIsTheBindingThatIsMade(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		// the certificate is what a later ceremony holds, and it plans like the export
		public, err := fkReadCertificate(k.Certificate())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range abCapabilities {
			m := abRequest(t, b, abSubAt, nil)
			p := m.adopted(c.name, adTime)
			made := abBind(t, a, p)
			for from, key := range map[string]*openpgp.ForeignKey{"the export": k, "the certificate": public} {
				got, err := openpgp.PlanAdoptedBinding(key, p)
				if err != nil {
					t.Fatalf("%s from %s: %v", c.name, from, err)
				}
				if got.Digest != made.PlannedDigest() || got.Fingerprint != made.Fingerprint() || !got.Ends.Equal(made.Ends()) || !got.Created.Equal(abSubAt) {
					t.Errorf("%s from %s: the plan is %+v, and the binding is of %s until %v", c.name, from, got, made.Fingerprint(), made.Ends())
				}
			}
		}
	})
}

func TestThePlanOfAnAdoptedBindingRefusesWhatTheBindingRefuses(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		m := abRequest(t, b, abSubAt, nil)
		good := m.adopted("sign", adTime)
		for name, change := range map[string]func(p *openpgp.AdoptedBindParams){
			"the capability encrypt":            func(p *openpgp.AdoptedBindParams) { p.Capability = "encrypt" },
			"a fraction of a second":            func(p *openpgp.AdoptedBindParams) { p.CeremonyTime = adTime.Add(time.Millisecond) },
			"the time of the newest signature":  func(p *openpgp.AdoptedBindParams) { p.CeremonyTime = fkEpoch },
			"no subkey":                         func(p *openpgp.AdoptedBindParams) { p.Subkey = nil },
			"no back-signature":                 func(p *openpgp.AdoptedBindParams) { p.BackSig = nil },
			"the back-signature of another key": func(p *openpgp.AdoptedBindParams) { p.BackSig = abRequest(t, b, abSubAt, nil).BackSig },
			"a subkey made after the ceremony": func(p *openpgp.AdoptedBindParams) {
				*p = abRequest(t, b, adTime.Add(time.Second), nil).adopted("sign", adTime)
			},
			"an end after the last time a field": func(p *openpgp.AdoptedBindParams) { p.CeremonyTime = time.Date(2105, 12, 1, 0, 0, 0, 0, time.UTC) },
		} {
			p := good
			change(&p)
			_, want := openpgp.BindAdoptedSubkey(rand.Reader, a, p)
			got, err := openpgp.PlanAdoptedBinding(k, p)
			if want == nil || err == nil || got != nil || err.Error() != want.Error() {
				t.Errorf("%s: the plan says %v, and the binding %v", name, err, want)
			}
		}
		// a subkey that the certificate has
		k2, err := fkReadCertificate(abMerge(t, k.Certificate(), abBind(t, a, good)))
		if err != nil {
			t.Fatal(err)
		}
		good.CeremonyTime = adTime.Add(time.Hour)
		if got, err := openpgp.PlanAdoptedBinding(k2, good); !errors.Is(err, openpgp.ErrRequest) || got != nil {
			t.Errorf("a subkey that is there: %v", err)
		}
		for name, key := range map[string]*openpgp.ForeignKey{"no key": nil, "a key that no reader made": {}} {
			if got, err := openpgp.PlanAdoptedBinding(key, good); !errors.Is(err, openpgp.ErrParams) || got != nil {
				t.Errorf("%s: %v", name, err)
			}
			if got, err := openpgp.AdoptedPrimaryKey(key); !errors.Is(err, openpgp.ErrParams) || got != nil {
				t.Errorf("%s as a primary: %v", name, err)
			}
		}
	})
}

// The primary of an adopted key checks the back-signature of a request like any other primary, whatever its algorithm, and the two functions that check a
// signature by a primary on P-384 refuse one that is not, with no panic.
func TestTheAdoptedPrimaryChecksABackSignature(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		primary, err := openpgp.AdoptedPrimaryKey(k)
		if err != nil {
			t.Fatal(err)
		}
		if primary.Fingerprint() != k.Primary.Fingerprint || !primary.Created().Equal(fkEpoch) || (primary.PublicKey() != nil) != (b.name == "p384") {
			t.Errorf("the primary is %s, made %v, with a P-384 key: %v", primary.Fingerprint(), primary.Created(), primary.PublicKey() != nil)
		}
		m := abRequest(t, b, abSubAt, nil)
		sub, err := openpgp.ReadSubkey(m.Packet)
		if err != nil {
			t.Fatal(err)
		}
		if err := openpgp.VerifyBackSignature(m.BackSig, primary, sub, adTime); err != nil {
			t.Errorf("a good back-signature: %v", err)
		}
		if err := openpgp.VerifyBackSignature(abRequest(t, b, abSubAt, nil).BackSig, primary, sub, adTime); err == nil {
			t.Error("the back-signature of another subkey is accepted")
		}
		for _, o := range fkBases(t) {
			if o != b {
				if err := openpgp.VerifyBackSignature(abRequestOf(t, o, m.Key, abSubAt, nil).BackSig, primary, sub, adTime); err == nil {
					t.Errorf("a back-signature over the %s primary is accepted", o.name)
				}
			}
		}
		got, err := openpgp.VerifyBinding(abBind(t, a, m.adopted("sign", adTime)).Signature(), primary, sub)
		if (err == nil) != (b.name == "p384") || (got != nil) != (b.name == "p384") {
			t.Errorf("VerifyBinding under this primary: %v", err)
		}
	})
}
