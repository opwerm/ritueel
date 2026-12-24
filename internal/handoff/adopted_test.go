package handoff_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// Config.Adopted: the primary of a personal bundle, which has no root list. The request is held to every rule that a request under a root list is held to.

// adoptedPrimary is the primary of an adopted key and the certificate that a request is made for.
func adoptedPrimary(t testing.TB, algorithm exporttest.Algorithm, variant int) (*openpgp.PrimaryKey, []byte) {
	t.Helper()
	k, err := openpgp.ReadForeignKey(exporttest.Make(t, exporttest.Spec{Algorithm: algorithm, Variant: variant,
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}}).File)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	p, err := openpgp.AdoptedPrimaryKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return p, k.Certificate()
}

func adoptedConfig(t testing.TB, p *openpgp.PrimaryKey) handoff.Config {
	t.Helper()
	cfg := defaultConfig(t)
	cfg.Roots, cfg.Adopted = nil, p
	cfg.Delegation = &handoff.Delegation{Name: "daily", Type: handoff.TypeOpenPGP, Root: "openpgp", Capability: "sign"}
	return cfg
}

func adoptedRequest(r *exporttest.SubkeyRequest) *handoff.Request {
	return &handoff.Request{Stem: testStem, Files: map[string][]byte{handoff.FileProof: r.Proof, handoff.FileSubkey: r.Subkey}}
}

func TestARequestUnderAnAdoptedPrimaryOfEachKind(t *testing.T) {
	made := testNow.Add(-time.Hour)
	for name, algorithm := range map[string]exporttest.Algorithm{"p384": exporttest.P384, "rsa4096": exporttest.RSA4096, "ed25519": exporttest.Ed25519} {
		t.Run(name, func(t *testing.T) {
			p, cert := adoptedPrimary(t, algorithm, 0)
			c := mustNew(t, adoptedConfig(t, p))
			good := exporttest.Request(t, cert, "sign", made)
			v, err := c.Check(t.Context(), adoptedRequest(good))
			wantAccepted(t, v, err)
			if v.Subkey == nil || v.Subkey.Fingerprint != good.Fingerprint {
				t.Errorf("the subkey of the verdict is %+v, want %s", v.Subkey, good.Fingerprint)
			}

			// a request for another adopted key: it lists the other fingerprint
			_, strange := adoptedPrimary(t, algorithm, 1)
			other := exporttest.Request(t, strange, "sign", made)
			v, err = c.Check(t.Context(), adoptedRequest(other))
			wantRefusal(t, v, err, handoff.CodeUnknownPrimary, 3)
			if v.Detail != "primaries is not the one fingerprint of the bundle's own key" {
				t.Errorf("the detail is %q", v.Detail)
			}
			// the same request with the fingerprint of the right key written into its proof: the back-signature is over the other primary
			var proof map[string]any
			if err := json.Unmarshal(other.Proof, &proof); err != nil {
				t.Fatal(err)
			}
			proof["primaries"] = []string{p.Fingerprint()}
			other.Proof = mustJSON(t, proof)
			v, err = c.Check(t.Context(), adoptedRequest(other))
			if err != nil || !v.Refused() || v.Accepted() || v.Code == handoff.CodeUnknownPrimary {
				t.Errorf("a back-signature over another primary: %q, %v", v.Code, err)
			}
			// the capability of the request is not that of the delegation
			v, err = c.Check(t.Context(), adoptedRequest(exporttest.Request(t, cert, "authenticate", made)))
			if err != nil || !v.Refused() || v.Accepted() {
				t.Errorf("another capability: %q, %v", v.Code, err)
			}
			// a subkey that was made after the clock of the check
			v, err = c.Check(t.Context(), adoptedRequest(exporttest.Request(t, cert, "sign", testNow.Add(24*time.Hour))))
			if err != nil || !v.Refused() || v.Accepted() {
				t.Errorf("a subkey made after the clock: %q, %v", v.Code, err)
			}
		})
	}
}

func TestAnAdoptedPrimaryStandsAloneInAConfiguration(t *testing.T) {
	p, _ := adoptedPrimary(t, exporttest.Ed25519, 0)
	if _, err := handoff.New(adoptedConfig(t, p)); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for name, change := range map[string]func(c *handoff.Config){
		"a root beside it":          func(c *handoff.Config) { c.Roots = defaultConfig(t).Roots },
		"a primary beside it":       func(c *handoff.Config) { c.Primaries = newPGPFixture(t, 1, handoff.StoreSoftware).refs() },
		"no delegation":             func(c *handoff.Config) { c.Delegation = nil },
		"a delegation of a CA":      func(c *handoff.Config) { c.Delegation = defaultDelegation() },
		"the capability encrypt":    func(c *handoff.Config) { c.Delegation.Capability = "encrypt" },
		"no capability":             func(c *handoff.Config) { c.Delegation.Capability = "" },
		"a primary with no key":     func(c *handoff.Config) { c.Adopted = &openpgp.PrimaryKey{} },
		"no clock":                  func(c *handoff.Config) { c.Now = nil },
		"no store in the policy":    func(c *handoff.Config) { c.Policy.Stores = nil },
		"nothing in place of it":    func(c *handoff.Config) { c.Adopted = nil },
		"a delegation with no type": func(c *handoff.Config) { c.Delegation.Type = "" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := adoptedConfig(t, p)
			change(&cfg)
			_, err := handoff.New(cfg)
			if err == nil {
				t.Fatal("New takes it")
			}
			if strings.Contains(err.Error(), p.Fingerprint()) {
				t.Errorf("the error holds the fingerprint: %v", err)
			}
			wantConfigError(t, cfg)
		})
	}
}

// The clock of a check that is before the creation of the key cannot decide, as with a primary of a root list.
func TestAClockBeforeTheAdoptedPrimaryCannotDecide(t *testing.T) {
	p, cert := adoptedPrimary(t, exporttest.RSA4096, 0)
	cfg := adoptedConfig(t, p)
	cfg.Now = func() time.Time { return p.Created().Add(-time.Second) }
	c, err := handoff.New(cfg)
	if err == nil {
		var v handoff.Verdict
		v, err = c.Check(t.Context(), adoptedRequest(exporttest.Request(t, cert, "sign", p.Created())))
		if v.Accepted() {
			t.Error("the request is accepted")
		}
	}
	if err == nil {
		t.Error("a clock before the key gives no error")
	}
}
