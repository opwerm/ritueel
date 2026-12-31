//go:build linux || darwin

package history_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/pki"
)

// The tests of what the end of a root key says of other things: the cross-certificates for the key, the intermediates that
// another key carries on, and what the company is. The kit is that of company_retire_test.go.

// reEdit changes the member company_retire of the plan of the ceremony.
func reEdit(t *testing.T, b *companytest.Bundle, c *companytest.Ceremony, change func(m map[string]any)) {
	t.Helper()
	path := c.Path(files.PlanFile)
	var p map[string]any
	if err := json.Unmarshal(b.Files[path], &p); err != nil {
		t.Fatal(err)
	}
	change(p["company_retire"].(map[string]any))
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if b.Files[path], err = canonjson.Canonicalize(raw); err != nil {
		t.Fatal(err)
	}
	crRefresh(b, c)
}

// reVouched is a company whose key C was added beside A and B with a vouch by A, and vouched for again by A and by B in
// their renewals.
func reVouched(t *testing.T, certificateOnly bool) *companytest.Bundle {
	t.Helper()
	b := coNew(t)
	b.CertificateOnly = certificateOnly
	b.Birth("A", "B")
	b.Add("C", "A", companytest.Addition{Replaces: "B", Until: companytest.Born.AddDate(0, 0, 250).Format(time.DateOnly)})
	b.Renew("A", companytest.Renewal{After: 40 * ovDay})
	b.Renew("B", companytest.Renewal{After: 40 * ovDay})
	return b
}

// Every cross-certificate for the key that ended is revoked by the key that signed it, in the same ceremony and in every CRL
// after it until that certificate has ended.
func TestTheEndOfAKeyRevokesTheCrossCertificatesForIt(t *testing.T) {
	for _, certificateOnly := range []bool{false, true} {
		b := reVouched(t, certificateOnly)
		added := b.SetDir(b.Ceremonies[1])
		first, last := cqCross(t, b, added, "C", "A"), cqCross(t, b, b.SetDir(b.Ceremonies[3]), "C", "B")
		end := b.Retire("C", companytest.Retirement{After: 40 * ovDay})
		coClean(t, b)
		if got := ovNames(b, end); got != "crl-A.pem crl-B.pem" {
			t.Errorf("the set holds %s", got)
		}
		holds := func(c *companytest.Ceremony, label string, want int) {
			t.Helper()
			e := cqCRL(t, b, b.SetDir(c), label).Entries
			if len(e) != want || slices.ContainsFunc(e, func(x pki.CRLEntry) bool { return x.Reason != pki.CRLCessationOfOperation }) {
				t.Errorf("the CRL of %s holds %+v, want %d entries", label, e, want)
			}
		}
		holds(end, "A", 2)
		holds(end, "B", 1)
		if e := cqCRL(t, b, b.SetDir(end), "B").Entries; e[0].Serial.Cmp(last.SerialNumber) != 0 {
			t.Errorf("the CRL of B holds %s", e[0].Serial)
		}
		// the first certificate for C ends before the second one, and the CRL of A forgets each when it has ended
		c := b.Renew("A", companytest.Renewal{After: 300 * ovDay})
		if now := cqCRL(t, b, b.SetDir(c), "A").ThisUpdate; !now.After(first.NotAfter) {
			t.Fatalf("%s is before the end of the first certificate, %s", now, first.NotAfter)
		}
		holds(c, "A", 1)
		coClean(t, b)
		b.Renew("B", companytest.Renewal{After: 300 * ovDay})
		c = b.Renew("A", companytest.Renewal{After: 10 * ovDay, Reason: "the card of the year is away"})
		holds(c, "A", 0)
		coClean(t, b)
	}
}

func TestACRLThatForgetsAKeyThatEndedIsFound(t *testing.T) {
	const forgets = " does not revoke the cross-certificates that are still valid for the keys that were revoked or that ended, and no other certificate"
	// in the ceremony of the end, with CRLs that revoke nothing
	b := reVouched(t, false)
	end := b.Retire("C", companytest.Retirement{After: 40 * ovDay, Forgets: true})
	crFinding(t, b, end, "the CRL of A"+forgets)

	// in a later renewal
	b = reVouched(t, false)
	b.Retire("C", companytest.Retirement{After: 40 * ovDay})
	c := b.Renew("A", companytest.Renewal{After: 100 * ovDay})
	coClean(t, b)
	digest := func() string {
		for _, e := range c.Record.Signatures {
			if m := e.(map[string]any); m["kind"] == files.KindCRL {
				return m["signature_sha256"].(string)
			}
		}
		t.Fatal("the renewal signed no CRL")
		return ""
	}
	before := digest()
	cqForge(t, b, c, "A", func(e []pki.CRLEntry) []pki.CRLEntry { return e[1:] })
	journal := c.Path(files.SignaturesFile)
	b.Files[journal] = bytes.ReplaceAll(b.Files[journal], []byte(before), []byte(digest()))
	b.Write()
	crFinding(t, b, c, "the CRL of its root"+forgets)

	// with another reason
	b = reVouched(t, false)
	end = b.Retire("C", companytest.Retirement{After: 40 * ovDay})
	cqForge(t, b, end, "B", func(e []pki.CRLEntry) []pki.CRLEntry {
		e[0].Reason = pki.CRLSuperseded
		return e
	})
	b.Write()
	crFinding(t, b, end, "the CRL of B"+forgets)

	// and in the plan
	for name, change := range map[string]func(m map[string]any){
		"none":     func(m map[string]any) { delete(m, "revoked_certificates") },
		"one less": func(m map[string]any) { m["revoked_certificates"] = m["revoked_certificates"].([]any)[1:] },
		"another end": func(m map[string]any) {
			m["revoked_certificates"].([]any)[0].(map[string]any)["until"] = "2029-12-31T00:00:00Z"
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := reVouched(t, false)
			end := b.Retire("C", companytest.Retirement{After: 40 * ovDay})
			coClean(t, b)
			reEdit(t, b, end, change)
			b.Write()
			crFinding(t, b, end, "revoked_certificates of its plan are not the cross-certificates for C that its CRLs revoke")
		})
	}
}

// reCarried is a company whose key A signed an intermediate, B one for the same key of the service, and then A ended.
func reCarried(t *testing.T) (b *companytest.Bundle, end *companytest.Ceremony) {
	t.Helper()
	b, _ = crBorn(t)
	q := requesttest.New(t, "mesh", "mesh.example.org")
	b.Renew("A", companytest.Renewal{After: 100 * ovDay, Request: q, Names: []string{"mesh.example.org"}})
	second := *q
	second.Stem = "mesh-2"
	b.Renew("B", companytest.Renewal{After: 100 * ovDay, Request: &second, Names: []string{"mesh.example.org"}, Delegation: "mesh"})
	end = b.Retire("A", companytest.Retirement{})
	coClean(t, b)
	return b, end
}

// What the plan of an end says of the company, of the cards and of what another key carries on is held to the ceremonies
// before it.
func TestAPlanOfTheEndThatSaysAnotherThingIsFound(t *testing.T) {
	b, end := reCarried(t)
	p, err := files.ReadPlan(b.Files[end.Path(files.PlanFile)])
	if err != nil {
		t.Fatal(err)
	}
	if x := p.CompanyRetire.Carried; len(x) != 1 || x[0].By != "B" || x[0].Object != "delegations/mesh" {
		t.Fatalf("carried: %+v", x)
	}
	carried := func(m map[string]any) map[string]any { return m["carried"].([]any)[0].(map[string]any) }
	signer := func(m map[string]any, i int) map[string]any { return m["signers"].([]any)[i].(map[string]any) }
	const (
		company = "the name, the release address or the test mark of its plan is not that of the birth of the root"
		nobody  = "the key A signed an intermediate for delegations/mesh that was valid until "
		noCert  = "its plan says that the key B carries delegations/mail, and no ceremony before it gave that certificate"
	)
	for name, c := range map[string]struct {
		want   string
		change func(m map[string]any)
	}{
		"nothing is carried": {nobody, func(m map[string]any) { delete(m, "carried") }},
		"another serial":     {nobody, func(m map[string]any) { carried(m)["certificate_serial"] = "1f" }},
		"another end":        {nobody, func(m map[string]any) { carried(m)["until"] = "2028-12-31T00:00:00Z" }},
		"another delegation": {nobody, func(m map[string]any) { carried(m)["object"] = "delegations/mail" }},
		"one more": {noCert, func(m map[string]any) {
			m["carried"] = append(m["carried"].([]any), map[string]any{"object": "delegations/mail", "type": "x509-intermediate", "by": "B",
				"certificate_serial": carried(m)["certificate_serial"], "until": carried(m)["until"]})
		}},
		"another name":         {company, func(m map[string]any) { m["name"] = "Example Company" }},
		"another address":      {company, func(m map[string]any) { m["release_address"] = "other@example.com" }},
		"no test root":         {company, func(m map[string]any) { m["test"] = false }},
		"another card file":    {"its plan names the card file root-9 for the key B, and the ceremony of that key named root-2", func(m map[string]any) { signer(m, 1)["card"] = "root-9" }},
		"another card of A":    {"its plan names the card file root-9 for the key A, and the ceremony of that key named root-1", func(m map[string]any) { signer(m, 0)["card"] = "root-9" }},
		"an unknown key signs": {"carried.by", func(m map[string]any) { carried(m)["by"] = "C" }},
	} {
		t.Run(name, func(t *testing.T) {
			b, end := reCarried(t)
			reEdit(t, b, end, c.change)
			b.Write()
			got := coReport(t, b)
			if !strings.Contains(got, end.Folder) || !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, got)
			}
		})
	}
}
