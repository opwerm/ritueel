//go:build linux || darwin

package history_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// The tests of the history of a ceremony that signs a plain request. The names start with ip.

// ipSigned is a company bundle whose key A signed the intermediate of a service that sent a plain request.
func ipSigned(t *testing.T) (*companytest.Bundle, *companytest.Ceremony, *requesttest.Request) {
	t.Helper()
	b, _ := crBorn(t)
	r := requesttest.NewPlain(t, "mesh")
	return b, b.Renew("A", companytest.Renewal{Request: r, Names: []string{"mesh.example.org"}}), r
}

func TestIpAPlainIntermediateIsClean(t *testing.T) {
	b, _, _ := ipSigned(t)
	coClean(t, b)
	b.Renew("B", companytest.Renewal{})
	b.Renew("A", companytest.Renewal{Request: requesttest.New(t, "mail", "mail.example.org"), Names: []string{"mail.example.org"}})
	b.Renew("B", companytest.Renewal{Request: requesttest.NewPlain(t, "web"), Names: []string{"web.example.org"}})
	coClean(t, b)
}

func TestIpAChangedPlainIntermediateIsFound(t *testing.T) {
	const cert = "requests/mesh/mesh.cert.pem"
	theirs, _, _ := ipSigned(t)
	for name, x := range map[string]struct {
		change func(b *companytest.Bundle, c *companytest.Ceremony)
		want   string
	}{
		"the certificate of another root": {func(b *companytest.Bundle, _ *companytest.Ceremony) { b.Files[cert] = theirs.Files[cert] }, "is not signed by its root"},
		"another name in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"permitted_dns_names":["mesh.example.org"]`, `"permitted_dns_names":["other.example.org"]`)
		}, "the limits of its plan are not those of the delegation in the record"},
		"another name in both": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"permitted_dns_names":["mesh.example.org"]`, `"permitted_dns_names":["other.example.org"]`)
			c.Record.Requests[0].Policy.Delegation.PermittedDNSNames = []string{"other.example.org"}
		}, "has other limits than its plan names"},
		"other purposes in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"certificates_for":"both"`, `"certificates_for":"servers"`)
		}, "the limits of its plan are not those of the delegation in the record"},
		"other purposes in both": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"certificates_for":"both"`, `"certificates_for":"servers"`)
			c.Record.Requests[0].Policy.Delegation.CertificatesFor = "servers"
		}, "is for other purposes than its plan names"},
		"an IP address in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"excludes_every_ip":true,`, ``)
		}, "does not fit permitted_ip_ranges"},
		"another key identifier": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			_, rest, _ := strings.Cut(string(b.Files[c.Path("plan.json")]), `"subject_key_id":"`)
			id, _, _ := strings.Cut(rest, `"`)
			crPlan(b, c, id, "00"+strings.Repeat(":00", 19))
		}, "the key identifier that its plan shows is not that of its key"},
		"another request in the record": {func(_ *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Requests[0].RequestSHA256 = strings.Repeat("0", 64)
		}, "its request is not the files that its plan names"},
	} {
		t.Run(name, func(t *testing.T) {
			b, c, _ := ipSigned(t)
			x.change(b, c)
			b.Write()
			crFinding(t, b, c, x.want)
		})
	}
}

func TestIpALostFileOfAPlainRequestIsFound(t *testing.T) {
	for _, name := range []string{"requests/mesh/mesh.csr.pem", "requests/mesh/mesh.cert.pem"} {
		b, _, _ := ipSigned(t)
		delete(b.Files, name)
		b.Write()
		if got := coReport(t, b); !strings.Contains(got, name) {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// A key is signed once, whichever kind of request brought it.
func TestIpAKeyIsSignedOnce(t *testing.T) {
	const name = "mail.example.org"
	b, _, r := ipSigned(t)
	c := b.Renew("B", companytest.Renewal{Request: requesttest.Of(t, "mail", r.Key, name), Names: []string{name}})
	crFinding(t, b, c, "signed already")

	b, _, r = ihSigned(t)
	c = b.Renew("B", companytest.Renewal{Request: requesttest.PlainOf(t, "mail", r.Key), Names: []string{name}})
	crFinding(t, b, c, "signed already")
}
