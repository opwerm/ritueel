//go:build linux || darwin

package history_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// The tests of the history of a ceremony that signs an intermediate. The names start with ih.

// ihSigned is a company bundle whose key A signed the intermediate of a service.
func ihSigned(t *testing.T) (*companytest.Bundle, *companytest.Ceremony, *requesttest.Request) {
	t.Helper()
	b, _ := crBorn(t)
	r := requesttest.New(t, "mesh", "mesh.example.org")
	return b, b.Renew("A", companytest.Renewal{Request: r, Names: []string{"mesh.example.org"}}), r
}

func TestIhAnIntermediateIsClean(t *testing.T) {
	b, c, _ := ihSigned(t)
	coClean(t, b)
	crl := b.Files[b.SetDir(c)+"/crl-A.pem"]
	other := b.Renew("B", companytest.Renewal{})
	coClean(t, b)
	if !bytes.Equal(b.Files[b.SetDir(other)+"/crl-A.pem"], crl) || len(other.Record.Signatures) != 3 {
		t.Error("the renewal by B did not keep the CRL of A as it was")
	}
	again := b.Renew("A", companytest.Renewal{})
	coClean(t, b)
	if bytes.Equal(b.Files[b.SetDir(again)+"/crl-A.pem"], crl) || len(again.Record.Signatures) != 4 {
		t.Error("the renewal by A did not sign its CRL again")
	}
	second := requesttest.New(t, "mail", "mail.example.org")
	b.Renew("B", companytest.Renewal{Request: second, Names: []string{"mail.example.org"}})
	coClean(t, b)
}

func TestIhAChangedIntermediateIsFound(t *testing.T) {
	const cert, result = "requests/mesh/mesh.cert.pem", "requests/mesh/mesh.result.json"
	// theirs is the same ceremony of another company with another request
	theirs, theirCeremony, _ := ihSigned(t)
	theirSet := theirs.SetDir(theirCeremony)
	for name, x := range map[string]struct {
		change func(b *companytest.Bundle, c *companytest.Ceremony)
		want   string
	}{
		"the certificate of another root": {func(b *companytest.Bundle, _ *companytest.Ceremony) { b.Files[cert] = theirs.Files[cert] }, "is not signed by its root"},
		"no certificate":                  {func(b *companytest.Bundle, _ *companytest.Ceremony) { b.Files[cert] = []byte("x") }, "is not one certificate"},
		"another result":                  {func(b *companytest.Bundle, _ *companytest.Ceremony) { b.Files[result] = theirs.Files[result] }, "the result of its answer"},
		"another CRL": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = theirs.Files[theirSet+"/crl-A.pem"]
		}, "the CRL of its root is not one that its root signed"},
		"no CRL": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			delete(b.Files, b.SetDir(c)+"/crl-A.pem")
			c.Record.Artifacts = slices.DeleteFunc(c.Record.Artifacts, func(a files.FileRef) bool { return strings.HasSuffix(a.Path, "/crl-A.pem") })
		}, "do not hold the four signatures"},
		"another digest of the certificate": {func(b *companytest.Bundle, c *companytest.Ceremony) { crSigned(b, c, 2, strings.Repeat("0", 64)) },
			"the intermediate-certificate of its trust set is not the signature"},
		"another digest of the CRL": {func(b *companytest.Bundle, c *companytest.Ceremony) { crSigned(b, c, 3, strings.Repeat("0", 64)) },
			"the crl of its trust set is not the signature"},
		"another name in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"permitted_dns_names":["mesh.example.org"]`, `"permitted_dns_names":["other.example.org"]`)
		}, "has other limits than its plan names"},
		"another subject in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `CN=Example mesh CA`, `CN=Example mail CA`)
		}, "has not the subject"},
		"another key in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, c.Record.Requests[0].Key, strings.Repeat("0", 64))
		}, "the key of its request is not the one that its plan names"},
		"another key in both": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, c.Record.Requests[0].Key, strings.Repeat("0", 64))
			c.Record.Requests[0].Key = strings.Repeat("0", 64)
		}, "is for another key than its request"},
		"another request in the record": {func(_ *companytest.Bundle, c *companytest.Ceremony) {
			c.Record.Requests[0].RequestSHA256 = strings.Repeat("0", 64)
		}, "its request is not the files that its plan names"},
		"an IP address in the plan": {func(b *companytest.Bundle, c *companytest.Ceremony) {
			crPlan(b, c, `"excludes_every_ip":true,`, ``)
		}, "has other limits than its plan names"},
	} {
		t.Run(name, func(t *testing.T) {
			b, c, _ := ihSigned(t)
			x.change(b, c)
			b.Write()
			crFinding(t, b, c, x.want)
		})
	}
}

func TestIhWhatALaterCeremonyMayNotDo(t *testing.T) {
	t.Run("sign one key twice", func(t *testing.T) {
		b, _, r := ihSigned(t)
		c := b.Renew("B", companytest.Renewal{Request: requesttest.Of(t, "mail", r.Key, "mail.example.org"), Names: []string{"mail.example.org"}})
		crFinding(t, b, c, "signed already")
	})
	t.Run("lose the CRL of the other root", func(t *testing.T) {
		b, _, _ := ihSigned(t)
		c := b.Renew("B", companytest.Renewal{})
		delete(b.Files, b.SetDir(c)+"/crl-A.pem")
		c.Record.Artifacts = slices.DeleteFunc(c.Record.Artifacts, func(a files.FileRef) bool { return strings.HasSuffix(a.Path, "/crl-A.pem") })
		b.Write()
		crFinding(t, b, c, "a CRL of a key on the list is never lost")
	})
	t.Run("change the request", func(t *testing.T) {
		b, _, r := ihSigned(t)
		b.Files["requests/mesh/mesh.csr.pem"] = append(bytes.Clone(r.CSR), '\n')
		b.Write()
		if got := coReport(t, b); !strings.Contains(got, "requests/mesh/mesh.csr.pem") {
			t.Errorf("%s", got)
		}
	})
}

// A run that stopped left its set with a CRL, and the closing record lists it: it is not trust, and the next one takes the number after it.
func TestIhTheSetOfAClosedCeremonyHoldsItsCRL(t *testing.T) {
	b, c, _ := ihSigned(t)
	set := b.SetDir(c)
	b.Files[c.Path(files.PlanFile)] = bytes.Replace(b.Files[c.Path(files.PlanFile)], []byte(`"writes":["trust/2-*/root-list.json"]`),
		[]byte(`"writes":["trust/2-*/root-list.json","trust/2-*/crl-A.pem"]`), 1)
	crRefresh(b, c)
	b.Close(c, func(path string) bool { return strings.HasPrefix(path, set) })
	coClean(t, b)
}
