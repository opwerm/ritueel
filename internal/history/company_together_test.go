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

// The history of what the parts of a company's root do together: a certificate root that signs an intermediate, and a revoked key beside a CRL.

// cjSigned is a company bundle whose key A signed the intermediate of a service, of a certificate root or of a root with a GPG half.
func cjSigned(t *testing.T, certificateOnly bool) (*companytest.Bundle, *companytest.Ceremony) {
	t.Helper()
	b := coNew(t)
	b.CertificateOnly = certificateOnly
	b.Birth("A", "B")
	return b, b.Renew("A", companytest.Renewal{Request: requesttest.New(t, "mesh", "mesh.example.org"), Names: []string{"mesh.example.org"}})
}

func TestTheIntermediateOfACertificateRootIsClean(t *testing.T) {
	b, c := cjSigned(t, true)
	coClean(t, b)
	crl := b.Files[b.SetDir(c)+"/crl-A.pem"]
	if len(c.Record.Signatures) != 4 || c.Record.Version != files.ExtendedVersion || crl == nil {
		t.Errorf("version %d, %d signatures", c.Record.Version, len(c.Record.Signatures))
	}
	for _, x := range []struct {
		label      string
		signatures int
	}{{"B", 2}, {"A", 3}} {
		c := b.Renew(x.label, companytest.Renewal{})
		coClean(t, b)
		if same := bytes.Equal(b.Files[b.SetDir(c)+"/crl-A.pem"], crl); len(c.Record.Signatures) != x.signatures || same != (x.label == "B") {
			t.Errorf("the renewal by %s: %d signatures, the CRL is the same: %v", x.label, len(c.Record.Signatures), same)
		}
	}
	// a keyring in the set of a certificate root, or a lost CRL, is found
	b, c = cjSigned(t, true)
	coDrop(b, c, "/crl-A.pem")
	b.Write()
	crFinding(t, b, c, "do not hold the three signatures")
}

func TestARevokedKeyBesideACRLIsClean(t *testing.T) {
	for _, certificateOnly := range []bool{false, true} {
		for _, x := range []struct{ gone, stays string }{{"A", "B"}, {"B", "A"}} {
			b, signed := cjSigned(t, certificateOnly)
			crl := b.Files[b.SetDir(signed)+"/crl-A.pem"]
			c := b.Revoke(x.gone, files.ReasonCompromised)
			coClean(t, b)
			// A has a CRL, so A signs the next one when it stays. B certified nothing, so B has none.
			signatures := map[string]int{"A": 2, "B": 1}[x.stays]
			if got := b.Files[b.SetDir(c)+"/crl-A.pem"]; (got != nil) != (x.stays == "A") || bytes.Equal(got, crl) || len(c.Record.Signatures) != signatures || b.Files[b.SetDir(c)+"/crl-B.pem"] != nil {
				t.Errorf("certificate only %v, without %s: the CRL of A is wrong, or %d signatures", certificateOnly, x.gone, len(c.Record.Signatures))
			}
			b.Renew(x.stays, companytest.Renewal{Request: requesttest.New(t, "mail", "mail.example.org"), Names: []string{"mail.example.org"}})
			coClean(t, b)
			b.Renew(x.stays, companytest.Renewal{})
			coClean(t, b)
		}
	}
}

func TestAChangedRevocationBesideACRLIsFound(t *testing.T) {
	theirs, theirCeremony := cjSigned(t, true)
	other := theirs.Files[theirs.SetDir(theirCeremony)+"/crl-A.pem"]
	for name, x := range map[string]struct {
		gone, want string
		change     func(b *companytest.Bundle, signed, c *companytest.Ceremony)
	}{
		"the CRL is lost": {"B", "did not sign its next CRL", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			cqNoCRL(b, c, "A")
		}},
		"the CRL as it was": {"B", "the number of the CRL of A is not its trust_sequence", func(b *companytest.Bundle, signed, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = b.Files[b.SetDir(signed)+"/crl-A.pem"]
		}},
		"another CRL": {"B", "the CRL of A is not one that A signed", func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = other
		}},
		"the CRL of the revoked key": {"A", "has a CRL of the key that it revokes", func(b *companytest.Bundle, signed, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = b.Files[b.SetDir(signed)+"/crl-A.pem"]
		}},
		"a CRL that the set before has not": {"A", "has a CRL of B, which had none and has no certificate to revoke", func(b *companytest.Bundle, signed, c *companytest.Ceremony) {
			list := c.Record.RootListSignatures()[0]
			list.CRL = files.Digest(other)
			c.Record.Signatures = files.CompanyRevokeSignatures(list)
			path := b.SetDir(c) + "/crl-B.pem"
			b.Files[path] = other
			c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: path})
			slices.SortFunc(c.Record.Artifacts, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
		}},
		"no marker of a certificate root": {"A", "", func(b *companytest.Bundle, _, c *companytest.Ceremony) { c.Record.CertificateOnly = false }},
	} {
		t.Run(name, func(t *testing.T) {
			b, signed := cjSigned(t, true)
			c := b.Revoke(x.gone, files.ReasonCompromised)
			coClean(t, b)
			x.change(b, signed, c)
			b.Write()
			if x.want == "" {
				if coReport(t, b) == "" {
					t.Error("no finding")
				}
				return
			}
			crFinding(t, b, c, x.want)
		})
	}
	// the marker on the record of a root with a GPG half
	b, _ := cjSigned(t, false)
	c := b.Revoke("A", files.ReasonCompromised)
	c.Record.CertificateOnly, c.Record.Root.OpenPGP, c.Record.Revokes.Fingerprint, c.Record.Revokes.RevocationSHA256 = true, "", "", ""
	coDrop(b, c, "/keyring.gpg")
	b.Write()
	crFinding(t, b, c, "does not name the two keys")
}
