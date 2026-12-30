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
			if got := b.Files[b.SetDir(c)+"/crl-A.pem"]; x.stays == "A" && !bytes.Equal(got, crl) || x.stays == "B" && got != nil {
				t.Errorf("certificate only %v, without %s: the CRL of A is wrong", certificateOnly, x.gone)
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
	const changes = "changes, adds or loses the CRL of A"
	for name, x := range map[string]struct {
		gone, want string
		change     func(b *companytest.Bundle, signed, c *companytest.Ceremony)
	}{
		"the CRL is lost": {"B", changes, func(b *companytest.Bundle, _, c *companytest.Ceremony) { coDrop(b, c, "/crl-A.pem") }},
		"another CRL": {"B", changes, func(b *companytest.Bundle, _, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = other
		}},
		"the CRL of the revoked key": {"A", "has a CRL of the key that it revokes", func(b *companytest.Bundle, signed, c *companytest.Ceremony) {
			b.Files[b.SetDir(c)+"/crl-A.pem"] = b.Files[b.SetDir(signed)+"/crl-A.pem"]
		}},
		"a CRL that the set before has not": {"A", "adds or loses the CRL of B", func(b *companytest.Bundle, signed, c *companytest.Ceremony) {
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
