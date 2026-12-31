//go:build linux || darwin

package history_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// A root key that is added to a certificate root (record 0019): the cross-certificate is its only vouch, and nothing of a GPG
// key stands in the new set, in the root file of the key or in the record. The helpers start with cc.

func ccBorn(t *testing.T) *companytest.Bundle {
	t.Helper()
	b := coNew(t)
	b.CertificateOnly = true
	b.Birth("A", "B")
	return b
}

func TestAnAddedKeyOfACertificateRootIsClean(t *testing.T) {
	b := ccBorn(t)
	c := b.Add("C", "A", companytest.Addition{Replaces: "B", Until: "2099-12-31"})
	coClean(t, b)
	if got := ovNames(b, c); got != "crl-A.pem vouches/x509-C-by-A.pem" {
		t.Error(got)
	}
	if b.Files[b.SetDir(c)+"/keyring.gpg"] != nil || len(b.Root("C").Revocations) != 0 || b.Root("C").Vouches.OpenPGPSHA256 != "" {
		t.Errorf("something of a GPG key stands: %+v", b.Root("C"))
	}
	// certificate and removal of the new key, its vouch and the CRL of A, and the root list by each of the three
	if got := len(c.Record.Signatures); got != 7 {
		t.Errorf("%d signatures", got)
	}

	// Each renewal of the overlap vouches again, and the revocation of a key is clean with three keys and with two.
	byB := b.Renew("B", companytest.Renewal{After: 200 * ovDay, Reason: "the card of A is away"})
	coClean(t, b)
	if got := ovNames(b, byB); got != "crl-A.pem crl-B.pem vouches/x509-C-by-A.pem vouches/x509-C-by-B.pem" {
		t.Error(got)
	}
	b.Revoke("B", files.ReasonSuperseded)
	coClean(t, b)
	b.Revoke("A", files.ReasonCompromised)
	coClean(t, b)
	b.Add("D", "C", companytest.Addition{})
	coClean(t, b)
}

func TestTheNextCRLOfACertificateRootRevokesAClosedAdding(t *testing.T) {
	b := ccBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	closed := b.SetDir(added)
	b.Close(added, coPrefix("trust/"))
	coClean(t, b)
	b.Renew("B", companytest.Renewal{After: 130 * cqDay, Reason: "the card of A is away"})
	byA := b.Renew("A", companytest.Renewal{After: 50 * cqDay})
	coClean(t, b)
	cxEntry(t, b, b.SetDir(byA), closed)
}

// The reader of the record holds its files to those of the kind of root that it names.
func TestAChangedAddingOfACertificateRootIsFound(t *testing.T) {
	for name, change := range map[string]func(b *companytest.Bundle, c *companytest.Ceremony){
		"a record of a GPG root": func(_ *companytest.Bundle, c *companytest.Ceremony) { c.Record.CertificateOnly = false },
		"no vouch in the set":    func(b *companytest.Bundle, c *companytest.Ceremony) { coDrop(b, c, "vouches/x509-C-by-A.pem") },
		"a GPG vouch beside it": func(b *companytest.Bundle, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/vouches/openpgp-C-by-A.pgp"
			b.Files[path] = []byte("a file that no key signed")
			c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: path})
		},
		"a keyring": func(b *companytest.Bundle, c *companytest.Ceremony) {
			path := b.SetDir(c) + "/keyring.gpg"
			b.Files[path] = []byte("a file that no key signed")
			c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: path})
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := ccBorn(t)
			added := b.Add("C", "A", companytest.Addition{})
			coClean(t, b)
			change(b, added)
			coWant(t, b, "record-invalid "+added.Path(files.RecordFile), "member artifacts")
		})
	}
}
