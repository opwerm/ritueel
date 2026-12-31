//go:build linux || darwin

package history_test

import (
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/verifier"
)

// An adding of a root key that stopped after the cross-certificate, and was closed, leaves a signed certificate for a key
// that never came on a root list. The next CRL of the key that vouched revokes it. The names start with ca, and the
// helpers with cx.

const cxCross = "vouches/x509-C-by-A.pem"

// cxClosed is a company bundle whose adding of the key C, vouched for by A, stopped and was closed with the files of its
// set that keep takes. It returns the set of the closed adding.
func cxClosed(t *testing.T, keep func(string) bool) (*companytest.Bundle, string) {
	t.Helper()
	b, _ := crBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	set := b.SetDir(added)
	b.Close(added, keep)
	coClean(t, b)
	return b, set
}

// cxEntry holds the one entry of the CRL of A in the set: the cross-certificate of the closed adding, from its first second.
func cxEntry(t *testing.T, b *companytest.Bundle, set, closed string) {
	t.Helper()
	cross, crl := cqCross(t, b, closed, "C", "A"), cqCRL(t, b, set, "A")
	if len(crl.Entries) != 1 {
		t.Fatalf("the CRL of A is %+v", crl)
	}
	if e := crl.Entries[0]; e.Serial.Cmp(cross.SerialNumber) != 0 || e.Reason != pki.CRLCessationOfOperation || !e.RevokedAt.Equal(cross.NotBefore) {
		t.Errorf("the entry of the CRL of A is %+v, and the certificate starts at %v", e, cross.NotBefore)
	}
}

func TestTheNextCRLRevokesTheCertificateOfAClosedAdding(t *testing.T) {
	for name, keep := range map[string]func(string) bool{
		"the whole set":        coPrefix("trust/", "roots/", "sealed/"),
		"only the certificate": func(p string) bool { return strings.HasSuffix(p, cxCross) },
	} {
		t.Run(name, func(t *testing.T) {
			b, closed := cxClosed(t, keep)
			// B certified nothing, so its renewal makes no CRL, and A has none yet.
			byB := b.Renew("B", companytest.Renewal{After: 130 * cqDay, Reason: "the card of A is away"})
			coClean(t, b)
			if got := ovNames(b, byB); got != "" {
				t.Errorf("the set of B has %s", got)
			}
			byA := b.Renew("A", companytest.Renewal{After: 50 * cqDay})
			coClean(t, b)
			if len(byA.Record.Signatures) != 4 {
				t.Errorf("%d signatures", len(byA.Record.Signatures))
			}
			cxEntry(t, b, b.SetDir(byA), closed)
			// Thirteen months after the adding the certificate has ended.
			last := b.Renew("A", companytest.Renewal{After: 330 * cqDay, Reason: "the card of B is away"})
			coClean(t, b)
			if crl := cqCRL(t, b, b.SetDir(last), "A"); len(crl.Entries) != 0 {
				t.Errorf("the CRL of A is %+v", crl)
			}
		})
	}
}

func TestARevocationAndAnAddingAfterAClosedAddingRevokeItsCertificate(t *testing.T) {
	b, closed := cxClosed(t, coPrefix("trust/"))
	b.RevokeAfter = 130 * cqDay
	c := b.Revoke("B", files.ReasonSuperseded)
	coClean(t, b)
	cxEntry(t, b, b.SetDir(c), closed)

	b, closed = cxClosed(t, coPrefix("trust/"))
	c = b.Add("D", "B", companytest.Addition{After: 130 * cqDay, Reason: "the card of A is away"})
	coClean(t, b)
	cxEntry(t, b, b.SetDir(c), closed)
	if crl := cqCRL(t, b, b.SetDir(c), "B"); len(crl.Entries) != 0 {
		t.Errorf("the CRL of B is %+v", crl)
	}
	// The key that was added later is revoked beside it.
	c = b.Revoke("D", files.ReasonCompromised)
	coClean(t, b)
	cxEntry(t, b, b.SetDir(c), closed)
	if crl := cqCRL(t, b, b.SetDir(c), "B"); len(crl.Entries) != 1 || crl.Entries[0].Reason != pki.CRLKeyCompromise {
		t.Errorf("the CRL of B is %+v", crl)
	}
}

func TestARenewalThatForgetsTheClosedAddingIsFound(t *testing.T) {
	b, _ := cxClosed(t, coPrefix("trust/"))
	c := b.Renew("A", companytest.Renewal{After: 130 * cqDay, Forgets: true})
	crFinding(t, b, c, "a key signs one when it must revoke a certificate")

	// With a CRL from before, the next one is there and does not say the certificate.
	b, _ = crBorn(t)
	b.Add("D", "A", companytest.Addition{})
	b.Close(b.Add("C", "A", companytest.Addition{After: cqDay}), coPrefix("trust/"))
	coClean(t, b)
	c = b.Renew("A", companytest.Renewal{After: 100 * cqDay, Forgets: true})
	crFinding(t, b, c, "does not revoke the cross-certificates")
}

// The vouch of a closed renewal is for a key that stands: no CRL revokes it, until the key itself is revoked.
func TestTheVouchOfAClosedRenewalGoesWithItsKey(t *testing.T) {
	for name, keep := range map[string]func(string) bool{
		"the whole set": coPrefix("trust/"),
		// No root list and no other file says it: the closing record alone names the certificate.
		"only the certificate": func(p string) bool { return strings.HasSuffix(p, cxCross) },
	} {
		t.Run(name, func(t *testing.T) {
			b := ovAdded(t)
			stopped := b.Renew("A", companytest.Renewal{After: 100 * cqDay})
			set := b.SetDir(stopped)
			b.Close(stopped, keep)
			coClean(t, b)
			next := b.Renew("A", companytest.Renewal{After: 120 * cqDay})
			coClean(t, b)
			if crl := cqCRL(t, b, b.SetDir(next), "A"); len(crl.Entries) != 0 {
				t.Errorf("the CRL of A is %+v", crl)
			}
			gone := b.Revoke("C", files.ReasonCompromised)
			coClean(t, b)
			crl, cross := cqCRL(t, b, b.SetDir(gone), "A"), cqCross(t, b, set, "C", "A")
			if len(crl.Entries) != 3 || !slices.ContainsFunc(crl.Entries, func(e pki.CRLEntry) bool {
				return e.Serial.Cmp(cross.SerialNumber) == 0 && e.Reason == pki.CRLKeyCompromise && e.RevokedAt.Equal(crl.ThisUpdate)
			}) {
				t.Errorf("the CRL of A is %+v, and the certificate of the closed renewal is %x", crl, cross.SerialNumber)
			}
		})
	}
}

// A file that the key did not sign, or that is no certificate, was damaged when the attempt was closed: it certifies nothing.
func TestADamagedCertificateOfAClosedAddingIsNotRevoked(t *testing.T) {
	for name, damage := range map[string]func(data []byte) []byte{
		"no certificate":    func([]byte) []byte { return []byte("damaged\n") },
		"another signature": func(data []byte) []byte { return cxFlipLast(t, data) },
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := crBorn(t)
			added := b.Add("C", "A", companytest.Addition{})
			path := b.SetDir(added) + "/" + cxCross
			b.Files[path] = damage(b.Files[path])
			b.Close(added, coPrefix("trust/"))
			coClean(t, b)
			next := b.Renew("A", companytest.Renewal{After: 130 * cqDay})
			coClean(t, b)
			if got := ovNames(b, next); got != "" {
				t.Errorf("the set has %s", got)
			}
		})
	}
}

// cxFlipLast changes the last byte of the certificate, which is in its signature.
func cxFlipLast(t *testing.T, data []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no certificate")
	}
	block.Bytes[len(block.Bytes)-1] ^= 1
	return pem.EncodeToMemory(block)
}

// A client that trusts only A takes the certificate of C until it sees the next CRL of A.
func TestOpenSSLRefusesTheCertificateOfAClosedAdding(t *testing.T) {
	b, closed := cxClosed(t, coPrefix("trust/"))
	next := b.Renew("A", companytest.Renewal{After: 130 * cqDay})
	coClean(t, b)
	after := b.SetDir(next)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	_, root := cqCert(t, b, after, "A")
	args := []string{"verify", "-attime", strconv.FormatInt(cqCRL(t, b, after, "A").ThisUpdate.Add(cqDay).Unix(), 10), "-x509_strict", "-no-CApath", "-no-CAstore",
		"-CAfile", write("root.pem", root)}
	cross := write("cross.pem", b.Files[closed+"/"+cxCross])
	openssl := verifier.Require(t, "openssl")
	if out, err := exec.Command(openssl, append(slices.Clone(args), cross)...).CombinedOutput(); err != nil {
		t.Errorf("without a CRL: %v: %s", err, out)
	}
	args = append(args, "-crl_check", "-CRLfile", write("crl.pem", b.Files[after+"/crl-A.pem"]), cross)
	if out, err := exec.Command(openssl, args...).CombinedOutput(); err == nil || !strings.Contains(string(out), "certificate revoked") {
		t.Errorf("with the next CRL: %v: %s", err, out)
	}
}
