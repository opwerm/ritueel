//go:build linux || darwin

package history_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/verifier"
)

// The CRL that a root key signs when it revokes another root key: it revokes the cross-certificates that the key made for
// the revoked one, until they have ended (docs/reference/crl.md). The names start with cr, and the helpers with cq.

const cqDay = 24 * time.Hour

// cqCert is the certificate of the label in the set, and its PEM.
func cqCert(t *testing.T, b *companytest.Bundle, set, label string) (*x509.Certificate, []byte) {
	t.Helper()
	list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
	if err != nil {
		t.Fatal(err)
	}
	rest := b.Files[set+"/ca-bundle.pem"]
	for _, r := range list.Roots {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block != nil && r.Label == label {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			return cert, pem.EncodeToMemory(block)
		}
	}
	t.Fatalf("no certificate of %s in %s", label, set)
	return nil, nil
}

// cqCRL is the CRL of the label in the set, read by ritueel's reader.
func cqCRL(t *testing.T, b *companytest.Bundle, set, label string) *pki.CRL {
	t.Helper()
	cert, _ := cqCert(t, b, set, label)
	crl, err := pki.ReadCRL(b.Files[set+"/crl-"+label+".pem"], cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

// cqCross is the cross-certificate of the set.
func cqCross(t *testing.T, b *companytest.Bundle, set, label, by string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(b.Files[set+"/vouches/x509-"+label+"-by-"+by+".pem"])
	if block == nil {
		t.Fatalf("no cross-certificate of %s by %s", label, by)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// cqForge signs another CRL with the key of the label in the place of the one of the ceremony, and names its signature in
// the record: a CRL that its key signed, with entries that the history does not say.
func cqForge(t *testing.T, b *companytest.Bundle, c *companytest.Ceremony, label string, change func(e []pki.CRLEntry) []pki.CRLEntry) {
	t.Helper()
	set := b.SetDir(c)
	cert, _ := cqCert(t, b, set, label)
	was := cqCRL(t, b, set, label)
	entries := slices.Clone(was.Entries)
	for i := range entries {
		entries[i].NotAfter = was.NextUpdate // a CRL that was read does not say it
	}
	p := pki.CRLParams{Root: cert.Raw, RootIssuedAgain: true, Sequence: was.Number, CeremonyTime: was.ThisUpdate, Entries: change(entries)}
	tbs, err := pki.CRLTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pki.SignCRL(nil, b.Signer(label, port.PurposeX509Root), p, tbs)
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.AssembleCRL(tbs, sig, cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	b.Files[set+"/crl-"+label+".pem"] = pki.EncodeCRL(der)
	digest := sha256.Sum256(sig)
	for _, e := range c.Record.Signatures {
		m := e.(map[string]any)
		if by, named := m["key"]; m["kind"] == files.KindCRL && (!named || by == label) {
			m["signature_sha256"] = hex.EncodeToString(digest[:])
		}
	}
}

// cqNoCRL takes the CRL of the label out of the set of the revocation and out of its record, as if the key had not signed it.
func cqNoCRL(b *companytest.Bundle, c *companytest.Ceremony, label string) {
	signed := c.Record.RootListSignatures()
	for i := range signed {
		if signed[i].Label == label {
			signed[i].CRL = ""
		}
	}
	c.Record.Signatures = files.CompanyRevokeSignatures(signed...)
	coDrop(b, c, "/crl-"+label+".pem")
}

func TestTheCRLOfTheOtherKeyRevokesTheCrossCertificate(t *testing.T) {
	for reason, code := range map[string]pki.CRLReason{files.ReasonCompromised: pki.CRLKeyCompromise, files.ReasonSuperseded: pki.CRLSuperseded} {
		t.Run(reason, func(t *testing.T) {
			b, _ := crBorn(t)
			added := b.Add("C", "A", companytest.Addition{})
			cross := cqCross(t, b, b.SetDir(added), "C", "A")
			c := b.Revoke("C", reason)
			coClean(t, b)
			crl := cqCRL(t, b, b.SetDir(c), "A")
			if len(crl.Entries) != 1 || crl.Entries[0].Serial.Cmp(cross.SerialNumber) != 0 || crl.Entries[0].Reason != code || !crl.Entries[0].RevokedAt.Equal(crl.ThisUpdate) || crl.Number != c.Sequence {
				t.Fatalf("the CRL of A is %+v", crl)
			}
			if b.Files[b.SetDir(c)+"/crl-B.pem"] != nil {
				t.Error("B certified nothing and has a CRL")
			}

			// Each renewal repeats the entry until the certificate has ended.
			for _, x := range []struct {
				label   string
				after   time.Duration
				how     companytest.Renewal
				entries int
			}{
				{"A", 150 * cqDay, companytest.Renewal{}, 1},
				{"B", 50 * cqDay, companytest.Renewal{}, 1}, // B signs, so the CRL of A is as it was
				{"A", 50 * cqDay, companytest.Renewal{Request: requesttest.New(t, "mesh", "mesh.example.org"), Names: []string{"mesh.example.org"}}, 1},
				{"B", 200 * cqDay, companytest.Renewal{}, 1},
				{"A", cqDay, companytest.Renewal{}, 0},
			} {
				x.how.After = x.after
				renewal := b.Renew(x.label, x.how)
				coClean(t, b)
				next := cqCRL(t, b, b.SetDir(renewal), "A")
				if len(next.Entries) != x.entries || x.entries == 1 && !next.Entries[0].RevokedAt.Equal(crl.ThisUpdate) || (next.Number == renewal.Sequence) != (x.label == "A") {
					t.Errorf("%s after %v: %+v", x.label, x.after, next)
				}
				if ended := cross.NotAfter.Before(next.ThisUpdate); ended != (x.entries == 0) {
					t.Errorf("%s after %v: the certificate has ended: %v, so the case shows nothing", x.label, x.after, ended)
				}
			}
		})
	}
}

// B vouched for C. When A goes, the vouch stays, and when C goes after it, the CRL of B revokes the certificate once.
func TestAVouchIsCarriedOnThroughARevocation(t *testing.T) {
	b, _ := crBorn(t)
	added := b.Add("C", "B", companytest.Addition{Reason: "the card of A is lost"})
	first := b.Revoke("A", files.ReasonCompromised)
	coClean(t, b)
	if got := b.Vouches(b.SetDir(first)); len(got) != 2 {
		t.Fatalf("%d vouches after the first revocation", len(got))
	}
	if crl := cqCRL(t, b, b.SetDir(first), "B"); len(crl.Entries) != 0 || crl.Number != first.Sequence {
		t.Errorf("the CRL of B is %+v", crl)
	}
	second := b.Revoke("C", files.ReasonSuperseded)
	coClean(t, b)
	crl := cqCRL(t, b, b.SetDir(second), "B")
	if len(crl.Entries) != 1 || crl.Entries[0].Serial.Cmp(cqCross(t, b, b.SetDir(added), "C", "B").SerialNumber) != 0 || len(b.Vouches(b.SetDir(second))) != 0 {
		t.Errorf("the CRL of B is %+v", crl)
	}

	// when B goes instead, C signs, and C certified nothing
	b, _ = crBorn(t)
	b.Add("C", "B", companytest.Addition{Reason: "the card of A is lost"})
	b.Revoke("A", files.ReasonCompromised)
	last := b.Revoke("B", files.ReasonCompromised)
	coClean(t, b)
	if len(last.Record.Signatures) != 1 || b.Files[b.SetDir(last)+"/crl-C.pem"] != nil {
		t.Errorf("C signed %v", last.Record.Signatures)
	}
}

// A vouch that has ended is dropped, as at a renewal, and the CRL has no entry for a certificate that has ended.
func TestAnEndedVouchIsNotCarriedOn(t *testing.T) {
	b, _ := crBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	b.RevokeAfter = 400 * cqDay
	c := b.Revoke("B", files.ReasonSuperseded)
	coClean(t, b)
	if got := b.Vouches(b.SetDir(c)); len(got) != 0 {
		t.Errorf("%d vouches that have ended", len(got))
	}
	set := b.SetDir(c)
	for name, data := range b.Vouches(b.SetDir(added)) {
		b.Files[set+"/"+name] = data
		c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: set + "/" + name})
	}
	slices.SortFunc(c.Record.Artifacts, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	b.Write()
	crFinding(t, b, c, "which the set before it has not or which has ended")

	b, _ = crBorn(t)
	b.Add("C", "A", companytest.Addition{})
	b.RevokeAfter = 400 * cqDay
	c = b.Revoke("C", files.ReasonSuperseded)
	coClean(t, b)
	if crl := cqCRL(t, b, b.SetDir(c), "A"); len(crl.Entries) != 0 || crl.Number != c.Sequence {
		t.Errorf("the CRL of A is %+v", crl)
	}
}

func TestACRLThatDoesNotSayWhatTheHistorySaysIsFound(t *testing.T) {
	const want = "does not revoke the cross-certificates that are still valid for the keys that were revoked or that ended, and no other certificate"
	for name, change := range map[string]func(e []pki.CRLEntry) []pki.CRLEntry{
		"no entry":       func([]pki.CRLEntry) []pki.CRLEntry { return nil },
		"another reason": func(e []pki.CRLEntry) []pki.CRLEntry { e[0].Reason = pki.CRLSuperseded; return e },
		"another time":   func(e []pki.CRLEntry) []pki.CRLEntry { e[0].RevokedAt = e[0].RevokedAt.Add(-cqDay); return e },
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := crBorn(t)
			b.Add("C", "A", companytest.Addition{})
			c := b.Revoke("C", files.ReasonCompromised)
			cqForge(t, b, c, "A", change)
			b.Write()
			crFinding(t, b, c, "the CRL of A "+want)
		})
	}
	t.Run("a renewal that loses the entry", func(t *testing.T) {
		b, _ := crBorn(t)
		b.Add("C", "A", companytest.Addition{})
		b.Revoke("C", files.ReasonCompromised)
		c := b.Renew("A", companytest.Renewal{After: 150 * cqDay})
		coClean(t, b)
		journal := c.Path(files.SignaturesFile)
		before := c.Record.Signatures[2].(map[string]any)["signature_sha256"].(string)
		cqForge(t, b, c, "A", func([]pki.CRLEntry) []pki.CRLEntry { return nil })
		after := c.Record.Signatures[2].(map[string]any)["signature_sha256"].(string)
		b.Files[journal] = bytes.ReplaceAll(b.Files[journal], []byte(before), []byte(after))
		b.Write()
		crFinding(t, b, c, "the CRL of its root "+want)
	})
	t.Run("one key that stays signs no CRL", func(t *testing.T) {
		b, _ := crBorn(t)
		b.Add("C", "B", companytest.Addition{Reason: "the card of A is lost"})
		b.Revoke("A", files.ReasonCompromised)
		c := b.Revoke("C", files.ReasonCompromised)
		cqNoCRL(b, c, "B")
		b.Write()
		crFinding(t, b, c, "the key B has a CRL, or must revoke a certificate, and did not sign its next CRL")
	})
}

// A renewal carries the vouches on after a revocation too, and one that loses them is a finding.
func TestARenewalAfterARevocationDoesNotLoseTheVouches(t *testing.T) {
	b, _ := crBorn(t)
	b.Add("C", "A", companytest.Addition{})
	b.Revoke("B", files.ReasonSuperseded)
	c := b.Renew("A", companytest.Renewal{After: 100 * cqDay})
	coClean(t, b)
	if got := b.Vouches(b.SetDir(c)); len(got) != 2 {
		t.Errorf("%d vouches after the renewal", len(got))
	}
	coDrop(b, c, "/vouches/x509-C-by-A.pem")
	b.Write()
	crFinding(t, b, c, "is carried on until it ends or is made again")
}

// OpenSSL takes the certificate of C through the cross-certificate of A with the CRL before the revocation, and refuses it
// with the one that the revocation signed.
func TestOpenSSLRefusesTheRevokedCrossCertificate(t *testing.T) {
	b, _ := crBorn(t)
	added := b.Add("C", "A", companytest.Addition{})
	revoke := b.Revoke("C", files.ReasonCompromised)
	coClean(t, b)
	before, after := b.SetDir(added), b.SetDir(revoke)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	_, root := cqCert(t, b, before, "A")
	rootFile := write("root.pem", root)
	crossFile := write("cross.pem", b.Files[before+"/vouches/x509-C-by-A.pem"])
	at := strconv.FormatInt(cqCRL(t, b, after, "A").ThisUpdate.Add(cqDay).Unix(), 10)
	verify := func(crl string) (string, error) {
		file := write("crl.pem", b.Files[crl+"/crl-A.pem"])
		out, err := exec.Command(verifier.Require(t, "openssl"), "verify", "-attime", at, "-x509_strict", "-no-CApath", "-no-CAstore",
			"-CAfile", rootFile, "-crl_check", "-CRLfile", file, crossFile).CombinedOutput()
		return string(out), err
	}
	if out, err := verify(before); err != nil {
		t.Errorf("with the CRL before: %v: %s", err, out)
	}
	if out, err := verify(after); err == nil || !strings.Contains(out, "certificate revoked") {
		t.Errorf("with the new CRL: %v: %s", err, out)
	}
}
