//go:build linux || darwin

package ceremony

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/pki"
)

// ipNew is a renewal of the card label that signs an intermediate from a plain request.
func ipNew(t *testing.T, label string) (*crKit, *requesttest.Request) {
	t.Helper()
	k, r := crNew(t, label, true), requesttest.NewPlain(t, "mesh")
	k.in.Intermediate = &CompanyIntermediateIn{Stem: r.Stem, Request: r.CSR, Serial: new(big.Int).Lsh(big.NewInt(7), 100),
		Plain: &PlainIntermediateIn{FirstSigned: k.in.Time, Limits: pki.PlainLimits{
			DNS: []string{"mesh.example.org"}, URI: []string{"host.example.org"}, IP: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Servers: true,
		}}}
	return k, r
}

// The key of a service is signed for three years at most, counted from its first certificate (record 0024, rule 4).
func TestAPlainKeyIsSignedForThreeYears(t *testing.T) {
	for name, c := range map[string]struct {
		first func(at time.Time) time.Time
		want  string
	}{
		"the first time":       {func(at time.Time) time.Time { return at }, ""},
		"on the last day":      {func(at time.Time) time.Time { return at.AddDate(0, -pki.PlainSpanMonths, 0) }, ""},
		"a second after it":    {func(at time.Time) time.Time { return at.AddDate(0, -pki.PlainSpanMonths, 0).Add(-time.Second) }, "cannot be made"},
		"later than now":       {func(at time.Time) time.Time { return at.Add(time.Second) }, "cannot be made"},
		"no time of the first": {func(time.Time) time.Time { return time.Time{} }, "cannot be made"},
	} {
		k, _ := ipNew(t, "A")
		k.in.Intermediate.Plain.FirstSigned = c.first(k.in.Time)
		made, err := RenewCompany(context.Background(), k.in)
		if c.want == "" {
			if err != nil || len(made.Answer) != 1 {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if made != nil || err == nil || !strings.Contains(err.Error(), c.want) || len(k.done) != 0 {
			t.Errorf("%s: %v, %d signatures", name, err, len(k.done))
		}
	}
}

func TestARootSignsNoPlainRequestThatItMayNot(t *testing.T) {
	for name, c := range map[string]struct {
		change func(k *crKit)
		want   string
	}{
		"no request":             {func(k *crKit) { k.in.Intermediate.Request = nil }, "cannot be read"},
		"no limits":              {func(k *crKit) { k.in.Intermediate.Plain.Limits = pki.PlainLimits{Servers: true} }, "cannot be made"},
		"no purposes":            {func(k *crKit) { k.in.Intermediate.Plain.Limits.Servers = false }, "cannot be made"},
		"the serial of the root": {func(k *crKit) { k.in.Intermediate.Serial = k.in.Serial }, "one serial"},
		"the key of the other root": {func(k *crKit) {
			root := k.birth.keys[CompanyKey{"B", port.PurposeX509Root}].(*ecdsa.PrivateKey)
			k.in.Intermediate.Request = requesttest.PlainOf(t, "mesh", root).CSR
		}, "cannot be made"},
	} {
		k, _ := ipNew(t, "A")
		c.change(k)
		made, err := RenewCompany(context.Background(), k.in)
		if made != nil || err == nil || !strings.Contains(err.Error(), c.want) || len(k.done) != 0 {
			t.Errorf("%s: %v, %d signatures", name, err, len(k.done))
		}
	}
}

// The judge compares each member of the certificate with the plan. The certificates here are signed by the root itself, so nothing but the
// member is wrong.
func TestTheJudgeOfAPlainIntermediate(t *testing.T) {
	k, r := ipNew(t, "A")
	made := k.make(t)
	if len(made.Answer) != 1 || made.Answer[0].Path != "requests/mesh/mesh.cert.pem" {
		t.Fatalf("%d files of the answer", len(made.Answer))
	}
	if err := judgeCompanyRenewal(k.in, made); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cmFile(t, made.Files, "ca-bundle.pem"))
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := k.birth.keys[CompanyKey{"A", port.PurposeX509Root}]
	if key, ok := root.PublicKey.(*ecdsa.PublicKey); !ok || !key.Equal(signer.Public()) {
		t.Fatal("the first certificate of the bundle is not that of the root A")
	}
	_, network, _ := net.ParseCIDR("192.0.2.0/24")
	_, wide, _ := net.ParseCIDR("192.0.0.0/16")
	forge := func(change func(c *x509.Certificate)) []byte {
		c := &x509.Certificate{
			SerialNumber: k.in.Intermediate.Serial, Subject: pkix.Name{CommonName: "Example mesh CA"}, NotBefore: k.in.Time,
			NotAfter: k.in.Time.AddDate(0, pki.IntermediateValidityMonths, 0), BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"mesh.example.org"}, PermittedURIDomains: []string{"host.example.org"},
			PermittedIPRanges: []*net.IPNet{network}, SignatureAlgorithm: x509.ECDSAWithSHA384,
		}
		if csr, err := pki.ParsePlainRequestFile(r.CSR); err == nil {
			c.RawSubject = csr.Subject()
		}
		change(c)
		der, err := x509.CreateCertificate(rand.Reader, c, root, &r.Key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	judge := func(data []byte) error {
		return judgeCompanyRenewal(k.in, &CompanyMade{SetDir: made.SetDir, Files: made.Files, Answer: []CompanyFile{{Path: made.Answer[0].Path, Data: data}}})
	}
	if err := judge(forge(func(*x509.Certificate) {})); err != nil {
		t.Fatalf("a certificate with every member right: %v", err)
	}
	for name, c := range map[string]struct {
		change func(c *x509.Certificate)
		want   string
	}{
		"a serial":          {func(c *x509.Certificate) { c.SerialNumber = big.NewInt(5) }, "the serial"},
		"a start":           {func(c *x509.Certificate) { c.NotBefore = c.NotBefore.Add(-time.Second) }, "the start and the end"},
		"an end":            {func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Second) }, "the start and the end"},
		"a subject":         {func(c *x509.Certificate) { c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "Another"} }, "the subject"},
		"a path length":     {func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }, "the path length"},
		"a key usage":       {func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature }, "the key usage"},
		"a DNS name":        {func(c *x509.Certificate) { c.PermittedDNSDomains = append(c.PermittedDNSDomains, "example.net") }, "the DNS names"},
		"no DNS name":       {func(c *x509.Certificate) { c.PermittedDNSDomains = nil }, "the DNS names"},
		"a URI host":        {func(c *x509.Certificate) { c.PermittedURIDomains = []string{"example.net"} }, "the URI hosts"},
		"a wider range":     {func(c *x509.Certificate) { c.PermittedIPRanges = []*net.IPNet{wide} }, "the IP ranges"},
		"a purpose":         {func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }, "the purposes"},
		"a loose limit":     {func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }, "the critical flag"},
		"a name of its own": {func(c *x509.Certificate) { c.DNSNames = []string{"mesh.example.org"} }, "the number of extensions"},
		"an unknown extension": {func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}}
		}, "the number of extensions"},
	} {
		if err := judge(forge(c.change)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	otherKit, _ := ipNew(t, "A")
	theirs := otherKit.make(t)
	for name, answer := range map[string][]CompanyFile{
		"no answer":              nil,
		"another certificate":    theirs.Answer,
		"no certificate":         {{Path: made.Answer[0].Path, Data: []byte("x")}},
		"two certificates":       {{Path: made.Answer[0].Path, Data: slices.Concat(made.Answer[0].Data, made.Answer[0].Data)}},
		"a result that is extra": {made.Answer[0], {Path: "requests/mesh/mesh.result.json", Data: []byte("{}")}},
		"another path":           {{Path: "requests/mesh/other.cert.pem", Data: made.Answer[0].Data}},
	} {
		if err := judgeCompanyRenewal(k.in, &CompanyMade{SetDir: made.SetDir, Files: made.Files, Answer: answer}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
