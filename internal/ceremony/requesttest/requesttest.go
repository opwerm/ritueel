// Package requesttest makes requests for an intermediate as a service makes them, for the tests of the ceremonies and of the
// history. It is for tests only: no program imports it.
package requesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/verifier"
)

// Request is a request with a proof of the store software, or a plain one.
type Request struct {
	// Stem is the name of the request, and Key the key of the service.
	Stem string
	Key  *ecdsa.PrivateKey
	// CSR and Proof are the two files. Proof is nil for a plain request.
	CSR, Proof []byte
}

// Plain reports whether the request has no proof.
func (r *Request) Plain() bool { return r.Proof == nil }

// NewPlain makes a plain request of a new key, as a service makes it that states no limits: a subject, the key, and a key usage.
func NewPlain(t testing.TB, stem string) *Request {
	t.Helper()
	return PlainOf(t, stem, NewKey(t))
}

// PlainOf is [NewPlain] with a key that the caller has.
func PlainOf(t testing.TB, stem string, key *ecdsa.PrivateKey) *Request {
	t.Helper()
	usage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x04}, BitLength: 6}) // keyCertSign
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Example " + stem + " CA"}, SignatureAlgorithm: x509.ECDSAWithSHA384,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: usage}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return &Request{Stem: stem, Key: key, CSR: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})}
}

// NewKey makes a key of the kind that an intermediate has.
func NewKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// New makes the request stem of a new key for these DNS names.
func New(t testing.TB, stem string, dns ...string) *Request {
	t.Helper()
	return Of(t, stem, NewKey(t), dns...)
}

// Of is [New] with a key that the caller has.
func Of(t testing.TB, stem string, key *ecdsa.PrivateKey, dns ...string) *Request {
	t.Helper()
	// The standard library writes the extensions of a certificate, and the request asks for the same ones.
	all := []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	sample := certificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sample"}, NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2, 0),
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: dns, ExcludedIPRanges: all,
	}, nil, key, key)
	exts := slices.DeleteFunc(slices.Clone(sample.Extensions), func(e pkix.Extension) bool {
		return e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 14}) // the key identifier is not the service's to ask for
	})
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Example " + stem + " CA"}, SignatureAlgorithm: x509.ECDSAWithSHA384, ExtraExtensions: exts,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return &Request{Stem: stem, Key: key,
		CSR: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
		Proof: fmt.Appendf(nil, `{"handoff":1,"type":"x509-intermediate","request_sha256":"%s","store":"software"}`,
			hex.EncodeToString(sum[:])),
	}
}

func certificate(t testing.TB, tmpl, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Files are the files of the request by their paths in a bundle.
func (r *Request) Files() map[string][]byte {
	base := "requests/" + r.Stem + "/" + r.Stem
	if r.Plain() {
		return map[string][]byte{base + ".csr.pem": r.CSR}
	}
	return map[string][]byte{base + ".csr.pem": r.CSR, base + ".proof.json": r.Proof}
}

// Delegation is the wanted file of the delegation of the request, for these DNS names under the root. That of a plain request
// allows one, for servers and clients.
func (r *Request) Delegation(root string, dns ...string) (path string, data []byte) {
	text := "version: 1\ntype: x509-intermediate\nroot: " + root + "\npermitted_dns_names:\n"
	for _, n := range dns {
		text += "  - " + n + "\n"
	}
	if r.Plain() {
		text += "plain_request: true\ncertificates_for: both\n"
	}
	return "want/delegations/" + r.Stem + ".yaml", []byte(text)
}

// Write puts the request and its delegation into the bundle in dir.
func (r *Request) Write(t testing.TB, dir, root string, dns ...string) {
	t.Helper()
	all := maps.Clone(r.Files())
	path, data := r.Delegation(root, dns...)
	all[path] = data
	for name, data := range all {
		name = filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// OpenSSLTakesLeaf asks OpenSSL whether a certificate for the name, signed by the key of the service, has a path to a root of
// caBundle through the certificate that was issued, at the time at, while the CRL of the root is read too.
func (r *Request) OpenSSLTakesLeaf(t testing.TB, name string, issued, caBundle, crl []byte, at time.Time) error {
	t.Helper()
	bin := verifier.Require(t, "openssl")
	block, _ := pem.Decode(issued)
	if block == nil {
		t.Fatal("the issued certificate is no PEM")
	}
	parent, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certificate(t, &x509.Certificate{SerialNumber: big.NewInt(91), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: []string{name},
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, parent, NewKey(t), r.Key)
	dir := t.TempDir()
	put := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	roots := put("roots.pem", caBundle)
	when := strconv.FormatInt(at.Unix(), 10)
	// The CRL of the root says nothing of a leaf, so it is asked about the intermediate alone.
	for _, args := range [][]string{
		{"-crl_check", "-CRLfile", put("crl.pem", crl), put("issued.pem", issued)},
		{"-untrusted", put("untrusted.pem", issued), put("leaf.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))},
	} {
		cmd := exec.Command(bin, append([]string{"verify", "-attime", when, "-x509_strict", "-no-CApath", "-no-CAstore", "-CAfile", roots}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
	}
	return nil
}
