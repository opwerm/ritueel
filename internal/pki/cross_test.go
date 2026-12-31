package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/verifier"
)

var crossSerial = new(big.Int).SetBytes(mustHexStatic("2f0d6a11c9b84e5f7a3c02d4e6f8091a2b3c4d5e"))

// twoRoots is the old root A, which vouches, and the added root B.
func twoRoots(t testing.TB) (a, b *testRoot) {
	t.Helper()
	a = buildRoot(t, func(p *pki.RootParams) { p.Label = "A" })
	b = buildRoot(t, func(p *pki.RootParams) {
		p.Label = "B"
		p.Serial = new(big.Int).Add(aSerial, big.NewInt(1))
	})
	return a, b
}

func crossParams(a, b *testRoot) pki.CrossParams {
	return pki.CrossParams{Signer: a.cert, Root: b.cert, CeremonyTime: ceremony, Serial: crossSerial}
}

func buildCross(t testing.TB, key crypto.Signer, p pki.CrossParams) []byte {
	t.Helper()
	tbs, err := pki.CrossTBS(p)
	if err != nil {
		t.Fatalf("CrossTBS: %v", err)
	}
	sig, err := pki.SignCross(nil, key, p, tbs)
	if err != nil {
		t.Fatalf("SignCross: %v", err)
	}
	der, err := pki.AssembleCross(tbs, sig, p.Signer, p.Root)
	if err != nil {
		t.Fatalf("AssembleCross: %v", err)
	}
	return der
}

func TestCrossCertificate(t *testing.T) {
	a, b := twoRoots(t)
	p := crossParams(a, b)
	der := buildCross(t, a.key, p)
	c := mustCert(t, der)
	if !bytes.Equal(c.RawIssuer, a.parsed.RawSubject) || !bytes.Equal(c.RawSubject, b.parsed.RawSubject) {
		t.Errorf("issuer %s, subject %s", c.Issuer, c.Subject)
	}
	if !bytes.Equal(c.RawSubjectPublicKeyInfo, b.parsed.RawSubjectPublicKeyInfo) {
		t.Error("the key is not the key of the added root")
	}
	wantEnd := time.Date(2027, time.December, 15, 12, 0, 0, 0, time.UTC)
	if !c.NotBefore.Equal(ceremony) || !c.NotAfter.Equal(wantEnd) || pki.CrossValidityMonths != 13 {
		t.Errorf("valid %s to %s", c.NotBefore, c.NotAfter)
	}
	if !c.IsCA || c.MaxPathLen != -1 || c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("CA %v, path length %d, usage %b", c.IsCA, c.MaxPathLen, c.KeyUsage)
	}
	if !bytes.Equal(c.SubjectKeyId, b.parsed.SubjectKeyId) || !bytes.Equal(c.AuthorityKeyId, a.parsed.SubjectKeyId) {
		t.Errorf("identifiers %x %x", c.SubjectKeyId, c.AuthorityKeyId)
	}
	// Four extensions and nothing else: no name constraints, no distribution point.
	if got := extensionIDs(c); !slices.Equal(got, []string{"2.5.29.19", "2.5.29.15", "2.5.29.14", "2.5.29.35"}) {
		t.Errorf("extensions %v", got)
	}
	for _, e := range c.Extensions {
		if want := e.Id.String() == "2.5.29.19" || e.Id.String() == "2.5.29.15"; e.Critical != want {
			t.Errorf("%s critical %v", e.Id, e.Critical)
		}
	}

	file := pki.EncodeCross(der)
	for name, read := range map[string]func() (*pki.CrossCertificate, error){
		"ParseCross": func() (*pki.CrossCertificate, error) { return pki.ParseCross(der, a.cert, b.cert) },
		"ReadCross":  func() (*pki.CrossCertificate, error) { return pki.ReadCross(file, a.cert, b.cert) },
	} {
		got, err := read()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got.DER, der) || got.Serial.Cmp(crossSerial) != 0 || !got.NotBefore.Equal(ceremony) || !got.NotAfter.Equal(wantEnd) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	again, err := pki.CrossTBS(p)
	if err != nil || !bytes.Equal(again, c.RawTBSCertificate) {
		t.Errorf("the same parameters give other bytes: %v", err)
	}
	// It is not a certificate that the builder of roots and intermediates puts together.
	_, err = pki.Assemble(c.RawTBSCertificate, c.Signature, &a.key.PublicKey)
	refused(t, err, pki.ErrSignature)
}

// opensslRun runs OpenSSL with files in dir and returns what it says.
func opensslRun(t testing.TB, dir string, args ...string) (string, error) {
	t.Helper()
	bin := verifier.Require(t, "openssl")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writeFile(t testing.TB, dir, name string, data ...[]byte) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), bytes.Join(data, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// opensslDate is the form of a date on the command line of OpenSSL.
const opensslDate = "20060102150405Z"

// OpenSSL, which did not build it, writes the same body from the added root and the key of the old
// one.
func TestOpenSSLWritesTheSameCrossBody(t *testing.T) {
	a, b := twoRoots(t)
	ours := mustCert(t, buildCross(t, a.key, crossParams(a, b)))
	id, err := pki.KeyIdentifier(&b.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, dir, "a.pem", pemOf(a.cert))
	writeFile(t, dir, "b.pem", pemOf(b.cert))
	writeFile(t, dir, "a.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	writeFile(t, dir, "ext", []byte("basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n"+
		"subjectKeyIdentifier="+hex.EncodeToString(id)+"\nauthorityKeyIdentifier=keyid\n"))
	out, err := opensslRun(t, dir, "x509", "-in", "b.pem", "-CA", "a.pem", "-CAkey", "a.key", "-sha384",
		"-set_serial", "0x"+crossSerial.Text(16), "-not_before", ceremony.Format(opensslDate),
		"-not_after", ceremony.AddDate(1, 1, 0).Format(opensslDate),
		"-clrext", "-extfile", "ext", "-out", "cross.pem")
	if err != nil {
		t.Fatalf("openssl x509: %v: %s", err, out)
	}
	file, err := os.ReadFile(filepath.Join(dir, "cross.pem"))
	if err != nil {
		t.Fatal(err)
	}
	theirs := mustCert(t, pemBlock(t, file, "CERTIFICATE"))
	if !bytes.Equal(theirs.RawTBSCertificate, ours.RawTBSCertificate) {
		t.Errorf("body of OpenSSL\n%x\nours\n%x", theirs.RawTBSCertificate, ours.RawTBSCertificate)
	}
}

// An intermediate of the added root has a path to the old root through the cross-certificate, and to
// the added root without it.
func TestCrossBothChains(t *testing.T) {
	a, b := twoRoots(t)
	cross := buildCross(t, a.key, crossParams(a, b))
	csr := ncRequest(t, ncValue([][]byte{ncSub(dns("example.org"))}, nil))
	inter := b.issue(t, csr, nil)
	leafKey := newKey(t)
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(91), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: []string{"www.example.org"},
		NotBefore: ceremony, NotAfter: ceremony.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}, inter.parsed, &leafKey.PublicKey, csr.Key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, dir, "a.pem", pemOf(a.cert))
	writeFile(t, dir, "b.pem", pemOf(b.cert))
	writeFile(t, dir, "with-cross.pem", pemOf(inter.cert), pemOf(cross))
	writeFile(t, dir, "without.pem", pemOf(inter.cert))
	writeFile(t, dir, "leaf.pem", pemOf(leaf))
	verify := func(trusted, untrusted string) (string, error) {
		return opensslRun(t, dir, "verify", "-attime", "1794830400", "-x509_strict", "-check_ss_sig",
			"-no-CApath", "-no-CAstore", "-CAfile", trusted, "-untrusted", untrusted, "-show_chain", "leaf.pem")
	}
	for _, c := range []struct {
		name, trusted, untrusted string
		depth                    int
	}{
		{"through the old root", "a.pem", "with-cross.pem", 4},
		{"through the new root", "b.pem", "without.pem", 3},
	} {
		out, err := verify(c.trusted, c.untrusted)
		if err != nil || strings.Count(out, "depth=") != c.depth {
			t.Errorf("%s: %v: %s", c.name, err, out)
		}
	}
	if out, err := verify("a.pem", "without.pem"); err == nil || !strings.Contains(out, reasonIssuer) {
		t.Errorf("the old root without the cross-certificate: %v: %s", err, out)
	}
	// The standard library agrees on the longer path.
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(a.parsed)
	inters.AddCert(inter.parsed)
	inters.AddCert(mustCert(t, cross))
	chains, err := mustCert(t, leaf).Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: ceremony.Add(time.Hour)})
	if err != nil || len(chains) != 1 || len(chains[0]) != 4 {
		t.Errorf("the standard library: %v, %v", chains, err)
	}
}

func TestCrossRefusals(t *testing.T) {
	a, b := twoRoots(t)
	cross := buildCross(t, a.key, crossParams(a, b))
	inter := a.issue(t, ncRequest(t, ncValue([][]byte{ncSub(dns("example.org"))}, nil)), nil)
	damaged := slices.Clone(b.cert)
	damaged[len(damaged)-1] ^= 1
	sameName := buildRoot(t, func(p *pki.RootParams) { p.Label = "A" })
	real := buildRoot(t, func(p *pki.RootParams) { p.Label = "C"; p.Test = false })
	later := buildRoot(t, func(p *pki.RootParams) { p.Label = "D"; p.CeremonyTime = ceremony.AddDate(4, 0, 0) })
	old := func(label string) *testRoot {
		return buildRoot(t, func(p *pki.RootParams) { p.Label = label; p.CeremonyTime = utc(9996, 6, 1, 0, 0, 0) })
	}
	oldA, oldB := old("A"), old("B")
	// A CA certificate that signs itself and is not one that ritueel builds.
	foreign := otherCert(t, newKey(t), func(c *x509.Certificate) {})

	for _, c := range []struct {
		name, text string
		mod        func(*pki.CrossParams)
	}{
		{"no signing root", "the signing root", func(p *pki.CrossParams) { p.Signer = nil }},
		{"no added root", "the added root", func(p *pki.CrossParams) { p.Root = nil }},
		{"an intermediate vouches", "the signing root", func(p *pki.CrossParams) { p.Signer = inter.cert }},
		{"an intermediate is added", "the added root", func(p *pki.CrossParams) { p.Root = inter.cert }},
		{"a cross-certificate is added", "the added root", func(p *pki.CrossParams) { p.Root = cross }},
		{"a root of another maker", "the signing root", func(p *pki.CrossParams) { p.Signer = foreign }},
		{"a damaged signature", "the added root", func(p *pki.CrossParams) { p.Root = damaged }},
		{"bytes after a root", "the added root", func(p *pki.CrossParams) { p.Root = append(slices.Clone(b.cert), 0) }},
		{"itself", "the same key", func(p *pki.CrossParams) { p.Root = a.cert }},
		{"the name of the signing root", "the same name", func(p *pki.CrossParams) { p.Root = sameName.cert }},
		{"a real root and a test root", "test root", func(p *pki.CrossParams) { p.Root = real.cert }},
		{"a test root and a real root", "test root", func(p *pki.CrossParams) { p.Signer = real.cert }},
		{"no time", "zero time", func(p *pki.CrossParams) { p.CeremonyTime = time.Time{} }},
		{"a fraction of a second", "fraction", func(p *pki.CrossParams) { p.CeremonyTime = ceremony.Add(time.Millisecond) }},
		{"the signing root has ended", "the signing root has expired", func(p *pki.CrossParams) {
			p.Root, p.CeremonyTime = later.cert, ceremony.AddDate(4, 0, 0)
		}},
		{"the added root has ended", "the added root has expired", func(p *pki.CrossParams) {
			p.Signer, p.CeremonyTime = later.cert, ceremony.AddDate(4, 0, 0)
		}},
		{"an end after the year 9999", "9999", func(p *pki.CrossParams) {
			p.Signer, p.Root, p.CeremonyTime = oldA.cert, oldB.cert, utc(9999, 1, 1, 0, 0, 0)
		}},
		{"no serial", "serial", func(p *pki.CrossParams) { p.Serial = nil }},
		{"a short serial", "serial", func(p *pki.CrossParams) { p.Serial = big.NewInt(7) }},
		{"the serial of the signing root", "serial", func(p *pki.CrossParams) { p.Serial = a.parsed.SerialNumber }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := crossParams(a, b)
			c.mod(&p)
			_, err := pki.CrossTBS(p)
			requireCRLError(t, err, pki.ErrParams, c.text)
			// Nothing is signed for it.
			_, err = pki.SignCross(nil, a.key, p, []byte{0x30, 0})
			requireCRLError(t, err, pki.ErrParams, c.text)
		})
	}
}

// A renewal issues the certificate of the signing root again, also after the old one ended, and vouches in the same ceremony. The
// end of the added root still counts.
func TestCrossOfASignerThatIsIssuedAgain(t *testing.T) {
	a, _ := twoRoots(t)
	late := ceremony.AddDate(4, 0, 0)
	b := buildRoot(t, func(p *pki.RootParams) {
		p.Label, p.CeremonyTime = "B", late
		p.Serial = new(big.Int).Add(aSerial, big.NewInt(1))
	})
	p := crossParams(a, b)
	p.CeremonyTime = late
	_, err := pki.CrossTBS(p)
	refusedSaying(t, err, pki.ErrParams, "the certificate of the signing root has expired")
	p.SignerIssuedAgain = true
	if c := mustCert(t, buildCross(t, a.key, p)); !c.NotBefore.Equal(late) {
		t.Errorf("it starts %s", c.NotBefore)
	}
	p.CeremonyTime = late.AddDate(4, 0, 0)
	_, err = pki.CrossTBS(p)
	refused(t, err, pki.ErrParams)
}

func TestCrossSigner(t *testing.T) {
	a, b := twoRoots(t)
	p := crossParams(a, b)
	tbs, err := pki.CrossTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	// The added key does not vouch for itself: it is refused before it is used.
	spy := newOpaque(t)
	spy.key = b.key
	for name, s := range map[string]crypto.Signer{"the added key": spy, "another key": newOpaque(t), "no signer": nil} {
		t.Run(name, func(t *testing.T) {
			_, err := pki.SignCross(nil, s, p, tbs)
			refused(t, err, pki.ErrParams)
		})
	}
	_, err = pki.SignCross(nil, a.key, p, append(slices.Clone(tbs), 0))
	requireCRLError(t, err, pki.ErrParams, "not the body")

	sig, err := pki.SignCross(nil, a.key, p, tbs)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{"no signature": nil, "of the added key": signatureOf(t, b.key, tbs), "of another body": signatureOf(t, a.key, b.tbs)} {
		t.Run(name, func(t *testing.T) {
			_, err := pki.AssembleCross(tbs, bad, a.cert, b.cert)
			refused(t, err, pki.ErrSignature)
		})
	}
	_, err = pki.AssembleCross(a.tbs, sig, a.cert, b.cert)
	refused(t, err, pki.ErrSignature)
}

// Every member that the profile fixes, changed in a certificate that the old key really signed.
func TestCrossReaderRefuses(t *testing.T) {
	a, b := twoRoots(t)
	other := buildRoot(t, func(p *pki.RootParams) { p.Label = "C" })
	good := buildCross(t, a.key, crossParams(a, b))
	made := func(mod func(c, parent *x509.Certificate, key **ecdsa.PublicKey)) []byte {
		t.Helper()
		c := &x509.Certificate{
			SerialNumber: crossSerial, RawSubject: b.parsed.RawSubject, NotBefore: ceremony,
			NotAfter: time.Date(2027, time.December, 15, 12, 0, 0, 0, time.UTC), IsCA: true, BasicConstraintsValid: true,
			MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: b.parsed.SubjectKeyId,
			SignatureAlgorithm: x509.ECDSAWithSHA384,
		}
		parent := *a.parsed
		key := &b.key.PublicKey
		mod(c, &parent, &key)
		der, err := x509.CreateCertificate(rand.Reader, c, &parent, key, a.key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	type change = func(c, parent *x509.Certificate, key **ecdsa.PublicKey)
	for name, mod := range map[string]change{
		"another issuer":             func(_, p *x509.Certificate, _ **ecdsa.PublicKey) { p.RawSubject = other.parsed.RawSubject },
		"another subject":            func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.RawSubject = other.parsed.RawSubject },
		"another key":                func(_, _ *x509.Certificate, k **ecdsa.PublicKey) { *k = &other.key.PublicKey },
		"no authority identifier":    func(_, p *x509.Certificate, _ **ecdsa.PublicKey) { p.SubjectKeyId = nil },
		"another subject identifier": func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.SubjectKeyId = other.parsed.SubjectKeyId },
		"36 months":                  func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.NotAfter = b.parsed.NotAfter },
		"a path length":              func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.MaxPathLen = 1 },
		"not a CA":                   func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.IsCA = false },
		"another key usage":          func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.KeyUsage |= x509.KeyUsageDigitalSignature },
		"name constraints":           func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.PermittedDNSDomains = []string{"example.org"} },
		"a distribution point": func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) {
			c.CRLDistributionPoints = []string{"http://example.org/a.crl"}
		},
		"the serial of the signing root": func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.SerialNumber = a.parsed.SerialNumber },
		"a short serial":                 func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.SerialNumber = big.NewInt(7) },
		"ecdsa-with-SHA256":              func(c, _ *x509.Certificate, _ **ecdsa.PublicKey) { c.SignatureAlgorithm = x509.ECDSAWithSHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := pki.ParseCross(made(mod), a.cert, b.cert)
			refused(t, err, pki.ErrSignature)
		})
	}

	damaged := slices.Clone(good)
	damaged[len(damaged)-1] ^= 1
	for name, der := range map[string][]byte{"nothing": nil, "not a certificate": []byte("x"), "damaged": damaged,
		"bytes after it": append(slices.Clone(good), 0), "too long": make([]byte, pki.MaxRequestSize+1), "a root": b.cert} {
		t.Run(name, func(t *testing.T) {
			_, err := pki.ParseCross(der, a.cert, b.cert)
			refused(t, err, pki.ErrSignature)
		})
	}
	// Read with other roots than its own.
	_, err := pki.ParseCross(good, other.cert, b.cert)
	refused(t, err, pki.ErrSignature)
	_, err = pki.ParseCross(good, a.cert, other.cert)
	refused(t, err, pki.ErrSignature)
	_, err = pki.ParseCross(good, good, b.cert)
	refused(t, err, pki.ErrParams)

	file := pki.EncodeCross(good)
	for name, f := range map[string][]byte{
		"CR LF":          bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n")),
		"text before":    append([]byte("x\n"), file...),
		"two blocks":     append(slices.Clone(file), file...),
		"DER":            good,
		"a huge file":    make([]byte, pki.MaxRequestSize+1),
		"no certificate": nil,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := pki.ReadCross(f, a.cert, b.cert)
			refused(t, err, pki.ErrSignature)
		})
	}
}
