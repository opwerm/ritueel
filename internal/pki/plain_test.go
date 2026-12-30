package pki_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/testrepo"
	"ritueel.id/ritueel/internal/verifier"
)

// Plain requests (record 0024): the limits of the person decide the certificate, never what the request asks for.

// serversOf are limits for servers with the DNS names given.
func serversOf(names ...string) pki.PlainLimits { return pki.PlainLimits{DNS: names, Servers: true} }

// noAttributes is a request with an empty list of attributes, as a program without any wish writes it.
func noAttributes(t testing.TB) *testCSR {
	t.Helper()
	csr := makeCSR(t, csrOptions{})
	csr.Attributes = [][]byte{}
	return csr
}

func ext(id asn1.ObjectIdentifier, critical bool, value ...[]byte) pkix.Extension {
	return pkix.Extension{Id: id, Critical: critical, Value: slices.Concat(value...)}
}

var (
	caMark    = ext(oidBasicConstraints, true, []byte{0x30, 0x03, 0x01, 0x01, 0xff})
	caLength3 = ext(oidBasicConstraints, true, []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x03})
	notCA     = ext(oidBasicConstraints, true, []byte{0x30, 0x00})
	ownNames  = ext(oidSAN, false, tlv(0x30, dns("ca.example.org"), tlv(0x87, []byte{192, 0, 2, 7})))
)

// plainCase is a plain request with the limits of the person and what must come of it. The table is what the files of
// testdata/hand-off/plain were made from.
type plainCase struct {
	id     string
	csr    func(t testing.TB, rootSubject []byte) *testCSR
	limits pki.PlainLimits
	first  time.Time // of the first certificate for the key; the ceremony when zero
	check  pki.Check // CheckNone when a certificate is issued
	words  string    // in the text of the refusal
}

func plainCases() []plainCase {
	asking := func(exts ...pkix.Extension) func(testing.TB, []byte) *testCSR {
		return func(t testing.TB, _ []byte) *testCSR { return withExactExtensions(t, exts...) }
	}
	none := func(t testing.TB, _ []byte) *testCSR { return noAttributes(t) }
	limited := asking(caMark, ext(oidNameConstraints, true, ncValue([][]byte{ncSub(dns("example.org")), ncSub(dns("example.com"))}, nil)),
		extExtKeyUsage(true, oidClientAuth, oidServerAuth))
	both := pki.PlainLimits{DNS: []string{"example.com", "example.org"}, Servers: true, Clients: true}
	onlyClients := pki.PlainLimits{DNS: both.DNS, Clients: true}
	ranged := serversOf("example.org")
	ranged.IP = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	every := both
	every.URI, every.IP = []string{"host.example.org", ".example.com"}, ranged.IP
	org := serversOf("example.org")
	with := func(edit func(*testCSR, []byte)) func(testing.TB, []byte) *testCSR {
		return func(t testing.TB, rootSubject []byte) *testCSR {
			csr := withExactExtensions(t, caMark)
			edit(csr, rootSubject)
			return csr
		}
	}
	return []plainCase{
		{id: "no-attributes", csr: none, limits: org},
		{id: "no-attributes-ranges", csr: none, limits: ranged},
		{id: "no-attributes-every-limit", csr: none, limits: every},
		{id: "no-attributes-last-day", csr: none, limits: org, first: utc(2023, 11, 15, 12, 0, 0)},
		{id: "ca-mark", csr: asking(caMark), limits: org},
		{id: "ca-mark-and-names", csr: asking(caMark, ownNames), limits: org},
		{id: "key-usage-and-ca-mark", csr: asking(extKeyUsage(kuDigitalSignature, 2, kuKeyCertSign), caMark, ownNames), limits: org},
		{id: "path-length-3", csr: asking(caLength3), limits: org},
		{id: "unknown-extension", csr: asking(caMark, ext(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}, true, []byte("any bytes\x00\xff"))), limits: org},
		{id: "same-limits", csr: limited, limits: both},

		{id: "same-limits-other-names", csr: limited, limits: pki.PlainLimits{DNS: []string{"example.org", "example.net"}, Servers: true, Clients: true}, check: pki.CheckPolicy, words: "other name constraints"},
		{id: "same-limits-fewer-names", csr: limited, limits: pki.PlainLimits{DNS: []string{"example.org"}, Servers: true, Clients: true}, check: pki.CheckPolicy, words: "other name constraints"},
		{id: "same-limits-other-purposes", csr: limited, limits: onlyClients, check: pki.CheckPolicy, words: "other key purposes"},
		{id: "no-attributes-key-too-old", csr: none, limits: org, first: utc(2023, 11, 15, 11, 59, 59), check: pki.CheckPolicy, words: "more than 36 months old"},
		{id: "any-purpose", csr: asking(caMark, extExtKeyUsage(false, oidAnyExtendedKeyUsage)), limits: org, check: pki.CheckPolicy, words: "other key purposes"},
		{id: "not-a-ca", csr: asking(notCA), limits: org, check: pki.CheckPolicy, words: "do not have cA TRUE"},
		{id: "no-certificate-sign", csr: asking(extKeyUsage(kuDigitalSignature, kuCRLSign), caMark), limits: org, check: pki.CheckPolicy, words: "does not have keyCertSign"},
		{id: "extension-twice", csr: asking(caMark, caMark), limits: org, check: pki.CheckPolicy, words: "2.5.29.19 twice"},
		{id: "challenge-password", csr: with(func(c *testCSR, _ []byte) {
			c.Attributes = [][]byte{tlv(0x30, mustOIDOf(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}), tlv(0x31, str(tUTF8, "not-a-secret"))), extensionRequestAttribute(extensionsValue(c.Extensions))}
		}), limits: org, check: pki.CheckMalformed, words: "challenge password"},
		{id: "p256-key", csr: func(t testing.TB, _ []byte) *testCSR {
			return makeCSR(t, csrOptions{key: p256Key(t), exts: []pkix.Extension{caMark}})
		}, limits: org, check: pki.CheckAlgorithm, words: "not ECDSA on P-384"},
		{id: "sha256-signature", csr: with(func(c *testCSR, _ []byte) {
			c.Digest, c.Algorithm = crypto.SHA256, []byte{0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
		}), limits: org, check: pki.CheckPossession, words: "not signed with ecdsa-with-SHA384"},
		{id: "bad-signature", csr: with(func(c *testCSR, _ []byte) { c.Digest = crypto.SHA512 }), limits: org, check: pki.CheckPossession, words: "does not verify with its own key"},
		{id: "empty-subject", csr: with(func(c *testCSR, _ []byte) { c.RawSubject = []byte{0x30, 0x00} }), limits: org, check: pki.CheckMalformed, words: "is empty"},
		{id: "name-of-a-root", csr: with(func(c *testCSR, root []byte) { c.RawSubject = root }), limits: org, check: pki.CheckPolicy, words: "is the name of the issuer"},
	}
}

func (r *testRoot) plainParams(csr *testCSR, l pki.PlainLimits) pki.PlainParams {
	return pki.PlainParams{IntermediateParams: r.interParams(csr), Limits: l, FirstSigned: ceremony}
}

// issuePlain builds, signs and assembles the certificate of a plain request.
func (r *testRoot) issuePlain(t testing.TB, p pki.PlainParams) ([]byte, *x509.Certificate) {
	t.Helper()
	tbs, err := pki.PlainTBS(p)
	if err != nil {
		t.Fatalf("PlainTBS: %v", err)
	}
	signer := &opaqueSigner{key: r.key}
	sig, err := pki.SignPlain(nil, signer, p, tbs)
	if err != nil {
		t.Fatalf("SignPlain: %v", err)
	}
	if signer.calls != 1 {
		t.Errorf("the signer was used %d times, want once", signer.calls)
	}
	cert, err := pki.AssemblePlain(p, tbs, sig)
	if err != nil {
		t.Fatalf("AssemblePlain: %v", err)
	}
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	return cert, parsed
}

// plainRefused holds a refusal to its kind, its check and its words, for the builder, the signing and the check of a finished
// certificate, and checks that no key was used.
func plainRefused(t testing.TB, root *testRoot, p pki.PlainParams, kind error, check pki.Check, words string) {
	t.Helper()
	tbs, err := pki.PlainTBS(p)
	refused(t, err, kind)
	if tbs != nil {
		t.Error("a body came with the refusal")
	}
	if !strings.Contains(err.Error(), words) {
		t.Errorf("the text does not say %q: %v", words, err)
	}
	if got := pki.CheckOf(err); got != check {
		t.Errorf("the check is %q, want %q", got, check)
	}
	signer := &opaqueSigner{key: root.key}
	sig, serr := pki.SignPlain(nil, signer, p, []byte{0x30, 0x00})
	if sig != nil || serr == nil || serr.Error() != err.Error() {
		t.Errorf("SignPlain says %v, PlainTBS %v", serr, err)
	}
	if signer.calls != 0 {
		t.Error("the key was used for a request that is refused")
	}
	if cerr := pki.CheckPlainCertificate(root.cert, p); cerr == nil || cerr.Error() != err.Error() {
		t.Errorf("CheckPlainCertificate says %v, PlainTBS %v", cerr, err)
	}
}

// onlyTheLimits reads the certificate with the standard library and holds each member to the limits, written here a second time.
func onlyTheLimits(t testing.TB, root *testRoot, csr *testCSR, l pki.PlainLimits, c *x509.Certificate) {
	t.Helper()
	var ranges, wantRanges, excluded []string
	for _, r := range c.PermittedIPRanges {
		ranges = append(ranges, r.String())
	}
	for _, r := range l.IP {
		wantRanges = append(wantRanges, r.String())
	}
	for _, r := range c.ExcludedIPRanges {
		excluded = append(excluded, r.String())
	}
	wantExcluded := []string{"0.0.0.0/0", "::/0"}
	if len(l.IP) > 0 {
		wantExcluded = nil
	}
	var purposes []x509.ExtKeyUsage
	if l.Servers {
		purposes = append(purposes, x509.ExtKeyUsageServerAuth)
	}
	if l.Clients {
		purposes = append(purposes, x509.ExtKeyUsageClientAuth)
	}
	for what, ok := range map[string]bool{
		"subject":         bytes.Equal(c.RawSubject, csr.RawSubject),
		"key":             bytes.Equal(c.RawSubjectPublicKeyInfo, csr.SPKI()),
		"issuer":          bytes.Equal(c.RawIssuer, root.parsed.RawSubject),
		"validity":        c.NotBefore.Equal(ceremony) && c.NotAfter.Equal(utc(2027, 12, 15, 12, 0, 0)),
		"CA":              c.IsCA && c.MaxPathLen == 0 && c.MaxPathLenZero,
		"key usage":       c.KeyUsage == x509.KeyUsageCertSign|x509.KeyUsageCRLSign,
		"DNS names":       slices.Equal(c.PermittedDNSDomains, l.DNS) && c.PermittedDNSDomainsCritical && len(c.ExcludedDNSDomains) == 0,
		"URI hosts":       slices.Equal(c.PermittedURIDomains, l.URI) && len(c.ExcludedURIDomains) == 0,
		"ranges":          slices.Equal(ranges, wantRanges),
		"excluded ranges": slices.Equal(excluded, wantExcluded),
		"purposes":        slices.Equal(c.ExtKeyUsage, purposes) && len(c.UnknownExtKeyUsage) == 0,
		"no names":        len(c.DNSNames)+len(c.IPAddresses)+len(c.URIs)+len(c.EmailAddresses) == 0,
	} {
		if !ok {
			t.Errorf("the %s of the certificate is not what the limits say", what)
		}
	}
	want := []string{"2.5.29.19", "2.5.29.15", "2.5.29.30", "2.5.29.37", "2.5.29.14", "2.5.29.35"}
	if got := extensionIDs(c); !slices.Equal(got, want) {
		t.Errorf("the extensions are %v, want %v", got, want)
	}
}

func TestPlainRequestsAndTheLimitsOfThePerson(t *testing.T) {
	root := buildRoot(t, nil)
	for _, c := range plainCases() {
		t.Run(c.id, func(t *testing.T) {
			csr := c.csr(t, root.parsed.RawSubject)
			p := root.plainParams(csr, c.limits)
			if !c.first.IsZero() {
				p.FirstSigned = c.first
			}
			if c.check != pki.CheckNone {
				plainRefused(t, root, p, pki.ErrRequest, c.check, c.words)
				return
			}
			cert, parsed := root.issuePlain(t, p)
			onlyTheLimits(t, root, csr, c.limits, parsed)
			if err := parsed.CheckSignatureFrom(root.parsed); err != nil {
				t.Error(err)
			}
			if err := verifier.OpenSSLVerify(t, root.cert, cert, ceremony.Add(24*time.Hour)); err != nil {
				t.Errorf("OpenSSL: %v", err)
			}
		})
	}
}

// TestPrintThePlainVectors prints the requests of the table as the files of testdata/hand-off/plain when
// RITUEEL_PRINT_PLAIN_VECTORS is set. It is the record of how those files were made: every key is made here and thrown away.
// Without the variable it only makes them.
func TestPrintThePlainVectors(t *testing.T) {
	block, _ := pem.Decode(testrepo.Read(t, "testdata", "hand-off", "v1", "pki", "test-root-a.pem"))
	rootA, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range plainCases() {
		if strings.HasPrefix(c.id, "no-attributes-") || strings.HasPrefix(c.id, "same-limits-") {
			continue // the same file under other limits
		}
		file := armorOf(c.csr(t, rootA.RawSubject).DER())
		if os.Getenv("RITUEEL_PRINT_PLAIN_VECTORS") != "" {
			t.Logf("%s.csr.pem\n%s", c.id, file)
		}
	}
}

func TestPlainRequestIsReadFromPEMAndDER(t *testing.T) {
	csr := withExactExtensions(t, caMark, ownNames)
	der := csr.DER()
	for name, file := range map[string][]byte{"DER": der, "PEM": armorOf(der), "PEM with CRLF": []byte(wrapFile(der, 64, "\r\n", "\r\n"))} {
		r, err := pki.ParsePlainRequestFile(file)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(r.DER(), der) || !bytes.Equal(r.Subject(), csr.RawSubject) || !r.PublicKey().Equal(&csr.Key.PublicKey) {
			t.Errorf("%s: what was read is not the request", name)
		}
		if n := r.SubjectName(); len(n) != 2 || n[1][0].Value != "acme example ca" {
			t.Errorf("%s: the subject reads %v", name, n)
		}
	}
	for name, c := range map[string]struct {
		file  []byte
		words string
	}{
		"an empty file":             {nil, "does not start with a PEM block"},
		"text before the block":     {append([]byte("note\n"), armorOf(der)...), "does not start with a PEM block"},
		"two blocks":                {append(armorOf(der), armorOf(der)...), "after its PEM block"},
		"DER with a byte after it":  {append(slices.Clone(der), 0), "nothing after it"},
		"DER that ends early":       {der[:len(der)-1], "not one DER sequence"},
		"DER over the limit":        {append([]byte{0x30}, make([]byte, pki.MaxRequestSize)...), "longer than 262144 octets"},
		"a PEM file over the limit": {bytes.Repeat([]byte("-"), pki.MaxRequestSize+1), "longer than 262144 octets"},
		"a certificate":             {pemOf(der), "does not have the label CERTIFICATE REQUEST"},
	} {
		r, err := pki.ParsePlainRequestFile(c.file)
		refused(t, err, pki.ErrRequest)
		if r != nil || pki.CheckOf(err) != pki.CheckMalformed || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The strict reading of a request with a proof does not change: it never takes a request that asks for nothing.
	_, err := pki.ParseRequest(noAttributes(t).DER())
	refusedSaying(t, err, pki.ErrRequest, "has no attribute")
	var none *pki.PlainRequest
	if none.DER() != nil || none.Subject() != nil || none.SubjectName() != nil || none.PublicKey() != nil || none.Asks() != nil {
		t.Error("a request that was not read says something")
	}
	refused(t, none.CheckLimits(serversOf("example.org")), pki.ErrParams)
}

// What a request asks for is shown in full, in printable ASCII, and what is returned is a copy.
func TestWhatAPlainRequestAsksForIsShown(t *testing.T) {
	unknown := ext(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}, true, []byte{0xde, 0xad})
	constraints := ext(oidNameConstraints, true, ncValue([][]byte{ncSub(dns("example.org")), ncSub(tlv(0x86, []byte(".example.org")))}, [][]byte{ipSub(8), ipSub(32)}))
	ranged := ext(oidNameConstraints, false, ncValue([][]byte{ncSub(dns("example.org")), ncSub(tlv(0x87, []byte{192, 0, 2, 0, 255, 255, 255, 0}))}, nil))
	names := ext(oidSAN, true, tlv(0x30, dns("*.example.org"), dns("a\x1b[2J b"), tlv(0x81, []byte("ca@example.org")), tlv(0x86, []byte("spiffe://example.org/ca")),
		tlv(0x87, net.IPv4(192, 0, 2, 7).To4()), tlv(0x87, net.ParseIP("2001:db8::7")), tlv(0xa4, goodSubject()), tlv(0x88, []byte{0x2a, 0x03})))
	for _, c := range []struct {
		name string
		ext  pkix.Extension
		want []string
	}{
		{"the CA mark", caMark, []string{"ca"}},
		{"a path length", caLength3, []string{"ca", "path-length=3"}},
		{"a key usage", extKeyUsage(0, 1, 2, 3, 4, 5, 6, 7, 8), []string{"digital-signature", "content-commitment", "key-encipherment", "data-encipherment", "key-agreement", "certificate-sign", "crl-sign", "encipher-only", "decipher-only"}},
		{"purposes", extExtKeyUsage(true, oidClientAuth, oidServerAuth, oidCodeSigning), []string{"client-auth", "server-auth", "1.3.6.1.5.5.7.3.3"}},
		{"names", names, []string{"dns:*.example.org", `dns:a\u001b[2J\x20b`, "email:ca@example.org", "uri:spiffe://example.org/ca", "ip:192.0.2.7", "ip:2001:db8::7", "other-name-form:4", "other-name-form:8"}},
		{"name constraints", constraints, []string{"permits-dns:example.org", "permits-uri:.example.org", "excludes-every-ip"}},
		{"name constraints with a range", ranged, []string{"permits-dns:example.org", "permits-ip:192.0.2.0/24"}},
		{"an extension that is not known", unknown, nil},
	} {
		r, err := pki.ParsePlainRequest(withExactExtensions(t, c.ext).DER())
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		asks := r.Asks()
		if len(asks) != 1 || !asks[0].ID.Equal(c.ext.Id) || asks[0].Critical != c.ext.Critical || !bytes.Equal(asks[0].Value, c.ext.Value) || !slices.Equal(asks[0].Texts, c.want) {
			t.Errorf("%s: %+v, want %v", c.name, asks, c.want)
			continue
		}
		for _, s := range asks[0].Texts {
			if !printable(s) {
				t.Errorf("%s: %q is not printable ASCII", c.name, s)
			}
		}
		clear(asks[0].Value)
		clear(asks[0].Texts)
		asks[0].ID[0] = 9
		if again := r.Asks(); !again[0].ID.Equal(c.ext.Id) || !bytes.Equal(again[0].Value, c.ext.Value) || !slices.Equal(again[0].Texts, c.want) {
			t.Errorf("%s: a caller changed the request", c.name)
		}
	}
	r, err := pki.ParsePlainRequest(noAttributes(t).DER())
	if err != nil || len(r.Asks()) != 0 {
		t.Errorf("a request that asks for nothing: %v, %v", r.Asks(), err)
	}
}

func TestPlainRequestsThatCannotBeShownAreRefused(t *testing.T) {
	root := buildRoot(t, nil)
	many := make([]pkix.Extension, 33)
	for i := range many {
		many[i] = ext(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, i}, false, []byte{0x05, 0x00})
	}
	var names [][]byte
	for range 101 {
		names = append(names, dns("a.example.org"))
	}
	bc := func(v ...byte) pkix.Extension { return ext(oidBasicConstraints, true, v) }
	const noBC, noKU, noEKU, noSAN = "the basic constraints of the request cannot be read", "the key usage of the request cannot be read", "the extended key usage of the request cannot be read", "the alternative names of the request cannot be read"
	const notForCA = "do not have cA TRUE"
	for _, c := range []struct {
		name  string
		exts  []pkix.Extension
		words string
	}{
		{"33 extensions", many, "more than 32 extensions"},
		{"16 KiB and one octet", []pkix.Extension{caMark, ext(many[0].Id, false, make([]byte, 16*1024))}, "more than 16384 octets"},
		{"101 names", []pkix.Extension{ext(oidSAN, false, tlv(0x30, names...))}, "more than 100 alternative names"},
		{"basic constraints that are no sequence", []pkix.Extension{bc(0x05, 0x00)}, noBC},
		{"basic constraints with a stray octet", []pkix.Extension{bc(0x30, 0x04, 0x01, 0x01, 0xff, 0x00)}, noBC},
		{"basic constraints with three members", []pkix.Extension{bc(0x30, 0x09, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00)}, noBC},
		{"a path length below zero", []pkix.Extension{bc(0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0xff)}, noBC},
		{"a path length that is no number", []pkix.Extension{bc(0x30, 0x06, 0x01, 0x01, 0xff, 0x04, 0x01, 0x00)}, noBC},
		{"octets after the basic constraints", []pkix.Extension{bc(0x30, 0x03, 0x01, 0x01, 0xff, 0x00)}, noBC},
		{"cA FALSE written out", []pkix.Extension{bc(0x30, 0x03, 0x01, 0x01, 0x00)}, notForCA},
		{"cA with an odd true", []pkix.Extension{bc(0x30, 0x03, 0x01, 0x01, 0x01)}, notForCA},
		{"a path length and no cA", []pkix.Extension{bc(0x30, 0x03, 0x02, 0x01, 0x00)}, notForCA},
		{"a key usage that is no bit string", []pkix.Extension{ext(oidKeyUsage, true, []byte{0x05, 0x00})}, noKU},
		{"a key usage with octets after it", []pkix.Extension{ext(oidKeyUsage, true, bitString(kuKeyCertSign), []byte{0})}, noKU},
		{"a tenth bit", []pkix.Extension{extKeyUsage(kuKeyCertSign, 9)}, "a bit that RFC 5280"},
		{"an empty key usage", []pkix.Extension{ext(oidKeyUsage, true, []byte{0x03, 0x01, 0x00})}, "does not have keyCertSign"},
		{"no purpose", []pkix.Extension{ext(oidExtKeyUsage, false, []byte{0x30, 0x00})}, noEKU},
		{"purposes that are no list", []pkix.Extension{ext(oidExtKeyUsage, false, []byte{0x05, 0x00})}, noEKU},
		{"purposes with octets after them", []pkix.Extension{ext(oidExtKeyUsage, false, extExtKeyUsage(false, oidServerAuth).Value, []byte{0})}, noEKU},
		{"a purpose twice", []pkix.Extension{extExtKeyUsage(false, oidServerAuth, oidServerAuth)}, "other key purposes"},
		{"no name", []pkix.Extension{ext(oidSAN, false, []byte{0x30, 0x00})}, noSAN},
		{"names that are no list", []pkix.Extension{ext(oidSAN, false, []byte{0x05, 0x00})}, noSAN},
		{"a name that is no name", []pkix.Extension{ext(oidSAN, false, tlv(0x30, str(tIA5, "a.example.org")))}, noSAN},
		{"an address of five octets", []pkix.Extension{ext(oidSAN, false, tlv(0x30, tlv(0x87, make([]byte, 5))))}, noSAN},
		{"name constraints with no permitted name", []pkix.Extension{ext(oidNameConstraints, true, ncValue(nil, [][]byte{ipSub(8), ipSub(32)}))}, "no permitted subtree"},
		{"name constraints with an e-mail name", []pkix.Extension{ext(oidNameConstraints, true, ncValue([][]byte{ncSub(dns("example.org")), ncSub(tlv(0x81, []byte("example.org")))}, nil))}, "no other name form"},
	} {
		t.Run(c.name, func(t *testing.T) {
			plainRefused(t, root, root.plainParams(withExactExtensions(t, c.exts...), serversOf("example.org")), pki.ErrRequest, pki.CheckPolicy, c.words)
		})
	}
	// Exactly at the limits it passes.
	edge := append(slices.Clone(many[:30]), ext(oidSAN, false, tlv(0x30, names[:100]...)), caMark)
	if _, err := pki.PlainTBS(root.plainParams(withExactExtensions(t, edge...), serversOf("example.org"))); err != nil {
		t.Errorf("32 extensions and 100 names: %v", err)
	}
	full := ext(many[0].Id, false, make([]byte, 16*1024-len(caMark.Value)))
	if _, err := pki.PlainTBS(root.plainParams(withExactExtensions(t, caMark, full), serversOf("example.org"))); err != nil {
		t.Errorf("16 KiB of extensions: %v", err)
	}
}

// Another attribute than the extension request is refused, and a challenge password in words that do not hold it.
func TestPlainRequestWithOtherAttributes(t *testing.T) {
	const secret = "hunter-two"
	password := tlv(0x30, mustOIDOf(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}), tlv(0x31, str(tUTF8, secret)))
	other := tlv(0x30, mustOIDOf(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 2}), tlv(0x31, str(tUTF8, "x")))
	exts := extensionRequestAttribute(extensionsValue([]pkix.Extension{caMark}))
	for _, c := range []struct {
		name  string
		attrs [][]byte
		words string
	}{
		{"a password alone", [][]byte{password}, "challenge password"},
		{"a password after the extensions", [][]byte{exts, password}, "challenge password"},
		{"a password with no value", [][]byte{tlv(0x30, mustOIDOf(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}))}, "challenge password"},
		{"another attribute alone", [][]byte{other}, "not the extension request"},
		{"another attribute after the extensions", [][]byte{exts, other}, "more than one attribute"},
		{"the extensions twice", [][]byte{exts, exts}, "more than one attribute"},
		{"octets that are no attribute", [][]byte{{0x00}}, "no attribute"},
	} {
		csr := makeCSR(t, csrOptions{})
		csr.Attributes = c.attrs
		_, err := pki.ParsePlainRequest(csr.DER())
		refusedSaying(t, err, pki.ErrRequest, c.words)
		if strings.Contains(err.Error(), secret) || pki.CheckOf(err) != pki.CheckMalformed {
			t.Errorf("%s: %v (%v)", c.name, err, pki.CheckOf(err))
		}
	}
	// The rules for the subject are the contract's.
	csr := noAttributes(t)
	csr.RawSubject = cnName(tUTF8, "acme  ca")
	_, err := pki.ParsePlainRequest(csr.DER())
	refusedSaying(t, err, pki.ErrRequest, "two spaces in a row")
	csr.RawSubject = cnName(tIA5, "acme ca")
	_, err = pki.ParsePlainRequest(csr.DER())
	refusedSaying(t, err, pki.ErrRequest, "not a PrintableString or a UTF8String")
}

// The name and the key of each root of the bundle are refused, not only those of the issuer.
func TestPlainRequestForARootOfTheBundle(t *testing.T) {
	root := buildRoot(t, nil)
	other := buildRoot(t, func(p *pki.RootParams) { p.Name = "Second Test"; p.Label = "B" })
	for _, c := range []struct {
		name  string
		edit  func(*testCSR)
		words string
	}{
		{"the key of the issuer", func(c *testCSR) { c.Key = root.key }, "is the key of the issuer"},
		{"the key of another root", func(c *testCSR) { c.Key = other.key }, "is the key of a root of the bundle"},
		{"the name of the issuer", func(c *testCSR) { c.RawSubject = root.parsed.RawSubject }, "is the name of the issuer"},
		{"the name of another root", func(c *testCSR) { c.RawSubject = other.parsed.RawSubject }, "is the name of a root of the bundle"},
	} {
		t.Run(c.name, func(t *testing.T) {
			csr := noAttributes(t)
			c.edit(csr)
			p := root.plainParams(csr, serversOf("example.org"))
			p.Roots = append(p.Roots, other.ref())
			plainRefused(t, root, p, pki.ErrRequest, pki.CheckPolicy, c.words)
		})
	}
}

func TestPlainParametersThatAreNotComplete(t *testing.T) {
	root := buildRoot(t, nil)
	csr := noAttributes(t)
	ranges := func(s ...netip.Prefix) func(*pki.PlainParams) {
		return func(p *pki.PlainParams) { p.Limits.IP = s }
	}
	for _, c := range []struct {
		name  string
		edit  func(*pki.PlainParams)
		words string
	}{
		{"no limits", func(p *pki.PlainParams) { p.Limits = pki.PlainLimits{} }, "no DNS name"},
		{"only a URI host", func(p *pki.PlainParams) { p.Limits.DNS, p.Limits.URI = nil, []string{"example.org"} }, "no DNS name"},
		{"no purpose", func(p *pki.PlainParams) { p.Limits.Servers = false }, "neither servers nor clients"},
		{"an empty name", func(p *pki.PlainParams) { p.Limits.DNS = []string{""} }, "a DNS name of the limits"},
		{"a wildcard", func(p *pki.PlainParams) { p.Limits.DNS = []string{"*.example.org"} }, "a DNS name of the limits"},
		{"a leading period", func(p *pki.PlainParams) { p.Limits.DNS = []string{".example.org"} }, "a DNS name of the limits"},
		{"a name in capitals", func(p *pki.PlainParams) { p.Limits.DNS = []string{"Example.org"} }, "a DNS name of the limits"},
		{"a name twice", func(p *pki.PlainParams) { p.Limits.DNS = []string{"example.org", "example.org"} }, "a DNS name stands twice"},
		{"a URI with a scheme", func(p *pki.PlainParams) { p.Limits.URI = []string{"https://example.org"} }, "a URI host of the limits"},
		{"a URI host twice", func(p *pki.PlainParams) { p.Limits.URI = []string{"example.org", "example.org"} }, "a URI host stands twice"},
		{"the zero range", ranges(netip.Prefix{}), "an address range of the limits"},
		{"a range with host bits", ranges(netip.MustParsePrefix("192.0.2.1/24")), "an address range of the limits"},
		{"an IPv4 range as IPv6", ranges(netip.MustParsePrefix("::ffff:192.0.2.0/120")), "an address range of the limits"},
		{"a range twice", ranges(netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.0/24")), "lies inside another"},
		{"every IPv4 address", ranges(netip.MustParsePrefix("0.0.0.0/0")), "every address of its family"},
		{"every IPv6 address", ranges(netip.MustParsePrefix("::/0")), "every address of its family"},
		{"a range inside another", ranges(netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16")), "lies inside another"},
		{"ranges out of order", ranges(netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("192.0.2.0/24")), "out of order"},
		{"no first time", func(p *pki.PlainParams) { p.FirstSigned = time.Time{} }, "first certificate for this key is the zero time"},
		{"a first time with a fraction", func(p *pki.PlainParams) { p.FirstSigned = ceremony.Add(-time.Millisecond) }, "fraction of a second"},
		{"a first time after the ceremony", func(p *pki.PlainParams) { p.FirstSigned = ceremony.Add(time.Second) }, "after the ceremony time"},
		{"a span that ends after the year 9999", func(p *pki.PlainParams) {
			p.CeremonyTime, p.FirstSigned = utc(9998, 1, 1, 0, 0, 0), utc(9998, 1, 1, 0, 0, 0)
		}, "the last day of signing"},
		{"no ceremony time", func(p *pki.PlainParams) { p.CeremonyTime = time.Time{} }, "the ceremony time is the zero time"},
		{"no request", func(p *pki.PlainParams) { p.CSR = nil }, "no certificate request"},
		{"no serial", func(p *pki.PlainParams) { p.Serial = nil }, "serial"},
		{"no roots", func(p *pki.PlainParams) { p.Roots = nil }, "no roots of the bundle"},
		{"no issuer key", func(p *pki.PlainParams) { p.IssuerKey = nil }, "not an ECDSA key on P-384"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := root.plainParams(csr, serversOf("example.org"))
			c.edit(&p)
			plainRefused(t, root, p, pki.ErrParams, pki.CheckNone, c.words)
		})
	}
	r, err := pki.ParsePlainRequest(csr.DER())
	if err != nil {
		t.Fatal(err)
	}
	refused(t, r.CheckLimits(pki.PlainLimits{}), pki.ErrParams)
	if err := r.CheckLimits(serversOf("example.org")); err != nil {
		t.Error(err)
	}
}

// A signer with another key, a body of other parameters, a wrong signature: nothing is signed and nothing is put together.
func TestPlainSigningGuardsTheKey(t *testing.T) {
	root := buildRoot(t, nil)
	p := root.plainParams(noAttributes(t), serversOf("example.org"))
	tbs, err := pki.PlainTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	stranger := newOpaque(t)
	_, err = pki.SignPlain(nil, stranger, p, tbs)
	refusedSaying(t, err, pki.ErrParams, "the key of the signer")
	wider := p
	wider.Limits = serversOf("example.org", "example.com")
	mine := &opaqueSigner{key: root.key}
	_, err = pki.SignPlain(nil, mine, wider, tbs)
	refusedSaying(t, err, pki.ErrParams, "not the body that the parameters give")
	// The signing of a request with a proof does not take the body either, because it reads the request strictly.
	_, err = pki.SignIntermediate(nil, mine, p.IntermediateParams, tbs)
	refusedSaying(t, err, pki.ErrRequest, "has no attribute")
	if stranger.calls+mine.calls != 0 {
		t.Error("a key was used")
	}
	_, err = pki.AssemblePlain(p, tbs, rawSign(t, stranger.key, tbs))
	refused(t, err, pki.ErrSignature)
	_, err = pki.AssemblePlain(wider, tbs, rawSign(t, root.key, tbs))
	refusedSaying(t, err, pki.ErrSignature, "the permitted DNS names")
	bad := p
	bad.IssuerKey = nil
	_, err = pki.AssemblePlain(bad, tbs, rawSign(t, root.key, tbs))
	refused(t, err, pki.ErrParams)
}

// rebuilt is the body with its extensions changed.
func rebuilt(t testing.TB, tbs []byte, edit func([]pkix.Extension) []pkix.Extension) []byte {
	t.Helper()
	exts := edit(parseBodyOf(t, tbs).Extensions)
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(tbs, &outer); err != nil {
		t.Fatal(err)
	}
	var parts [][]byte
	for rest := outer.Bytes; len(rest) > 0; {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, v.FullBytes)
	}
	parts[len(parts)-1] = tlv(0xa3, extensionsValue(exts))
	return tlv(0x30, parts...)
}

// Each member of a finished certificate is compared with the limits: a certificate that the root really signed, and that differs
// from the limits in one member, is refused, and the text names the member.
func TestAFinishedPlainCertificateIsComparedMemberByMember(t *testing.T) {
	root := buildRoot(t, nil)
	csr := noAttributes(t)
	limits := pki.PlainLimits{DNS: []string{"example.org"}, URI: []string{"example.org"}, Servers: true}
	p := root.plainParams(csr, limits)
	good, _ := root.issuePlain(t, p)
	if err := pki.CheckPlainCertificate(good, p); err != nil {
		t.Fatalf("the certificate itself is refused: %v", err)
	}
	tbs, err := pki.PlainTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(body []byte) []byte {
		der, err := handAssemble(body, rawSign(t, root.key, body))
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	check := func(name string, cert []byte, words string) {
		t.Run(name, func(t *testing.T) {
			refusedSaying(t, pki.CheckPlainCertificate(cert, p), pki.ErrSignature, words)
		})
	}

	// Certificates that ritueel itself gives for other parameters.
	other := buildRoot(t, func(p *pki.RootParams) { p.Name = "Second Test"; p.Label = "B" })
	for _, c := range []struct {
		name string
		by   *testRoot
		edit func(*pki.PlainParams)
	}{
		{"the serial", root, func(p *pki.PlainParams) { p.Serial = new(big.Int).Add(aSerial, big.NewInt(1)) }},
		{"the issuer", other, func(p *pki.PlainParams) { *p = other.plainParams(csr, limits) }},
		{"the subject", root, func(p *pki.PlainParams) {
			same := *csr
			same.RawSubject = cnName(tUTF8, "globex ca")
			p.CSR = same.DER()
		}},
		{"the public key", root, func(p *pki.PlainParams) { p.CSR = noAttributes(t).DER() }},
		{"the start of the validity", root, func(p *pki.PlainParams) { p.CeremonyTime = ceremony.Add(time.Second) }},
		{"the permitted DNS names", root, func(p *pki.PlainParams) { p.Limits.DNS = []string{"example.org", "example.com"} }},
		{"the permitted URI hosts", root, func(p *pki.PlainParams) { p.Limits.URI = nil }},
		{"the permitted address ranges", root, func(p *pki.PlainParams) { p.Limits.IP = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }},
		{"the key purposes", root, func(p *pki.PlainParams) { p.Limits.Clients = true }},
	} {
		q := p
		c.edit(&q)
		cert, _ := c.by.issuePlain(t, q)
		check(c.name, cert, c.name+" is not the one that was set")
	}

	// Certificates that ritueel never gives, signed by the root's key all the same.
	value := func(id asn1.ObjectIdentifier, v []byte) func([]pkix.Extension) []pkix.Extension {
		return func(exts []pkix.Extension) []pkix.Extension {
			for i := range exts {
				if exts[i].Id.Equal(id) {
					exts[i].Value = v
				}
			}
			return exts
		}
	}
	org := [][]byte{ncSub(dns("example.org")), ncSub(tlv(0x86, []byte("example.org")))}
	all := [][]byte{ipSub(8), ipSub(32)}
	for _, c := range []struct {
		name, words string
		edit        func([]pkix.Extension) []pkix.Extension
	}{
		{"no CA mark", "the CA mark", value(oidBasicConstraints, []byte{0x30, 0x00})},
		{"path length 1", "the path length", value(oidBasicConstraints, []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x01})},
		{"no path length", "the path length", value(oidBasicConstraints, []byte{0x30, 0x03, 0x01, 0x01, 0xff})},
		{"one more key usage", "the key usage", value(oidKeyUsage, bitString(kuDigitalSignature, kuKeyCertSign, kuCRLSign))},
		{"no excluded addresses", "the excluded address ranges", value(oidNameConstraints, ncValue(org, nil))},
		{"only IPv4 excluded", "the excluded address ranges", value(oidNameConstraints, ncValue(org, all[:1]))},
		{"half of IPv4 excluded", "the excluded address ranges", value(oidNameConstraints, ncValue(org, [][]byte{ncSub(tlv(0x87, []byte{0, 0, 0, 0, 128, 0, 0, 0})), all[1]}))},
		{"an e-mail name permitted", "a name constraint of another kind", value(oidNameConstraints, ncValue(append(slices.Clone(org), ncSub(tlv(0x81, []byte("example.org")))), all))},
		{"a DNS name excluded", "a name constraint of another kind", value(oidNameConstraints, ncValue(org, append(slices.Clone(all), ncSub(dns("a.example.org")))))},
		{"another purpose", "the key purposes", value(oidExtKeyUsage, extExtKeyUsage(false, oidServerAuth, oidCodeSigning).Value)},
		{"a purpose that nobody knows", "the key purposes", value(oidExtKeyUsage, extExtKeyUsage(false, oidServerAuth, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}).Value)},
		{"another subject key identifier", "the subject key identifier", value(oidSubjectKeyID, tlv(0x04, make([]byte, 20)))},
		{"another authority key identifier", "the authority key identifier", value(oidAuthorityKeyID, tlv(0x30, tlv(0x80, make([]byte, 20))))},
		{"a name of the service", "the list of extensions", func(e []pkix.Extension) []pkix.Extension { return append(e, ownNames) }},
		{"no name constraints", "the list of extensions", func(e []pkix.Extension) []pkix.Extension { return slices.Delete(e, 2, 3) }},
		{"name constraints that are not critical", "the list of extensions", func(e []pkix.Extension) []pkix.Extension { e[2].Critical = false; return e }},
		{"another order", "the list of extensions", func(e []pkix.Extension) []pkix.Extension { e[0], e[1] = e[1], e[0]; return e }},
		// What the standard library reads as the same is still not the body that ritueel writes.
		{"a second identifier inside the authority key identifier", "the body of the certificate", func(e []pkix.Extension) []pkix.Extension {
			e[5].Value = tlv(0x30, e[5].Value[2:], tlv(0x82, []byte{1}))
			return e
		}},
	} {
		check(c.name, signed(rebuilt(t, tbs, c.edit)), c.words)
	}
	check("the end of the validity", signed(bytes.Replace(tbs, []byte("271215120000Z"), []byte("281215120000Z"), 1)), "the end of the validity")
	forged, err := handAssemble(tbs, rawSign(t, newKey(t), tbs))
	if err != nil {
		t.Fatal(err)
	}
	check("a signature of another key", forged, "does not verify with the key of the issuer")
	oddForm, err := handAssemble(tbs, append(rawSign(t, root.key, tbs), 0))
	if err != nil {
		t.Fatal(err)
	}
	check("a signature with an octet after it", oddForm, "the signature is not a DER ECDSA value")
	check("a certificate with an octet after it", append(slices.Clone(good), 0), "does not parse")
	check("no certificate", nil, "does not parse")
}

// The parameters are copied: what the caller changes later changes nothing.
func TestPlainParametersAreNotKept(t *testing.T) {
	csr := withExactExtensions(t, caMark, ownNames)
	der := csr.DER()
	r, err := pki.ParsePlainRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(der)
	clear(der)
	if !bytes.Equal(r.DER(), want) || r.Asks()[1].Texts[0] != "dns:ca.example.org" {
		t.Error("the request changed with the caller's bytes")
	}
}

// leafUnder makes a certificate below an intermediate and returns what Go and OpenSSL say about it.
func leafUnder(t *testing.T, chain []*x509.Certificate, key *ecdsa.PrivateKey, leaf *x509.Certificate) (goSays, opensslSays error) {
	t.Helper()
	parent := chain[len(chain)-1]
	leaf.SerialNumber, leaf.NotBefore, leaf.NotAfter = big.NewInt(91), ceremony.Add(time.Hour), ceremony.Add(48*time.Hour)
	leaf.Subject, leaf.KeyUsage = pkix.Name{CommonName: "leaf"}, x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &newKey(t).PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	at := ceremony.Add(24 * time.Hour)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(chain[0])
	bundle := pemOf(chain[0].Raw)
	for _, c := range chain[1:] {
		inters.AddCert(c)
		bundle = append(bundle, pemOf(c.Raw)...)
	}
	_, goSays = parsed.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return goSays, verifier.OpenSSLVerify(t, bundle, der, at)
}

// The limits hold in two verifiers: a leaf inside the names passes, and one outside fails for that reason.
func TestLeavesBelowAPlainCertificate(t *testing.T) {
	root := buildRoot(t, nil)
	names := func(n ...string) *x509.Certificate { return &x509.Certificate{DNSNames: n} }
	addr := func(s string) *x509.Certificate { return &x509.Certificate{IPAddresses: []net.IP{net.ParseIP(s)}} }
	uri := func(s string) *x509.Certificate {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return &x509.Certificate{URIs: []*url.URL{u}}
	}
	plain := serversOf("example.org", "acme.example.com")
	ranged := serversOf("example.org")
	ranged.IP = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	sixOnly, families := serversOf("example.org"), serversOf("example.org")
	sixOnly.IP = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	families.IP = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	both := func(name, address string) *x509.Certificate {
		return &x509.Certificate{DNSNames: []string{name}, IPAddresses: []net.IP{net.ParseIP(address)}}
	}
	hosts := serversOf("example.org")
	hosts.URI = []string{"host.example.org"}
	const outside, excluded = reasonSubtree, "excluded subtree violation"
	for _, g := range []struct {
		name   string
		limits pki.PlainLimits
		rows   []struct {
			name   string
			leaf   *x509.Certificate
			reason string // empty when the leaf passes
		}
	}{
		{"two DNS names", plain, []struct {
			name   string
			leaf   *x509.Certificate
			reason string
		}{
			{"the name", names("example.org"), ""},
			{"a name below", names("www.example.org"), ""},
			{"a name below the second", names("a.b.acme.example.com"), ""},
			{"another domain", names("www.example.net"), outside},
			{"the domain above the second", names("example.com"), outside},
			{"a name that ends the same", names("notexample.org"), outside},
			{"one name inside and one outside", names("www.example.org", "globex.example.net"), outside},
			{"an IPv4 address", addr("192.0.2.7"), excluded},
			{"an IPv6 address", addr("2001:db8::7"), excluded},
		}},
		{"a range", ranged, []struct {
			name   string
			leaf   *x509.Certificate
			reason string
		}{
			{"an address inside", addr("192.0.2.7"), ""},
			{"an address outside", addr("198.51.100.7"), outside},
			{"an IPv6 address", addr("2001:db8::7"), outside},
			{"a name inside and an address inside", both("www.example.org", "192.0.2.7"), ""},
			{"a name inside and an address outside", both("www.example.org", "198.51.100.7"), outside},
			{"a name outside and an address inside", both("www.example.net", "192.0.2.7"), outside},
		}},
		{"an IPv6 range", sixOnly, []struct {
			name   string
			leaf   *x509.Certificate
			reason string
		}{
			{"a name alone", names("www.example.org"), ""},
			{"an address inside", addr("2001:db8::7"), ""},
			{"an address outside", addr("2001:db9::7"), outside},
			{"an IPv4 address", addr("192.0.2.7"), outside},
			{"a name inside and an address outside", both("www.example.org", "2001:db9::7"), outside},
		}},
		{"a range of each family", families, []struct {
			name   string
			leaf   *x509.Certificate
			reason string
		}{
			{"an IPv4 address inside", addr("192.0.2.7"), ""},
			{"an IPv6 address inside", addr("2001:db8::7"), ""},
			{"an IPv4 address outside", addr("198.51.100.7"), outside},
			{"an IPv6 address outside", addr("2001:db9::7"), outside},
			{"a name inside and one address of two outside", &x509.Certificate{DNSNames: []string{"www.example.org"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.7"), net.ParseIP("2001:db9::7")}}, outside},
		}},
		{"a URI host", hosts, []struct {
			name   string
			leaf   *x509.Certificate
			reason string
		}{
			{"the host", uri("https://host.example.org/"), ""},
			{"another host", uri("https://other.example.org/"), outside},
		}},
	} {
		csr := noAttributes(t)
		_, inter := root.issuePlain(t, root.plainParams(csr, g.limits))
		for _, r := range g.rows {
			t.Run(g.name+": "+r.name, func(t *testing.T) {
				goSays, opensslSays := leafUnder(t, []*x509.Certificate{root.parsed, inter}, csr.Key, r.leaf)
				if r.reason == "" {
					if goSays != nil || opensslSays != nil {
						t.Errorf("Go: %v; OpenSSL: %v", goSays, opensslSays)
					}
					return
				}
				if goSays == nil {
					t.Error("Go accepts it")
				}
				requireRefusal(t, opensslSays, r.reason)
			})
		}
	}
}

// No further intermediate below: a certificate under a second CA is refused, although its name is inside the limits.
func TestNoFurtherIntermediateBelowAPlainCertificate(t *testing.T) {
	root := buildRoot(t, nil)
	csr := withExactExtensions(t, caLength3) // it asks for three more levels
	_, inter := root.issuePlain(t, root.plainParams(csr, serversOf("example.org")))
	key := newKey(t)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(92), Subject: pkix.Name{CommonName: "further ca"}, NotBefore: ceremony, NotAfter: ceremony.Add(72 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, inter, &key.PublicKey, csr.Key)
	if err != nil {
		t.Fatal(err)
	}
	further, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	goSays, opensslSays := leafUnder(t, []*x509.Certificate{root.parsed, inter, further}, key, &x509.Certificate{DNSNames: []string{"www.example.org"}})
	if goSays == nil {
		t.Error("Go accepts it")
	}
	requireRefusal(t, opensslSays, "path length constraint exceeded")
}

// FuzzPlainRequest: no input panics, a refusal is one kind with a check and printable text, and whatever a request that is read
// asks for, the body holds the limits and nothing else.
func FuzzPlainRequest(f *testing.F) {
	fuzzSeeds(f, func(der []byte) { f.Add(der) })
	for _, c := range plainCases() {
		f.Add(c.csr(f, goodSubject()).DER())
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 1<<20 {
			t.Skip()
		}
		r, err := pki.ParsePlainRequest(der)
		if err != nil {
			_ = kindOf(t, err)
			if r != nil || pki.CheckOf(err) == pki.CheckNone || !printable(err.Error()) {
				t.Fatalf("a refusal that is not one: %v", err)
			}
			return
		}
		for _, a := range r.Asks() {
			for _, s := range a.Texts {
				if !printable(s) {
					t.Fatalf("a text that is not printable ASCII: %q", s)
				}
			}
		}
		root := fuzzRoot(t)
		l := serversOf("example.org")
		p := pki.PlainParams{IntermediateParams: pki.IntermediateParams{CSR: der, IssuerSubject: root.parsed.RawSubject, IssuerKey: &root.key.PublicKey, Roots: []pki.RootRef{root.ref()}, CeremonyTime: ceremony, Serial: aSerial}, Limits: l, FirstSigned: ceremony}
		tbs, err := pki.PlainTBS(p)
		if err != nil {
			if strings.Contains(err.Error(), "a fault of this package") {
				t.Fatal(err)
			}
			return
		}
		pub, err := x509.MarshalPKIXPublicKey(r.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		onlyTheLimits(t, root, &testCSR{RawSubject: r.Subject(), RawSubjectPublicKeyInfo: pub}, l, parseBodyOf(t, tbs))
	})
}
