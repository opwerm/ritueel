package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/testrepo"
	"ritueel.id/ritueel/internal/verifier"
)

// The vectors of docs/reference/crl.md were made by testdata/hand-off/generate.py, not by this code.
type crlManifest struct {
	Certs []struct{ ID, File string }
	CRLs  []struct {
		ID, Signer, File string
		Number           int64
		ThisUpdate       time.Time `json:"this_update"`
		NextUpdate       time.Time `json:"next_update"`
		Revoked          []struct{ Serial, Reason string }
	}
}

func readCRLVector(t testing.TB, name string) []byte {
	t.Helper()
	return testrepo.Read(t, "testdata", "crl", "v1", filepath.FromSlash(name))
}

func loadCRLManifest(t testing.TB) crlManifest {
	t.Helper()
	var m crlManifest
	if err := json.Unmarshal(readCRLVector(t, "manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func vectorRoot(t testing.TB, signer string) *x509.Certificate {
	t.Helper()
	der := pemBlock(t, readCRLVector(t, "pki/test-root-"+strings.ToLower(signer)+".pem"), "CERTIFICATE")
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The bodies that the builder writes are, byte for byte, the bodies of the vectors, and the file that
// it puts together with the signature of a vector is that vector.
func TestCRLVectorsByteForByte(t *testing.T) {
	m := loadCRLManifest(t)
	ca, err := x509.ParseCertificate(pemBlock(t, readCRLVector(t, m.Certs[0].File), "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, v := range m.CRLs {
		if !slices.Contains([]string{"a-seq7-empty", "b-seq6-empty", "a-seq8-revokes", "a-seq7-revokes"}, v.ID) {
			continue
		}
		seen++
		t.Run(v.ID, func(t *testing.T) {
			root := vectorRoot(t, v.Signer)
			file := readCRLVector(t, v.File)
			want, err := x509.ParseRevocationList(pemBlock(t, file, "X509 CRL"))
			if err != nil {
				t.Fatal(err)
			}
			p := pki.CRLParams{Root: root.Raw, Sequence: v.Number, CeremonyTime: v.ThisUpdate}
			for range v.Revoked {
				p.Entries = append(p.Entries, pki.CRLEntry{Serial: ca.SerialNumber, RevokedAt: v.ThisUpdate, Reason: pki.CRLKeyCompromise, NotAfter: ca.NotAfter})
			}
			tbs, err := pki.CRLTBS(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tbs, want.RawTBSRevocationList) {
				t.Fatalf("body\n%x\nwant\n%x", tbs, want.RawTBSRevocationList)
			}
			der, err := pki.AssembleCRL(tbs, want.Signature, root.Raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := pki.EncodeCRL(der); !bytes.Equal(got, file) {
				t.Errorf("file\n%s\nwant\n%s", got, file)
			}
			read, err := pki.ReadCRL(file, root.Raw)
			if err != nil {
				t.Fatal(err)
			}
			if read.Number != v.Number || !read.ThisUpdate.Equal(v.ThisUpdate) || !read.NextUpdate.Equal(v.NextUpdate) || len(read.Entries) != len(v.Revoked) {
				t.Errorf("read %+v", read)
			}
		})
	}
	if seen != 4 {
		t.Fatalf("%d vectors, want 4", seen)
	}
}

func TestReadCRLOfTheOtherVectors(t *testing.T) {
	m := loadCRLManifest(t)
	// The reader judges the list, not the clock of a relying party: an expired list and one of the
	// future are lists of the right form.
	refused := map[string]string{
		"a-seq8-tampered":           "does not verify",
		"a-seq8-critical-extension": "not a list that ritueel builds",
		"a-seq8-sha256":             "not a list that ritueel builds",
	}
	for _, v := range m.CRLs {
		t.Run(v.ID, func(t *testing.T) {
			_, err := pki.ReadCRL(readCRLVector(t, v.File), vectorRoot(t, v.Signer).Raw)
			if want, bad := refused[v.ID]; bad {
				requireCRLError(t, err, pki.ErrSignature, want)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
	// A list of a root that is not the one asked about.
	_, err := pki.ReadCRL(readCRLVector(t, "crls/z-seq8.pem"), vectorRoot(t, "A").Raw)
	requireCRLError(t, err, pki.ErrSignature, "issuer")
}

func requireCRLError(t testing.TB, err, kind error, text string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want a refusal with %q", text)
	}
	if !errors.Is(err, kind) || !strings.Contains(err.Error(), text) {
		t.Errorf("error %q, want %v with %q", err, kind, text)
	}
	if !printable(err.Error()) {
		t.Errorf("not printable ASCII: %q", err)
	}
}

// crlSerial is a serial of the profile.
func crlSerial(n int64) *big.Int {
	return new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 100), big.NewInt(n))
}

func crlEntry(n int64) pki.CRLEntry {
	return pki.CRLEntry{Serial: crlSerial(n), RevokedAt: ceremony, Reason: pki.CRLSuperseded, NotAfter: ceremony.AddDate(1, 0, 0)}
}

func buildCRL(t testing.TB, key crypto.Signer, p pki.CRLParams) []byte {
	t.Helper()
	tbs, err := pki.CRLTBS(p)
	if err != nil {
		t.Fatalf("CRLTBS: %v", err)
	}
	sig, err := pki.SignCRL(nil, key, p, tbs)
	if err != nil {
		t.Fatalf("SignCRL: %v", err)
	}
	der, err := pki.AssembleCRL(tbs, sig, p.Root)
	if err != nil {
		t.Fatalf("AssembleCRL: %v", err)
	}
	return der
}

func TestCRLEmptyAndFilled(t *testing.T) {
	r := buildRoot(t, nil)
	p := pki.CRLParams{Root: r.cert, Sequence: 1, CeremonyTime: ceremony}
	first := buildCRL(t, r.key, p)
	got, err := pki.ReadCRL(pki.EncodeCRL(first), r.cert)
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 1 || len(got.Entries) != 0 || !got.NextUpdate.Equal(ceremony.AddDate(0, 25, 0)) || !bytes.Equal(got.DER, first) {
		t.Errorf("first: %+v", got)
	}

	// Given in any order; an entry whose certificate has expired is left out; one whose certificate
	// ends at this very second stays.
	later := ceremony.AddDate(0, 6, 0)
	gone, edge := crlEntry(2), crlEntry(3)
	gone.NotAfter, edge.NotAfter = later.Add(-time.Second), later
	compromised, ceased := crlEntry(4), crlEntry(1)
	compromised.Reason, ceased.Reason = pki.CRLKeyCompromise, pki.CRLCessationOfOperation
	p2 := pki.CRLParams{Root: r.cert, Sequence: 3, CeremonyTime: later, Previous: first,
		Entries: []pki.CRLEntry{compromised, gone, edge, ceased}}
	second := buildCRL(t, r.key, p2)
	got, err = pki.ParseCRL(second, r.cert)
	if err != nil {
		t.Fatal(err)
	}
	var serials []string
	for _, e := range got.Entries {
		serials = append(serials, e.Serial.String())
		if !e.RevokedAt.Equal(ceremony) {
			t.Errorf("revoked at %v", e.RevokedAt)
		}
	}
	if want := []string{crlSerial(1).String(), crlSerial(3).String(), crlSerial(4).String()}; !slices.Equal(serials, want) {
		t.Errorf("serials %v, want %v", serials, want)
	}
	if got.Entries[0].Reason != pki.CRLCessationOfOperation || got.Entries[2].Reason != pki.CRLKeyCompromise {
		t.Errorf("reasons %+v", got.Entries)
	}
	// The same inputs in another order give the same body.
	a, err := pki.CRLTBS(p2)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(p2.Entries)
	b, err := pki.CRLTBS(p2)
	if err != nil || !bytes.Equal(a, b) {
		t.Errorf("another order gives another body (%v)", err)
	}
	// The next list still has to be given the revoked certificates, expired or not.
	p3 := pki.CRLParams{Root: r.cert, Sequence: 4, CeremonyTime: later, Previous: second, Entries: []pki.CRLEntry{compromised, edge, ceased}}
	buildCRL(t, r.key, p3)
}

func TestCRLRefusals(t *testing.T) {
	r := buildRoot(t, nil)
	other := buildRoot(t, nil)
	base := pki.CRLParams{Root: r.cert, Sequence: 5, CeremonyTime: ceremony, Entries: []pki.CRLEntry{crlEntry(1)}}
	prev := buildCRL(t, r.key, base)
	next := base
	next.Previous, next.Sequence, next.CeremonyTime = prev, 6, ceremony.Add(time.Hour)
	if _, err := pki.CRLTBS(next); err != nil {
		t.Fatalf("the good parameters: %v", err)
	}
	for _, c := range []struct {
		name, want string
		kind       error
		mod        func(*pki.CRLParams)
	}{
		{"a number that stays", "not higher", pki.ErrParams, func(p *pki.CRLParams) { p.Sequence = 5 }},
		{"a number that goes back", "not higher", pki.ErrParams, func(p *pki.CRLParams) { p.Sequence = 4 }},
		{"no number", "not positive", pki.ErrParams, func(p *pki.CRLParams) { p.Sequence = 0 }},
		{"a time before the list before", "before the list before", pki.ErrParams, func(p *pki.CRLParams) {
			p.Previous = buildCRL(t, r.key, pki.CRLParams{Root: r.cert, Sequence: 1, CeremonyTime: ceremony})
			p.CeremonyTime, p.Entries = ceremony.Add(-time.Second), nil
		}},
		{"a time after the root ends", "has expired", pki.ErrParams, func(p *pki.CRLParams) { p.CeremonyTime = ceremony.AddDate(4, 0, 0) }},
		{"a fraction of a second", "fraction", pki.ErrParams, func(p *pki.CRLParams) { p.CeremonyTime = ceremony.Add(time.Millisecond) }},
		{"no time", "ceremony time", pki.ErrParams, func(p *pki.CRLParams) { p.CeremonyTime = time.Time{} }},
		{"revoked in the future", "after the time of the list", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].RevokedAt = p.CeremonyTime.Add(time.Second) }},
		{"a revocation with a fraction", "fraction", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].RevokedAt = ceremony.Add(time.Millisecond) }},
		{"a revocation date that moved", "another revocation date", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].RevokedAt = ceremony.Add(time.Second) }},
		{"a serial that was left out", "is missing", pki.ErrParams, func(p *pki.CRLParams) { p.Entries = nil }},
		{"a serial twice", "twice", pki.ErrParams, func(p *pki.CRLParams) { p.Entries = append(p.Entries, p.Entries[0]) }},
		{"a serial twice, one of them expired", "twice", pki.ErrParams, func(p *pki.CRLParams) {
			e := p.Entries[0]
			e.NotAfter = ceremony
			p.Entries = append(p.Entries, e)
		}},
		{"no serial", "no serial", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].Serial = nil }},
		{"a short serial", "shorter", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].Serial = big.NewInt(7) }},
		{"no reason", "reason", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].Reason = 0 }},
		{"an end of a certificate that is not given", "end of the certificate", pki.ErrParams, func(p *pki.CRLParams) { p.Entries[0].NotAfter = time.Time{} }},
		{"too many entries", "more than", pki.ErrParams, func(p *pki.CRLParams) {
			for i := range pki.MaxCRLEntries {
				p.Entries = append(p.Entries, crlEntry(int64(i+2)))
			}
		}},
		{"a list before of another root", "list before", pki.ErrParams, func(p *pki.CRLParams) {
			p.Previous = buildCRL(t, other.key, pki.CRLParams{Root: other.cert, Sequence: 1, CeremonyTime: ceremony})
		}},
		{"a list before that is not one", "list before", pki.ErrParams, func(p *pki.CRLParams) { p.Previous = []byte{1, 2, 3} }},
		{"an empty list before", "list before", pki.ErrParams, func(p *pki.CRLParams) { p.Previous = []byte{} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := next
			p.Entries = slices.Clone(next.Entries)
			c.mod(&p)
			body, err := pki.CRLTBS(p)
			requireCRLError(t, err, c.kind, c.want)
			if body != nil {
				t.Error("a body is returned with an error")
			}
		})
	}
}

// A renewal issues the certificate of the root again, also after the old one ended, and signs the list in the same ceremony.
func TestCRLOfARootThatIsIssuedAgain(t *testing.T) {
	r := buildRoot(t, nil)
	late := pki.CRLParams{Root: r.cert, Sequence: 5, CeremonyTime: ceremony.AddDate(4, 0, 0)}
	_, err := pki.CRLTBS(late)
	requireCRLError(t, err, pki.ErrParams, "has expired")
	late.RootIssuedAgain = true
	body, err := pki.CRLTBS(late)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.SignCRL(rand.Reader, r.key, late, body); err != nil {
		t.Error(err)
	}
}

// A root certificate that may not sign lists, made by the standard library so that it can be wrong.
func otherCert(t testing.TB, key *ecdsa.PrivateKey, mod func(*x509.Certificate)) []byte {
	t.Helper()
	// A key on another curve has no identifier here; it is refused before the identifier is read.
	id, err := pki.KeyIdentifier(&key.PublicKey)
	if err != nil && key.Curve == elliptic.P384() {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: crlSerial(9), Subject: pkix.Name{CommonName: "Example Root"},
		NotBefore: ceremony, NotAfter: ceremony.AddDate(3, 0, 0),
		BasicConstraintsValid: true, IsCA: true, SubjectKeyId: id,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	mod(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCRLRefusesARootThatMayNotSignLists(t *testing.T) {
	key := newKey(t)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := otherCert(t, key, func(*x509.Certificate) {})
	if _, err := pki.CRLTBS(pki.CRLParams{Root: good, Sequence: 1, CeremonyTime: ceremony}); err != nil {
		t.Fatalf("the good root: %v", err)
	}
	tampered := bytes.Clone(good)
	tampered[len(tampered)-1] ^= 1
	signedByAnother, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: crlSerial(9), Subject: pkix.Name{CommonName: "Example Leaf"}, NotBefore: ceremony, NotAfter: ceremony.AddDate(1, 0, 0),
			BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
		mustCert(t, good), &newKey(t).PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, want string
		der        []byte
	}{
		{"no certificate", "not a certificate", []byte("hello")},
		{"no key usage for lists", "may not sign", otherCert(t, key, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign })},
		{"not a CA", "not a CA", otherCert(t, key, func(c *x509.Certificate) { c.IsCA = false; c.KeyUsage = x509.KeyUsageCRLSign })},
		{"not self-issued", "not issued by itself", signedByAnother},
		{"a changed signature", "not signed by its own key", tampered},
		{"a key identifier of another method", "key identifier", otherCert(t, key, func(c *x509.Certificate) { c.SubjectKeyId = []byte{1, 2, 3} })},
		{"a key on P-256", "P-384", otherCert(t, p256Key, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA256 })},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := pki.CRLTBS(pki.CRLParams{Root: c.der, Sequence: 1, CeremonyTime: ceremony})
			requireCRLError(t, err, pki.ErrParams, c.want)
			_, err = pki.ParseCRL([]byte{0x30, 0}, c.der)
			requireCRLError(t, err, pki.ErrParams, c.want)
		})
	}
}

func mustCert(t testing.TB, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCRLSignerAndSignature(t *testing.T) {
	r := buildRoot(t, nil)
	p := pki.CRLParams{Root: r.cert, Sequence: 1, CeremonyTime: ceremony}
	tbs, err := pki.CRLTBS(p)
	if err != nil {
		t.Fatal(err)
	}
	// Every refusal comes before the key is used.
	for _, c := range []struct {
		name, want string
		signer     *opaqueSigner
		tbs        []byte
	}{
		{"another key", "not the key that signs", &opaqueSigner{key: newKey(t)}, tbs},
		{"another body", "not the body", &opaqueSigner{key: r.key}, append(bytes.Clone(tbs), 0)},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := pki.SignCRL(nil, c.signer, p, c.tbs)
			requireCRLError(t, err, pki.ErrParams, c.want)
		})
	}
	_, err = pki.SignCRL(nil, nil, p, tbs)
	requireCRLError(t, err, pki.ErrParams, "no signer")
	bad := p
	bad.Sequence = 0
	_, err = pki.SignCRL(nil, r.key, bad, tbs)
	requireCRLError(t, err, pki.ErrParams, "not positive")

	sig, err := pki.SignCRL(nil, r.key, p, tbs)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := ecdsa.SignASN1(rand.Reader, newKey(t), pki.TBSDigest(tbs))
	if err != nil {
		t.Fatal(err)
	}
	_, err = pki.AssembleCRL(tbs, wrong, r.cert)
	requireCRLError(t, err, pki.ErrSignature, "does not verify")
	_, err = pki.AssembleCRL(tbs, []byte{1}, r.cert)
	requireCRLError(t, err, pki.ErrSignature, "not a DER ECDSA value")
	_, err = pki.AssembleCRL([]byte{1}, sig, r.cert)
	requireCRLError(t, err, pki.ErrSignature, "not a list that ritueel builds")

	der, err := pki.AssembleCRL(tbs, sig, r.cert)
	if err != nil {
		t.Fatal(err)
	}
	file := pki.EncodeCRL(der)
	// CRLF line ends, and no line end at the end.
	for _, b := range [][]byte{bytes.ReplaceAll(file, []byte("\n"), []byte("\r\n")), bytes.TrimSuffix(file, []byte("\n"))} {
		_, err = pki.ReadCRL(b, r.cert)
		requireCRLError(t, err, pki.ErrSignature, "not the file that ritueel writes")
	}
	_, err = pki.ReadCRL(append(bytes.Clone(file), "more\n"...), r.cert)
	requireCRLError(t, err, pki.ErrSignature, "not the file that ritueel writes")
	_, err = pki.ParseCRL(append(bytes.Clone(der), 0), r.cert)
	requireCRLError(t, err, pki.ErrSignature, "not a list")
}

// OpenSSL reads each list, verifies its signature, and a chain check with it refuses what it lists.
func TestOpenSSLReadsTheCRLs(t *testing.T) {
	bin := verifier.Require(t, "openssl")
	r := buildRoot(t, nil)
	dir := t.TempDir()
	write := func(name, typ string, der []byte) string {
		path := filepath.Join(dir, name)
		data := der
		if typ == "CERTIFICATE" {
			data = pemOf(der)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		return string(out), err
	}
	rootFile := write("root.pem", "CERTIFICATE", r.cert)
	leaf := func(n int64) string {
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: crlSerial(n), Subject: pkix.Name{CommonName: "Example CA " + strconv.FormatInt(n, 10)},
			NotBefore: ceremony, NotAfter: ceremony.AddDate(1, 0, 0), SignatureAlgorithm: x509.ECDSAWithSHA384,
		}, r.parsed, &newKey(t).PublicKey, r.key)
		if err != nil {
			t.Fatal(err)
		}
		return write("leaf"+strconv.FormatInt(n, 10)+".pem", "CERTIFICATE", der)
	}
	listed, unlisted := leaf(1), leaf(2)

	empty := buildCRL(t, r.key, pki.CRLParams{Root: r.cert, Sequence: 1, CeremonyTime: ceremony})
	filled := buildCRL(t, r.key, pki.CRLParams{Root: r.cert, Sequence: 258, CeremonyTime: ceremony, Previous: empty,
		Entries: []pki.CRLEntry{crlEntry(1), crlEntry(200)}})
	at := strconv.FormatInt(ceremony.Add(24*time.Hour).Unix(), 10)
	for _, c := range []struct {
		name string
		crl  []byte
		want []string
	}{
		{"empty", empty, []string{"No Revoked Certificates"}},
		{"filled", filled, []string{"Revoked Certificates:", "Superseded", strings.ToUpper(crlSerial(200).Text(16)), "258"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			file := write(c.name+".crl", "", pki.EncodeCRL(c.crl))
			out, err := run("crl", "-in", file, "-noout", "-text", "-CAfile", rootFile)
			if err != nil || !strings.Contains(out, "verify OK") {
				t.Fatalf("openssl crl: %v: %s", err, out)
			}
			for _, row := range append(c.want, "ecdsa-with-SHA384", "X509v3 Authority Key Identifier", "X509v3 CRL Number") {
				if !strings.Contains(out, row) {
					t.Errorf("no %q in\n%s", row, out)
				}
			}
			for name, cert := range map[string]string{"listed": listed, "unlisted": unlisted} {
				out, err := run("verify", "-attime", at, "-x509_strict", "-no-CApath", "-no-CAstore", "-CAfile", rootFile, "-crl_check", "-CRLfile", file, cert)
				if name == "listed" && c.name == "filled" {
					if err == nil || !strings.Contains(out, "certificate revoked") {
						t.Errorf("%s: %v: %s", name, err, out)
					}
				} else if err != nil {
					t.Errorf("%s: %v: %s", name, err, out)
				}
			}
		})
	}
}
