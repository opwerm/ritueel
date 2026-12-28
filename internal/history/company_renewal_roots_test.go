//go:build linux || darwin

package history_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootlist"
)

// A list that the key of the renewal signed itself, and that the record names, still holds the root keys of the list
// before it, or the renewal is refused.
func TestACompanyRenewalThatChangesTheRootsIsFound(t *testing.T) {
	for _, c := range []struct {
		name, want string
		change     func(t *testing.T, roots []any) ([]any, *crKey)
	}{
		{"a root added", "its root list does not hold the root keys of the list before it", func(t *testing.T, roots []any) ([]any, *crKey) {
			k := crNewKey(t)
			return append(roots, map[string]any{"label": "C", "x509_spki_sha256": k.pin,
				"openpgp_fingerprint": strings.Repeat("c", 40)}), k
		}},
		// A host takes no list that drops a root with no removal, so the refusal is that of a host.
		{"a root dropped", "a host that holds the list before it does not take its root list", func(_ *testing.T, roots []any) ([]any, *crKey) {
			return roots[:1], nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, _ := crBorn(t)
			renewal := b.Renew("A", companytest.Renewal{})
			crList(t, b, renewal, c.change)
			b.Write()
			if got := coReport(t, b); !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, got)
			}
		})
	}
}

// crList changes the roots of the list of a renewal by A, signs it again with the key of A and gives the record and
// the journal the digest of the new signature.
func crList(t *testing.T, b *companytest.Bundle, renewal *companytest.Ceremony, change func(t *testing.T, roots []any) ([]any, *crKey)) {
	t.Helper()
	set := b.SetDir(renewal)
	var list map[string]any
	dec := json.NewDecoder(bytes.NewReader(b.Files[set+"/root-list.json"]))
	dec.UseNumber()
	if err := dec.Decode(&list); err != nil {
		t.Fatal(err)
	}
	for name, v := range list {
		if n, ok := v.(json.Number); ok {
			i, err := n.Int64()
			if err != nil {
				t.Fatal(err)
			}
			list[name] = i
		}
	}
	roots, added := change(t, list["roots"].([]any))
	list["roots"] = roots
	payload, err := canonjson.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	signed := b.Files[set+"/root-list.jws"]
	g, err := jws.ParseGeneral(signed, rootlist.ListTyp)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := b.Signer("A", port.PurposeX509Root).(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("no software key")
	}
	digest := sha512.Sum384(jws.SigningInput(g.Signatures[0].Protected, payload))
	sig := crSign(t, key, digest[:])
	was, now := []byte(base64.RawURLEncoding.EncodeToString(g.Signatures[0].Sig)), []byte(base64.RawURLEncoding.EncodeToString(sig))
	if !bytes.Contains(signed, was) {
		t.Fatal("the signature is not in the file")
	}
	signed = bytes.Replace(signed, was, now, 1)
	if added != nil {
		// Every root of the list before and the new one sign too, so that a host takes the list and only the
		// history's own rule is left to refuse it. B signs with the certificate of the set of the renewal.
		_, rest := pem.Decode(b.Files[set+"/ca-bundle.pem"])
		block, _ := pem.Decode(rest)
		if block == nil {
			t.Fatal("no certificate of B")
		}
		other, ok := b.Signer("B", port.PurposeX509Root).(*ecdsa.PrivateKey)
		if !ok {
			t.Fatal("no software key")
		}
		for _, k := range []*crKey{crKeyOf(t, other, block.Bytes), added} {
			header := base64.RawURLEncoding.EncodeToString(k.header)
			digest = sha512.Sum384(jws.SigningInput(header, payload))
			entry := `{"protected":"` + header + `","signature":"` + base64.RawURLEncoding.EncodeToString(crSign(t, k.key, digest[:])) + `"},`
			signed = bytes.Replace(signed, []byte(`"signatures":[`), []byte(`"signatures":[`+entry), 1)
		}
	}
	b.Files[set+"/root-list.json"] = payload
	b.Files[set+"/root-list.jws"] = signed
	crSigned(b, renewal, 2, files.Digest(sig))
}

// crSign is an ES384 signature, r and s.
func crSign(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	return append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...)
}

// crKey is a root key that no card holds, with the protected header of its signature of a list.
type crKey struct {
	key    *ecdsa.PrivateKey
	header []byte
	pin    string
}

func crNewKey(t *testing.T) *crKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: companytest.Born, NotAfter: companytest.Born.AddDate(3, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return crKeyOf(t, key, der)
}

// crKeyOf is a key with the protected header that its certificate gives a signature of a list.
func crKeyOf(t *testing.T, key *ecdsa.PrivateKey, der []byte) *crKey {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pin := jws.Pin(cert)
	header := `{"alg":"ES384","kid":"` + pin + `","typ":"` + rootlist.ListTyp + `","x5c":["` + base64.StdEncoding.EncodeToString(der) + `"]}`
	return &crKey{key: key, header: []byte(header), pin: pin}
}
