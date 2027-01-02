package cardfacts

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// standard is the key of a packet as the standard library has it.
func standard(t *testing.T, k *packet.PublicKey) any {
	t.Helper()
	var out bytes.Buffer
	if err := k.Serialize(&out); err != nil {
		t.Fatal(err)
	}
	switch k.PubKeyAlgo {
	case packet.PubKeyAlgoRSA:
		return k.PublicKey.(*rsa.PublicKey)
	case packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoEd25519:
		return ed25519.PublicKey(out.Bytes()[out.Len()-ed25519.PublicKeySize:])
	}
	t.Fatalf("algorithm %d", k.PubKeyAlgo)
	return nil
}

// A key from before the take-over can be of any kind. The card shows its public key in the form of the card, so the digest
// has to be that of the same key.
func TestThePublicKeysOfACertificate(t *testing.T) {
	for name, config := range map[string]*packet.Config{
		"RSA":     {Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048},
		"Ed25519": {Algorithm: packet.PubKeyAlgoEdDSA},
		"P-256":   {Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256},
		"P-521":   {Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP521},
	} {
		config.DefaultHash = crypto.SHA512
		e, err := openpgp.NewEntity("Quokka", "", "quokka@example.org", config)
		if err != nil {
			t.Fatal(err)
		}
		var cert bytes.Buffer
		if err := e.Serialize(&cert); err != nil {
			t.Fatal(err)
		}
		got, err := publicsIn("trust/1-aa/x.pgp", cert.Bytes())
		if err != nil || len(got) != 1+len(e.Subkeys) {
			t.Fatalf("%s: %d keys, %v", name, len(got), err)
		}
		for i, k := range append([]*packet.PublicKey{e.PrimaryKey}, e.Subkeys[0].PublicKey) {
			if got[i].print != hex.EncodeToString(k.Fingerprint) || got[i].sum == "" || got[i].sum != files.Digest(got[i].der) {
				t.Errorf("%s, key %d: %+v", name, i, got[i])
			}
			if _, err := x509.ParsePKIXPublicKey(got[i].der); err != nil {
				t.Errorf("%s, key %d: %v", name, i, err)
			}
		}
		if name == "RSA" || name == "Ed25519" {
			want, err := publicOfKey(standard(t, e.PrimaryKey))
			if err != nil || got[0].sum != want.sum {
				t.Errorf("%s: another key than that of the packet, %v", name, err)
			}
		}
		if _, err := publicsIn("trust/1-aa/x.pgp", cert.Bytes()[:cert.Len()-3]); err == nil {
			t.Errorf("%s: a certificate that was cut is read", name)
		}
	}
}

func TestAPublicKeyOfEachCurve(t *testing.T) {
	x, err := ecdh.X25519().NewPublicKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	want, err := publicOfKey(x)
	if err != nil {
		t.Fatal(err)
	}
	if got := publicOfNumbers("x25519:" + string(x.Bytes())); got.sum != want.sum {
		t.Errorf("X25519 gives %+v", got)
	}
	for _, text := range []string{"", "ec:", "ec:\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x04\x01", "ed25519:1", "x25519:1", "rsa:", "rsa:\x00\x08", "rsa:\x00\x08\x0f\x00\x02\x03x", "new:1"} {
		if got := publicOfNumbers(text); got.sum != "" || got.der != nil {
			t.Errorf("%q gives %+v", text, got)
		}
	}
}

// Every file of a bundle is of a kind that is known, or it is an error: never a file that holds no key.
func TestAFileOfAnotherKind(t *testing.T) {
	block := func(kind string, data []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}) }
	for name, data := range map[string][]byte{
		"roots/A/new.bin":                 {1},
		"roots/A/recovery-pair.json":      []byte("{}"),
		"roots/A/recovery.pub.pem":        nil,
		"roots/A/attestation/slot-82.pem": block("CERTIFICATE", []byte{1}),
		"roots/A/attestation/slot-83.pem": block("PUBLIC KEY", []byte{1}),
		"requests/a/a.pem":                block("CERTIFICATE REQUEST", []byte{1}),
		"trust/1-aa/new.pem":              block("NEW KEY", []byte{1}),
		"trust/1-aa/keyring.gpg":          {1},
	} {
		if got, err := publicsIn(name, data); err == nil {
			t.Errorf("%s: %+v and no error", name, got)
		}
	}
	if _, err := publicsIn("trust/1-aa/new.bin", nil); !errors.Is(err, errUnknownFile) {
		t.Errorf("a new file: %v", err)
	}
	if got, err := publicsIn("trust/1-aa/crl-A.pem", block("X509 CRL", []byte{1})); err != nil || len(got) != 0 {
		t.Errorf("a CRL: %+v, %v", got, err)
	}
	if _, err := publicOfKey("no key"); err == nil {
		t.Error("a text has the form of a key")
	}
}
