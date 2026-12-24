package exporttest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the version 4 fingerprint is SHA-1 by definition
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
)

// SubkeyRequest is a request of the type openpgp-subkey for one subkey that was made elsewhere, in software: the two files that a requester writes into
// requests/<stem>/. Its bytes are written here with no code of the package openpgp, so that a mistake of the code under test is not copied into the tests.
type SubkeyRequest struct {
	// Proof and Subkey are the bytes of <stem>.proof.json and <stem>.subkey.pgp.
	Proof, Subkey []byte
	// Fingerprint is the fingerprint of the subkey, 40 lower-case hexadecimal digits, and Key its private key.
	Fingerprint string
	Key         *ecdsa.PrivateKey
}

// Request makes a request for the primary of a binary certificate: a new P-384 subkey made at created, with its back-signature of the same second, for the
// capability sign or authenticate, in the store software.
func Request(t testing.TB, certificate []byte, capability string, created time.Time) *SubkeyRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(certificate))
	if err != nil || len(ents) != 1 {
		t.Fatalf("exporttest: the certificate of a request: %d keys, %v", len(ents), err)
	}
	var primary bytes.Buffer
	if err := ents[0].PrimaryKey.SerializeForHash(&primary); err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	body := binary.BigEndian.AppendUint32([]byte{4}, uint32(created.Unix()))
	body = append(body, 19, 5, 0x2B, 0x81, 0x04, 0x00, 0x22) // ECDSA on P-384
	body = append(body, requestMPI(new(big.Int).SetBytes(point))...)
	hashedBody := append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...)
	fp := sha1.Sum(hashedBody) //nolint:gosec // see the import

	r := &SubkeyRequest{Fingerprint: hex.EncodeToString(fp[:]), Key: key}
	r.Subkey = append(requestPacket(14, body), r.signature(t, 0x19, append(primary.Bytes(), hashedBody...), created)...)
	sum := sha256.Sum256(r.Subkey)
	r.Proof, err = json.Marshal(map[string]any{
		"handoff": 1, "type": "openpgp-subkey", "store": "software", "capabilities": []string{capability},
		"request_sha256": hex.EncodeToString(sum[:]), "primaries": []string{hex.EncodeToString(ents[0].PrimaryKey.Fingerprint)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Sign makes a detached binary signature of a message by the subkey at the time, as the program of the holder of the subkey does.
func (r *SubkeyRequest) Sign(t testing.TB, message []byte, at time.Time) []byte {
	t.Helper()
	return r.signature(t, 0x00, message, at)
}

// signature is the packet of a version 4 signature by the subkey, with SHA-384, over the data: its hashed area holds the creation time and the issuer
// fingerprint, and the other one the issuer key ID.
func (r *SubkeyRequest) signature(t testing.TB, typ byte, data []byte, at time.Time) []byte {
	t.Helper()
	fp, err := hex.DecodeString(r.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	hashed := binary.BigEndian.AppendUint32([]byte{5, 2}, uint32(at.Unix()))
	hashed = append(append(hashed, 22, 33, 4), fp...)
	body := append([]byte{4, typ, 19, 9, 0, byte(len(hashed))}, hashed...)
	h := sha512.New384()
	h.Write(data)
	h.Write(body)
	h.Write(binary.BigEndian.AppendUint32([]byte{4, 0xFF}, uint32(len(body))))
	digest := h.Sum(nil)
	x, y, err := ecdsa.Sign(rand.Reader, r.Key, digest)
	if err != nil {
		t.Fatal(err)
	}
	body = append(append(body, 0, 10, 9, 16), fp[12:]...)
	body = append(body, digest[0], digest[1])
	return requestPacket(2, append(append(body, requestMPI(x)...), requestMPI(y)...))
}

// requestMPI is a number as OpenPGP writes it: the count of its bits and its bytes.
func requestMPI(n *big.Int) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(n.BitLen())), n.Bytes()...)
}

// requestPacket is a packet with a header of the new form and a length of one octet, or of two.
func requestPacket(tag byte, body []byte) []byte {
	out := []byte{0xC0 | tag}
	if n := len(body); n < 192 {
		out = append(out, byte(n))
	} else {
		out = append(out, byte((n-192)>>8)+192, byte(n-192))
	}
	return append(out, body...)
}
