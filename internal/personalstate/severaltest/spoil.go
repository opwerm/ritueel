package severaltest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"math/bits"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// The ways in which [Renewal.Bad] spoils a new signature.
const (
	// BadDamaged changes the last byte of the signature.
	BadDamaged = "damaged"
	// BadForged keeps what the signature says, its issuer too, and puts the signature of another key over the same
	// digest in its place.
	BadForged = "forged"
	// BadBackSignature puts the back-signature of another subkey into a binding. The binding itself still verifies.
	BadBackSignature = "back-signature"
	// BadNothing writes the packet again with what it says. It is the control of the two ways that build a packet:
	// the history takes it.
	BadNothing = "nothing"
)

// recorder is a signer that remembers what it was asked to sign.
type recorder struct {
	key     *ecdsa.PrivateKey
	digests *[][]byte
}

func (r recorder) Public() crypto.PublicKey { return &r.key.PublicKey }

func (r recorder) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	*r.digests = append(*r.digests, bytes.Clone(digest))
	return r.key.Sign(rnd, digest, opts)
}

// sigParts are the parts of the body of a version 4 signature.
type sigParts struct {
	head             []byte // version, type, algorithms and the hashed area with its length
	unhashed         []byte // without its length
	left, signatures []byte // the two left bytes of the digest, and the values
}

func (b *Bundle) parts(sig []byte) sigParts {
	b.t.Helper()
	p, err := packet.NewOpaqueReader(bytes.NewReader(sig)).Next()
	c := must(b, p, err).Contents
	h := 6 + int(binary.BigEndian.Uint16(c[4:6]))
	u := h + 2 + int(binary.BigEndian.Uint16(c[h:h+2]))
	return sigParts{head: c[:h], unhashed: c[h+2 : u], left: c[u : u+2], signatures: c[u+2:]}
}

func (p sigParts) packet() []byte {
	body := append([]byte(nil), p.head...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(p.unhashed)))
	body = append(append(append(body, p.unhashed...), p.left...), p.signatures...)
	out := []byte{0xC2} // a signature packet in the new format
	if n := len(body); n < 192 {
		out = append(out, byte(n))
	} else {
		n -= 192
		out = append(out, byte(n>>8)+192, byte(n))
	}
	return append(out, body...)
}

func mpi(n *big.Int) []byte {
	raw := n.Bytes()
	bitLen := (len(raw)-1)*8 + bits.Len8(raw[0])
	return append(binary.BigEndian.AppendUint16(nil, uint16(bitLen)), raw...)
}

// forged is the signature sig with the values that another key signs over the digest of it.
func (b *Bundle) forged(sig []byte, digests [][]byte) []byte {
	b.t.Helper()
	p := b.parts(sig)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	other = must(b, other, err)
	for _, d := range digests {
		if bytes.HasPrefix(d, p.left) {
			r, s, err := ecdsa.Sign(rand.Reader, other, d)
			r = must(b, r, err)
			p.signatures = append(mpi(r), mpi(s)...)
			return p.packet()
		}
	}
	b.t.Fatal("no digest was signed for the signature")
	return nil
}

// embedded returns the places of the data of the back-signature in the unhashed area: the start of its subpacket, the
// start of its data and its end. ok is false when there is none.
func embedded(area []byte) (at, data, end int, ok bool) {
	for i := 0; i < len(area); {
		n, k := int(area[i]), 1
		switch {
		case n == 255:
			n, k = int(binary.BigEndian.Uint32(area[i+1:])), 5
		case n >= 192:
			n, k = (n-192)<<8+int(area[i+1])+192, 2
		}
		if area[i+k]&0x7F == 32 {
			return i, i + k + 1, i + k + n, true
		}
		i += k + n
	}
	return 0, 0, 0, false
}

// withBackSignature is the signature with the parts p, with back in the place of the subpacket from at to end.
func withBackSignature(p sigParts, at, end int, back []byte) []byte {
	sub := []byte{}
	if n := len(back) + 1; n < 192 {
		sub = append(sub, byte(n))
	} else {
		n -= 192
		sub = append(sub, byte(n>>8)+192, byte(n))
	}
	sub = append(append(sub, 32), back...)
	unhashed := append(append([]byte(nil), p.unhashed[:at]...), sub...)
	p.unhashed = append(unhashed, p.unhashed[end:]...)
	return p.packet()
}

// repacked is the signature sig built again from its parts.
func (b *Bundle) repacked(sig []byte) []byte {
	b.t.Helper()
	p := b.parts(sig)
	if at, data, end, ok := embedded(p.unhashed); ok {
		return withBackSignature(p, at, end, p.unhashed[data:end])
	}
	return p.packet()
}

// otherBackSignature is the binding sig with the back-signature of a binding of cert that embeds another one.
func (b *Bundle) otherBackSignature(sig, cert []byte) []byte {
	b.t.Helper()
	p := b.parts(sig)
	at, data, end, ok := embedded(p.unhashed)
	if !ok {
		b.t.Fatal("the binding embeds no back-signature")
	}
	r := packet.NewOpaqueReader(bytes.NewReader(cert))
	// A renewal embeds the back-signature of a subkey again byte for byte, so other bytes are of another subkey.
	mine := p.unhashed[data:end]
	for {
		op, err := r.Next()
		if err != nil {
			b.t.Fatal("no other binding embeds a back-signature")
		}
		if op.Tag != 2 || op.Contents[1] != 0x18 {
			continue
		}
		var buf bytes.Buffer
		if err := op.Serialize(&buf); err != nil {
			b.t.Fatal(err)
		}
		o := b.parts(buf.Bytes())
		_, from, to, ok := embedded(o.unhashed)
		if !ok || bytes.Equal(o.unhashed[from:to], mine) {
			continue
		}
		return withBackSignature(p, at, end, o.unhashed[from:to])
	}
}

// spoil keeps the bytes of the signature sig, spoiled in the way how, in the place of the good ones.
func (b *Bundle) spoil(how string, sig, cert []byte, digests [][]byte) {
	b.t.Helper()
	b.good = bytes.Clone(sig)
	switch how {
	case BadForged:
		b.bad = b.forged(sig, digests)
	case BadBackSignature:
		b.bad = b.otherBackSignature(sig, cert)
	case BadNothing:
		b.bad = b.repacked(sig)
	default:
		b.bad = bytes.Clone(sig)
		b.bad[len(b.bad)-1] ^= 1
	}
}
