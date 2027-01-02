package cardfacts

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/trustset"
)

// public is a public key that stands in a file of a bundle.
type public struct {
	// der is the DER SubjectPublicKeyInfo, and sum its digest. Both are empty for an OpenPGP key of a kind that has none
	// here: then only print tells it.
	der []byte
	sum string
	// print is the OpenPGP fingerprint in hexadecimal digits, "" for a key that has none.
	print string
}

func publicOf(der []byte) public { return public{der: der, sum: files.Digest(der)} }

func publicOfKey(key any) (public, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return public{}, err
	}
	return publicOf(der), nil
}

// errUnknownFile says that a file is of no kind that this package knows.
var errUnknownFile = errors.New("a file of a kind that this version of ritueel does not know")

// keyless are the files that hold no public key of a bundle, by their names, and keylessEnds by their last characters.
// card.pem is the certificate of the maker of a card. An armoured certificate stands beside the same one in binary form.
var (
	keyless = map[string]bool{files.RootJSONFile: true, "card.pem": true, "result.json": true,
		trustset.RootListFile: true, trustset.RootListJWSFile: true}
	keylessEnds = []string{files.CloudKeyFile, files.CloudPolicyFile, files.CloudReplicaPolicyFile, personalset.ArmouredExt}
)

// publicsIn are the public keys in a file of roots/, trust/ or requests/.
func publicsIn(name string, data []byte) ([]public, error) {
	base := path.Base(name)
	if keyless[base] {
		return nil, nil
	}
	for _, end := range keylessEnds {
		if strings.HasSuffix(base, end) {
			return nil, nil
		}
	}
	switch {
	case base == path.Base(files.RecoveryPairPath("A")), base == files.SoftwarePublicFile:
		pair, err := recoverypair.ParsePair(data)
		if err != nil {
			return nil, err
		}
		point, err := ecdh.P384().NewPublicKey(pair.P384)
		if err != nil {
			return nil, err
		}
		k, err := publicOfKey(point)
		return []public{k}, err
	case strings.HasSuffix(base, ".pem"):
		return publicsInPEM(data)
	case strings.HasSuffix(base, personalset.CertificateExt), base == trustset.KeyringFile:
		return publicsInPackets(data)
	}
	return nil, errUnknownFile
}

func publicsInPEM(data []byte) ([]public, error) {
	var out []public
	blocks := 0
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		blocks++
		var der []byte
		switch block.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, err
			}
			der = c.RawSubjectPublicKeyInfo
		case "CERTIFICATE REQUEST":
			c, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				return nil, err
			}
			der = c.RawSubjectPublicKeyInfo
		case "PUBLIC KEY":
			if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
				return nil, err
			}
			der = block.Bytes
		case "X509 CRL":
			continue
		default:
			return nil, fmt.Errorf("a block %+q, which this version of ritueel does not know", block.Type)
		}
		out = append(out, publicOf(der))
	}
	if blocks == 0 {
		return nil, errors.New("it holds no certificate and no key")
	}
	return out, nil
}

// publicsInPackets are the main keys and the subkeys of OpenPGP packets.
func publicsInPackets(data []byte) ([]public, error) {
	const tagPublicKey, tagSubkey = 6, 14
	numbers, err := openpgp.KeyMaterials(data)
	if err != nil {
		return nil, err
	}
	var out []public
	r := packet.NewOpaqueReader(bytes.NewReader(data))
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if p.Tag != tagPublicKey && p.Tag != tagSubkey {
			continue
		}
		if len(out) == len(numbers) {
			return nil, errors.New("its keys cannot be counted")
		}
		k := publicOfNumbers(numbers[len(out)])
		if parsed, err := p.Parse(); err == nil {
			if pk, ok := parsed.(*packet.PublicKey); ok {
				k.print = hex.EncodeToString(pk.Fingerprint)
			}
		}
		if k.sum == "" && k.print == "" {
			return nil, errors.New("it holds a key that cannot be read")
		}
		out = append(out, k)
	}
	if len(out) != len(numbers) {
		return nil, errors.New("its keys cannot be counted")
	}
	return out, nil
}

// The curves of NIST by their object identifiers as OpenPGP writes them, with the length before them.
var nistCurves = map[string]elliptic.Curve{
	"\x08\x2a\x86\x48\xce\x3d\x03\x01\x07": elliptic.P256(),
	"\x05\x2b\x81\x04\x00\x22":             elliptic.P384(),
	"\x05\x2b\x81\x04\x00\x23":             elliptic.P521(),
}

// publicOfNumbers is the key of one value of [openpgp.KeyMaterials]. It is empty for a kind that has no form here.
func publicOfNumbers(text string) public {
	kind, numbers, _ := strings.Cut(text, ":")
	var key any
	switch kind {
	case "ec":
		for oid, curve := range nistCurves {
			if point, ok := strings.CutPrefix(numbers, oid); ok {
				if k, err := ecdsa.ParseUncompressedPublicKey(curve, []byte(point)); err == nil {
					key = k
				}
			}
		}
	case "ed25519":
		if len(numbers) == ed25519.PublicKeySize {
			key = ed25519.PublicKey(numbers)
		}
	case "x25519":
		if k, err := ecdh.X25519().NewPublicKey([]byte(numbers)); err == nil {
			key = k
		}
	case "rsa":
		n, rest, ok := number([]byte(numbers))
		e, end, ok2 := number(rest)
		if ok && ok2 && len(end) == 0 && e.IsInt64() && e.Int64() > 1 && e.Int64() < 1<<31 {
			key = &rsa.PublicKey{N: n, E: int(e.Int64())}
		}
	}
	if key == nil {
		return public{}
	}
	k, err := publicOfKey(key)
	if err != nil {
		return public{}
	}
	return k
}

// number takes one number of OpenPGP from data: its length in bits in two bytes, then its bytes.
func number(data []byte) (n *big.Int, rest []byte, ok bool) {
	if len(data) < 2 {
		return nil, nil, false
	}
	size := (int(data[0])<<8 + int(data[1]) + 7) / 8
	if size == 0 || len(data) < 2+size {
		return nil, nil, false
	}
	return new(big.Int).SetBytes(data[2 : 2+size]), data[2+size:], true
}
