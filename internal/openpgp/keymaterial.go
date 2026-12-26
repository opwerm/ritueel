package openpgp

import "bytes"

// IsSubkeyBinding tells whether pkt is one version 4 signature packet of the type of a subkey binding (0x18). It
// verifies nothing.
func IsSubkeyBinding(pkt []byte) bool {
	tag, body, rest, err := splitPacket(pkt)
	return err == nil && tag == tagSignature && len(rest) == 0 && len(body) > 1 && body[0] == 4 && body[1] == sigSubkeyBinding
}

// KeyMaterials gives, for each public key and public subkey packet of data in its order, what tells its key from
// another: the public numbers. The creation time, the algorithm octet and the parameters of ECDH are left out, so one
// key gives one value under each number that OpenPGP has for it: RSA 1, 2 and 3; ECDSA 19 and ECDH 18 on one curve;
// X25519 25 and ECDH 18 on Curve25519; Ed25519 27 and EdDSA 22. data is whole packets, as a certificate or a binding
// file holds them. It verifies nothing. Data that does not split into packets, or a key packet that holds no numbers,
// is an [ErrCertification], and nothing is returned with an error.
func KeyMaterials(data []byte) ([]string, error) {
	pkts, err := certPackets(data)
	if err != nil {
		return nil, fail(ErrCertification, "the data does not split into packets")
	}
	var out []string
	for _, p := range pkts {
		if p.tag != tagPublicKey && p.tag != tagSubkey {
			continue
		}
		if len(p.body) <= 5 {
			return nil, fail(ErrCertification, "a key packet holds no public numbers")
		}
		out = append(out, keyNumbers(p.body[5], p.body[6:]))
	}
	return out, nil
}

// keyNumbers is the value of [KeyMaterials] for the algorithm and what follows it in a key packet. Numbers that do not
// read are compared whole.
func keyNumbers(algo byte, m []byte) string {
	whole := "other:" + string(m)
	switch algo {
	case algoRSA, algoRSAEncrypt, algoRSASign:
		return "rsa:" + string(m)
	case algoECDSA, algoECDH, algoEdDSA:
		if len(m) < 1 || len(m) < 1+int(m[0]) {
			return whole
		}
		curve := m[:1+int(m[0])]
		point, _, err := readMPI(m[len(curve):])
		if err != nil {
			return whole
		}
		// The older form of the two curves of 25519 writes the 32 octets after an octet 0x40.
		if len(point) == 33 && point[0] == 0x40 {
			switch {
			case bytes.Equal(curve, curve25519OID):
				return "x25519:" + string(point[1:])
			case bytes.Equal(curve, ed25519OID):
				return "ed25519:" + string(point[1:])
			}
		}
		return "ec:" + string(curve) + string(point)
	case algoX25519:
		return "x25519:" + string(m)
	case algoEd25519:
		return "ed25519:" + string(m)
	}
	return whole
}
