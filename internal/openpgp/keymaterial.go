package openpgp

// IsSubkeyBinding tells whether pkt is one version 4 signature packet of the type of a subkey binding (0x18). It
// verifies nothing.
func IsSubkeyBinding(pkt []byte) bool {
	tag, body, rest, err := splitPacket(pkt)
	return err == nil && tag == tagSignature && len(rest) == 0 && len(body) > 1 && body[0] == 4 && body[1] == sigSubkeyBinding
}

// KeyMaterials gives, for each public key and public subkey packet of data in its order, what tells its key from
// another: the algorithm and the public numbers. The creation time is left out, so the same key with another one gives
// the same value. data is whole packets, as a certificate or a binding file holds them. It verifies nothing. Data
// that does not split into packets, or a key packet that holds no numbers, is an [ErrCertification], and nothing is
// returned with an error.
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
		out = append(out, string(keyMaterial(p.body)))
	}
	return out, nil
}
