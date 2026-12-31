package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// This file takes a day-to-day key that only a copy on a server has into the person's own certificate (record 0021,
// rule 13). The main key bound the key long ago, so nothing is signed here. What goes in is what the reader of this
// package wrote after it verified it: the subkey packet and the signatures of the main key on it. A user ID, a
// photograph, a signature of another key and an unhashed extra of the copy never get this far.

// FoundSubkey is one subkey of a copy with the signatures of the main key on it.
type FoundSubkey struct {
	Fingerprint string
	// Packets are the subkey packet and after it each binding and revocation by the main key that verifies.
	Packets []byte
}

// SHA256 is the digest of the packets. A plan names a found key by it.
func (f FoundSubkey) SHA256() [sha256.Size]byte { return sha256.Sum256(f.Packets) }

// Found gives the packets of a subkey of the copy. The answer is false for a subkey that the copy does not show with a
// good binding.
func (k *ServedKey) Found(fingerprint string) (FoundSubkey, bool) {
	packets := k.found[fingerprint]
	return FoundSubkey{Fingerprint: fingerprint, Packets: bytes.Clone(packets)}, len(packets) > 0
}

// FoundSubkeysBlock writes the named subkeys of the copies of one main key as one block of a public key: the main key
// packet, and each subkey with the signatures that any of the copies has. The block has no user ID and nothing else.
// [ReadServedKeys] reads it again.
func FoundSubkeysBlock(copies []*ServedKey, fingerprints []string) ([]byte, error) {
	if len(copies) == 0 || len(fingerprints) == 0 {
		return nil, fail(ErrParams, "there is no copy or no subkey to write")
	}
	main := copies[0].main
	joined := bytes.Clone(main)
	for _, fp := range fingerprints {
		for _, c := range copies {
			if !bytes.Equal(c.main, main) {
				return nil, fail(ErrParams, "the copies are not of one main key")
			}
			joined = append(joined, c.found[fp]...)
		}
	}
	// The reader joins what is there twice, so the block has each subkey and each signature once.
	k, err := ReadPublicCopy(joined)
	if err != nil {
		return nil, err
	}
	out := bytes.Clone(main)
	for _, fp := range fingerprints {
		f, ok := k.Found(fp)
		if !ok {
			return nil, fail(ErrServed, "no copy shows one of the subkeys with a good signature of the main key")
		}
		out = append(out, f.Packets...)
	}
	return ArmourPublicKey(out)
}

// MergeFoundSubkeys puts found subkeys at the end of the certificate of their main key, in the order given. The
// certificate may hold certifications of other keys: every packet that it has stays, byte for byte and in its order.
//
// It refuses with an [ErrMerge] packets that are not one subkey with signatures after it, a fingerprint that is not
// that of the subkey, and a subkey whose key is in the certificate already, with the same bytes or with others: what is
// there is never replaced. The certificate without the certifications of others is read again with the reader of the
// package, which verifies every signature and takes no byte that it would not write.
func MergeFoundSubkeys(cert []byte, found ...FoundSubkey) ([]byte, error) {
	if len(found) == 0 {
		return nil, fail(ErrParams, "there is nothing to merge")
	}
	own, _, err := SplitCertifications(cert)
	if err != nil {
		return nil, err
	}
	k, err := ReadForeignCertificate(own, HeldDigest{sum: sha256.Sum256(own)})
	if err != nil {
		return nil, err
	}
	if err := snapUsable(&k.snap); err != nil {
		return nil, err
	}
	have, err := KeyMaterials(own)
	if err != nil {
		return nil, err
	}
	var add []byte
	for i, f := range found {
		material, err := f.material()
		if err != nil {
			return nil, err
		}
		if slices.Contains(have, material) {
			return nil, fail(ErrMerge, "the key of found subkey %d is in the certificate already", i)
		}
		have = append(have, material)
		add = append(add, f.Packets...)
	}
	merged := slices.Concat(own, add)
	if _, err := ReadForeignCertificate(merged, HeldDigest{sum: sha256.Sum256(merged)}); err != nil {
		return nil, err
	}
	res := slices.Concat(cert, add)
	if err := checkPlaced(res, merged); err != nil {
		return nil, err
	}
	return res, CertExtends(cert, res)
}

// SubkeyIn finds the subkey with a fingerprint in a certificate and reads its packet. It looks at no signature: a revoked subkey is found too. The answer
// is false when the certificate does not hold it, and for a subkey that is not of the profile of [ReadSubkey].
func SubkeyIn(cert []byte, fingerprint string) (*Subkey, bool) {
	pkts, err := certPackets(cert)
	if err != nil {
		return nil, false
	}
	for _, p := range pkts {
		if p.tag != tagSubkey {
			continue
		}
		if sub, err := ReadSubkey(p.raw); err == nil && sub.Fingerprint() == fingerprint {
			return sub, true
		}
	}
	return nil, false
}

// material holds the packets of a found subkey to their form, and gives what tells its key from another.
func (f FoundSubkey) material() (string, error) {
	pkts, err := certPackets(f.Packets)
	if err != nil || len(pkts) < 2 || pkts[0].tag != tagSubkey ||
		slices.ContainsFunc(pkts[1:], func(p certPacket) bool { return p.tag != tagSignature }) {
		return "", fail(ErrMerge, "a found subkey is not one subkey packet with signatures after it")
	}
	if fp, err := foreignFingerprint(pkts[0].body); err != nil || hex.EncodeToString(fp) != f.Fingerprint {
		return "", fail(ErrMerge, "a found subkey is not the one that its fingerprint names")
	}
	materials, err := KeyMaterials(pkts[0].raw)
	if err != nil {
		return "", err
	}
	return materials[0], nil
}

// FoundSubkeyIn finds in a certificate the subkey that was added with packets of this digest: the subkey packet and the
// first signatures after it. A revocation that was made since stands after them. The answer is false when the
// certificate does not hold these bytes.
func FoundSubkeyIn(cert []byte, fingerprint string, digest [sha256.Size]byte) (FoundSubkey, bool) {
	pkts, err := certPackets(cert)
	if err != nil {
		return FoundSubkey{}, false
	}
	for i, p := range pkts {
		if p.tag != tagSubkey {
			continue
		}
		if fp, err := foreignFingerprint(p.body); err != nil || hex.EncodeToString(fp) != fingerprint {
			continue
		}
		f := FoundSubkey{Fingerprint: fingerprint, Packets: bytes.Clone(p.raw)}
		for _, s := range pkts[i+1 : runEnd(pkts, i)] {
			f.Packets = append(f.Packets, s.raw...)
			if f.SHA256() == digest {
				return f, true
			}
		}
	}
	return FoundSubkey{}, false
}
