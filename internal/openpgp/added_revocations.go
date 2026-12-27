package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// AddedSubkeyRevocation is one subkey revocation that a certificate holds and the certificate before it does not.
type AddedSubkeyRevocation struct {
	// Subkey is the fingerprint of the subkey, and Reason the reason code of the signature.
	Subkey string
	Reason uint8
	// SHA256 is the digest of the signature packet.
	SHA256 [sha256.Size]byte
}

// AddedSubkeyRevocations says which subkey revocations after holds and before does not. It refuses with an [ErrMerge] a
// pair that differs by anything else: a packet that is gone, moved or changed, another packet that is new, a revocation
// that does not count, or one of a subkey that was revoked before.
func AddedSubkeyRevocations(before, after []byte) ([]AddedSubkeyRevocation, error) {
	differs := func() ([]AddedSubkeyRevocation, error) {
		return nil, fail(ErrMerge, "the certificate differs by more than revocations of subkeys that stood unrevoked")
	}
	read := func(cert []byte) ([]certPacket, *ForeignKey, error) {
		own, _, err := SplitCertifications(cert)
		if err != nil {
			return nil, nil, err
		}
		k, err := ReadForeignCertificate(own, HeldDigest{sum: sha256.Sum256(own)})
		if err != nil {
			return nil, nil, err
		}
		pkts, err := certPackets(cert)
		return pkts, k, err
	}
	old, oldKey, err := read(before)
	if err != nil {
		return differs()
	}
	now, nowKey, err := read(after)
	if err != nil {
		return differs()
	}
	var out []AddedSubkeyRevocation
	subkey, i := "", 0
	for _, p := range now {
		if i < len(old) && bytes.Equal(p.raw, old[i].raw) {
			i++
		} else {
			if p.tag != tagSignature || subkey == "" {
				return differs()
			}
			a, err := splitSig(p.body)
			if err != nil || a.sigType != sigSubkeyRevoke {
				return differs()
			}
			out = append(out, AddedSubkeyRevocation{Subkey: subkey, SHA256: sha256.Sum256(p.raw)})
			continue
		}
		if p.tag == tagSubkey {
			fp, err := foreignFingerprint(p.body)
			if err != nil {
				return differs()
			}
			subkey = hex.EncodeToString(fp)
		}
	}
	if i != len(old) || len(out) == 0 {
		return differs()
	}
	for n := range out {
		fp := out[n].Subkey
		was := slices.IndexFunc(oldKey.Subkeys, func(s ForeignSubkey) bool { return s.Fingerprint == fp })
		is := slices.IndexFunc(nowKey.Subkeys, func(s ForeignSubkey) bool { return s.Fingerprint == fp })
		if was < 0 || is < 0 || oldKey.Subkeys[was].Revoked || !nowKey.Subkeys[is].Revoked ||
			slices.ContainsFunc(out[:n], func(o AddedSubkeyRevocation) bool { return o.Subkey == fp }) {
			return differs()
		}
		i := slices.IndexFunc(nowKey.Subkeys[is].Signatures, func(s ForeignSignature) bool {
			return s.Type == sigSubkeyRevoke && s.Status.Counts() && s.HasReason
		})
		if i < 0 {
			return differs()
		}
		out[n].Reason = nowKey.Subkeys[is].Signatures[i].Reason
	}
	return out, nil
}
