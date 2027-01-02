package cardview

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// digest is over the serial number and everything that was read of the card, in a stable form: the order of the
// places as the caller gave them does not count. The tries of the PINs are not in it, because they are not in [Card].
func digest(c Card) [sha256.Size]byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint64(b, uint64(len(v)))
		b = append(b, v...)
	}
	number := func(v uint64) { b = binary.BigEndian.AppendUint64(b, v) }
	put([]byte("ritueel card view 1"))
	number(uint64(c.Serial))
	put([]byte(c.Firmware))
	whole := uint64(0)
	if c.Whole {
		whole = 1
	}
	number(whole)
	for _, t := range []Tri{c.Passkeys, c.PIVBlocked, c.OpenPGPBlocked, c.PasskeysBlocked, c.ConfigLocked, c.FIPS, c.BioMultiProtocol} {
		number(uint64(t))
	}
	for _, places := range [][]Place{c.PIV, c.OpenPGP} {
		var each [][]byte
		for _, p := range places {
			whole := b
			b = nil
			put([]byte(p.ID))
			number(uint64(p.Presence))
			put([]byte(p.Algorithm))
			put(p.Public)
			put(p.Fingerprint)
			put([]byte(p.Origin))
			number(uint64(p.Certificate))
			each = append(each, b)
			b = whole
		}
		slices.SortFunc(each, bytes.Compare)
		number(uint64(len(each)))
		for _, e := range each {
			put(e)
		}
	}
	return sha256.Sum256(b)
}
