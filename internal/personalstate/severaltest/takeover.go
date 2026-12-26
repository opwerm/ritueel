package severaltest

import (
	"bytes"
	"crypto/rand"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
)

// RevokeKey writes a ceremony that puts the revocation of the born key with the label into its certificate, with the
// reason. While B is revoked and the standby C is not, the sets from then on are those of C, and else those of B.
//
// No version of ritueel writes such a record yet: it takes the word of a revocation of subkeys, which the state reads
// as a set that adds no key.
func (b *Bundle) RevokeKey(label string, reason openpgp.Reason) {
	b.t.Helper()
	k := b.keys[label]
	// dated at the birth, as a revocation that was made ahead is
	made := Adopted.Add(-time.Hour) // the creation time of every key of the bundle
	pkt, err := openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{Key: k.signer, CreationTime: made, CeremonyTime: Born}, reason)
	pkt = must(b, pkt, err)
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.RevocationArmourType, nil)
	w = must(b, w, err)
	n, err := w.Write(pkt)
	must(b, n, err)
	must(b, 0, w.Close())
	r, err := openpgp.ReadKeyRevocation(append(buf.Bytes(), '\n'))
	k.revocation = must(b, r, err)
	b.afterRevocation(label)
}

// Unrevoke writes a ceremony whose trust set no longer holds the revocation of the born key with the label. The set is
// whole and named by its published key; only the sets before it show the revocation.
func (b *Bundle) Unrevoke(label string) {
	b.t.Helper()
	b.keys[label].revocation = nil
	b.afterRevocation(label)
}

func (b *Bundle) afterRevocation(label string) {
	b.t.Helper()
	b.published = "B"
	if b.keys["B"].revocation != nil && b.keys["C"].revocation == nil {
		b.published = "C"
	}
	b.apply(files.ChangeRevokeSubkey, "openpgp/"+label, nil, nil)
}
