package status

import (
	"cmp"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
)

// NameEncryptionKeyNotInCertificate is a current encryption key, by the name of its backup, that is not an encryption subkey of the certificate of the
// newest trust set: no card takes it, and nothing is said about the cards.
const NameEncryptionKeyNotInCertificate = "encryption-key-not-in-certificate"

// CardKey says of one card whose set-up is complete whether it holds the current encryption key, as the history records it: a fact, not a finding.
type CardKey struct {
	Card, Serial string
	// Waits is true when no load of the current key on the current set-up of the card is recorded.
	Waits bool
}

// inCertificate reports whether the key with the fingerprint is an encryption subkey of the certificate.
func inCertificate(cert []byte, digest, fingerprint string) (bool, error) {
	held, err := openpgp.ParseHeldDigest(digest)
	if err != nil {
		return false, err
	}
	_, _, _, ok, err := openpgp.CertificateEncryptionKey(cert, held, fingerprint, false)
	return ok, err
}

// judgeCards adds what is said of the current encryption key and the cards. A card whose set-up stopped is in [Result.Waiting] instead, and nothing is
// said about its key. The history alone is read: a changed touch setting in a card file is not seen here.
func (r *Result) judgeCards(st *personalstate.State) {
	f := st.Facts
	if f == nil || f.Encryption.Current == nil {
		return
	}
	current := f.Encryption.Current
	ok, err := inCertificate(st.Certificate, st.CertificateSHA256, current.Fingerprint)
	if st.SeveralKeys() {
		// the current encryption key stands under the main key that it was made under, which need not be the active one
		for _, k := range st.MainKeys {
			if found, ferr := inCertificate(k.OwnCertificate, files.Digest(k.OwnCertificate), current.Fingerprint); ferr == nil && found {
				ok, err = true, nil
				break
			}
		}
	}
	if err != nil || !ok {
		r.add(Alert, KindRoot, NameEncryptionKeyNotInCertificate, nil, time.Time{})
		return
	}
	for id, sealed := range f.Cards {
		if sealed.Current == nil || len(sealed.Candidates) > 0 {
			continue
		}
		loaded, ok := f.LoadedOf(id.Name, id.Serial)
		has := ok && loaded.Key.Fingerprint == current.Fingerprint && loaded.SetupGeneration == sealed.Current.Generation
		r.Cards = append(r.Cards, CardKey{Card: id.Name, Serial: id.Serial, Waits: !has})
	}
	slices.SortFunc(r.Cards, func(a, b CardKey) int { return cmp.Or(cmp.Compare(a.Card, b.Card), cmp.Compare(a.Serial, b.Serial)) })
}
