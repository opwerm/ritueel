package attest

import (
	"errors"
	"slices"
	"time"
)

// MakersCertificate says one thing: a certificate that was read from a card is the maker's, for one applet.
// It says nothing about any key on the card, and nothing about the card that gave the certificate. The
// certificate is public, and the key behind it can have been replaced or deleted after it left the maker,
// with the certificate left in place; any program can also put a copy of it somewhere else. Only a statement
// about a key that was made on a card proves something about that card ([Bundle.Attest]). So this type holds
// no key and no certificate, and is not an [Attestation]: no caller can pass one for the other.
type MakersCertificate struct {
	applet Applet
}

// Applet is the applet whose pinned intermediates the chain of the certificate passed.
func (m *MakersCertificate) Applet() Applet { return m.applet }

// VerifyToken checks the card's own certificate alone, as one DER certificate that was read from the card
// (for piv the certificate of slot f9, for openpgp the data object FC), at time now. The rule is the one of
// [Bundle.Verify] for a token's certificate: it is a CA with path length 0, and a chain from it through a
// pinned intermediate of the applet, then any shared ones and no others, ends in a pinned root, with every
// certificate valid at now. A certificate that a pinned root signed directly is refused, and so is the
// certificate of a key.
//
// A success says only what [MakersCertificate] says. A refusal is a *[handoff.CodeError] with proof-invalid
// and fixed words, and the result is nil. No bytes at all (a card with no certificate is not asked about),
// a zero now, an unknown applet and a bundle that was not made by [NewBundle] are errors that are not a
// refusal.
func (b *Bundle) VerifyToken(a Applet, der []byte, now time.Time) (*MakersCertificate, error) {
	group, err := b.group(a, now)
	if err != nil {
		return nil, err
	}
	if len(der) == 0 {
		return nil, errors.New("attest: no certificate")
	}
	token, err := parseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := checkToken(token); err != nil {
		return nil, err
	}
	chains, err := b.chains(token, group, now)
	if err != nil {
		return nil, err
	}
	for _, chain := range chains {
		// The certificate that signed the card's must be of the applet's group, as in [Bundle.Verify].
		if len(chain) >= 3 && slices.ContainsFunc(group, chain[1].Equal) {
			return &MakersCertificate{applet: a}, nil
		}
	}
	return nil, refuse("the chain does not pass through a pinned intermediate of the applet")
}
