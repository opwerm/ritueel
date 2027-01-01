package ceremony

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
)

// This file is what the make step does more for a birth that the published key certifies, on a root card of its own: of
// one standby key (record 0008, rule 34), and of a new pair that replaces the published key (record 0035). The card of
// the published key is never open beside another one: its PIN is proven and it is closed, then the PIN of each new
// key's card is proven and that card closed, and only then is the first key born. After the new keys signed, their cards
// are closed and the card of the published key is opened.

// MainKeyCertifierIn is the published key that certifies a new standby or a new pair. The secret stays the caller's,
// which wipes it.
type MainKeyCertifierIn struct {
	// Certificate is the .pgp file of the published key in the present trust set, held to the record by the caller.
	Certificate []byte
	PIN         []byte
	// Open opens its root card for its signatures; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (RootSignCard, error)
	// proven is the signer of the published key when the run proved its PIN, and that of each new key's card, before
	// the attempt. Then no PIN is proven again.
	proven *RootSigner
}

// Format prints no member: the input holds the PIN.
func (MainKeyCertifierIn) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("ceremony.MainKeyCertifierIn{}"))
}

// certifierPIN gives the signer of the published key the PIN that the caller holds. The signer wipes what it gets.
type certifierPIN []byte

func (p certifierPIN) PIN(context.Context, string, string) ([]byte, error) {
	return slices.Clone([]byte(p)), nil
}

// checkCertifier holds the certificate of the published key to the plan, before a card is asked.
func (m *mainMaker) checkCertifier(b *files.MainKeyBirthPlan) error {
	want, t := b.Certifier, m.in.Plan.Time
	own, _, err := openpgp.SplitCertifications(m.in.Certifier.Certificate)
	if err == nil {
		m.certifier, err = readCertificate(own)
	}
	if err != nil {
		return ownErr(err, "the certificate of the key %s does not read", want.Label)
	}
	m.certifierOwn = own
	if m.certifier.Primary.Fingerprint != want.Fingerprint {
		return ownf("the certificate of the key %s is not of the key of the plan", want.Label)
	}
	basis := m.certifier.SigningBasis()
	if basis.Revoked {
		return ownf("the key %s is revoked and certifies nothing", want.Label)
	}
	if b.NewPair() { // the published key is replaced, so it lives to the end of the overlap, and need not live longer
		day, err := time.Parse(time.DateOnly, b.OverlapUntil)
		if err != nil {
			return ownErr(err, "the day of the overlap does not read")
		}
		if e := basis.ExpiryEarliest; !e.IsZero() && e.Before(day.Add(24*time.Hour)) {
			return ownf("the key %s ends before the overlap is over: write an earlier day in overlap_until", want.Label)
		}
		return nil
	}
	end, err := pki.AddMonths(t, certificationLives)
	if err != nil {
		return ownErr(err, "the end of a certification cannot be computed")
	}
	if e := basis.ExpiryEarliest; !e.IsZero() && e.Before(end) {
		return ownf("the key %s ends before its certification of the new key would: extend it first", want.Label)
	}
	return nil
}

// proveCertifier proves every PIN before a new key is born, that of the published key first, and leaves the cards of the
// new keys open for their births.
func (m *mainMaker) proveCertifier(ctx context.Context) error {
	c := m.birth.Certifier
	touched := func() {
		m.touched = true
		m.in.Touch(MainKeyTouch{Card: c.Card, Serial: c.Serial, Label: c.Label, Step: "sign",
			N: m.current.N, Kind: m.current.Kind, Subject: m.current.Subject})
	}
	if signer := m.in.Certifier.proven; signer != nil {
		signer.in.Touched, m.root = touched, signer
		return m.openBirths(ctx)
	}
	signer, err := NewRootSigner(RootSignerIn{Card: c.Card, Serial: c.Serial, Row: int(c.Row), Certificate: m.certifierOwn,
		MinFirmware: files.RootCardFirmware, Touches: certifierSignatures(m.in.Plan.MainKeySignatures, c.Label),
		Prompts: certifierPIN(m.in.Certifier.PIN), Say: func(string, ...any) {}, Open: m.in.Certifier.Open, Touched: touched})
	if err != nil {
		return err
	}
	m.root = signer
	if err := signer.Prove(ctx); err != nil {
		return err
	}
	// the card of a new key is read before it gets its PIN: a card that is not the one of the plan gets none
	if err := m.openBirths(ctx); err != nil {
		return err
	}
	for i := range m.keys {
		if err := m.in.Cards[i].Birth.Close(); err != nil {
			return err
		}
	}
	for i := range m.keys {
		if err := m.provePIN(ctx, i); err != nil {
			return err
		}
	}
	// a card may have been changed in between, so each is read again
	return m.openBirths(ctx)
}

func certifierSignatures(sigs []MainKeySignature, label string) (n int) {
	for _, s := range sigs {
		if s.Key == label {
			n++
		}
	}
	return n
}

// openBirths opens the card of each new key for its birth, and holds the cards to the plan.
func (m *mainMaker) openBirths(ctx context.Context) error {
	for i, k := range m.keys {
		card := k.plan.Card
		c, err := m.in.Cards[i].OpenBirth(ctx)
		if err != nil {
			return ownErr(err, "the root card %s was not opened: %v", card, err)
		}
		if isNilValue(c) {
			return ownf("the root card %s was not opened", card)
		}
		m.in.Cards[i].Birth = c
	}
	return m.look(ctx)
}

// provePIN gives the card of the new key i its PIN once, and closes it again.
func (m *mainMaker) provePIN(ctx context.Context, i int) error {
	c, name := m.in.Cards[i], m.keys[i].plan.Card
	var card MainKeySignCard
	card, err := c.Sign(ctx)
	if err != nil {
		return ownErr(err, "the root card %s was not opened for the proof of its PIN: %v", name, err)
	}
	if isNilValue(card) {
		return ownf("the root card %s was not opened for the proof of its PIN", name)
	}
	m.sign = append(m.sign, card)
	if err := card.Unlock(ctx, c.PIN); err != nil {
		return ownErr(err, "the root card %s did not take its PIN: %v", name, err)
	}
	m.sign = nil
	return card.Close()
}

// notThePublishedKey refuses a new key that is the key of the published key's card.
func (m *mainMaker) notThePublishedKey() error {
	for _, k := range m.keys {
		spki, err := x509.MarshalPKIXPublicKey(k.pub)
		if err != nil || bytes.Equal(spki, m.root.spki) {
			return ownErr(err, "the two cards hold one key")
		}
	}
	return nil
}

// certify has the published key certify each new key: the cards of the new keys are closed first.
func (m *mainMaker) certify(ctx context.Context) error {
	for len(m.sign) > 0 { // a card that does not close leaves the others to [mainMaker.close]
		c := m.sign[0]
		m.sign = m.sign[1:]
		if err := c.Close(); err != nil {
			return err
		}
	}
	label, fp := m.birth.Certifier.Label, m.birth.Certifier.Fingerprint
	s, err := m.root.Open(ctx)
	if err != nil {
		return err
	}
	gate := &gateSigner{Signer: s, tell: m.in.tell}
	issuer, err := openpgp.NewAdoptedIssuer(m.certifier, gate)
	if err != nil {
		return ownErr(err, "the issuer of the published key was not made")
	}
	arm := func() error {
		gate.armed = true
		return m.root.Next(fmt.Sprintf("signature %d: %s of %s by the key %s", m.current.N, m.current.Kind, m.current.Subject, label))
	}
	for i := range m.keys {
		if err := m.vouch(ctx, label, fp, issuer, m.certifier, arm, i); err != nil {
			return err
		}
	}
	return m.root.Close()
}
