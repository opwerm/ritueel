package ceremony

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
)

// This file is what the make step does more for a birth of one standby key (record 0008, rule 34). The published key,
// on a root card of its own, certifies the new key. One card is open at a time: the PIN of the published key is proven
// and its card closed, then the PIN of the new key's card is proven and that card closed, and only then is the key
// born. After the new key signed, its card is closed and the card of the published key is opened.

// MainKeyCertifierIn is the published key of a birth of one standby. The secret stays the caller's, which wipes it.
type MainKeyCertifierIn struct {
	// Certificate is the .pgp file of the published key in the present trust set, held to the record by the caller.
	Certificate []byte
	PIN         []byte
	// Open opens its root card for its signatures; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (RootSignCard, error)
	// proven is the signer of the published key when the run proved its PIN, and that of the new key's card, before
	// the attempt. Then neither PIN is proven again.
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
	end, err := pki.AddMonths(t, certificationLives)
	if err != nil {
		return ownErr(err, "the end of a certification cannot be computed")
	}
	if e := basis.ExpiryEarliest; !e.IsZero() && e.Before(end) {
		return ownf("the key %s ends before its certification of the new key would: extend it first", want.Label)
	}
	return nil
}

// proveOne proves both PINs before the new key is born, and leaves the card of the new key open for its birth.
func (m *mainMaker) proveOne(ctx context.Context) error {
	c := m.birth.Certifier
	touched := func() {
		m.touched = true
		m.in.Touch(MainKeyTouch{Card: c.Card, Serial: c.Serial, Label: c.Label, Step: "sign",
			N: m.current.N, Kind: m.current.Kind, Subject: m.current.Subject})
	}
	if signer := m.in.Certifier.proven; signer != nil {
		signer.in.Touched, m.root = touched, signer
		if err := m.openBirth(ctx); err != nil {
			return err
		}
		return m.look(ctx)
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
	// the card of the new key is read before it gets its PIN: a card that is not the one of the plan gets none
	if err := m.openBirth(ctx); err != nil {
		return err
	}
	if err := m.look(ctx); err != nil {
		return err
	}
	if err := m.in.Cards[0].Birth.Close(); err != nil {
		return err
	}
	if err := m.provePIN(ctx); err != nil {
		return err
	}
	if err := m.openBirth(ctx); err != nil {
		return err
	}
	// the card may have been changed in between
	return m.look(ctx)
}

func certifierSignatures(sigs []MainKeySignature, label string) (n int) {
	for _, s := range sigs {
		if s.Key == label {
			n++
		}
	}
	return n
}

func (m *mainMaker) openBirth(ctx context.Context) error {
	card := m.keys[0].plan.Card
	c, err := m.in.Cards[0].OpenBirth(ctx)
	if err != nil {
		return ownErr(err, "the root card %s was not opened: %v", card, err)
	}
	if isNilValue(c) {
		return ownf("the root card %s was not opened", card)
	}
	m.in.Cards[0].Birth = c
	return nil
}

// provePIN gives the card of the new key its PIN once, and closes it again.
func (m *mainMaker) provePIN(ctx context.Context) error {
	c, name := m.in.Cards[0], m.keys[0].plan.Card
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
	spki, err := x509.MarshalPKIXPublicKey(m.keys[0].pub)
	if err != nil || bytes.Equal(spki, m.root.spki) {
		return ownErr(err, "the two cards hold one key")
	}
	return nil
}

// certify has the published key certify the new key: the card of the new key is closed first.
func (m *mainMaker) certify(ctx context.Context) error {
	open := m.sign
	m.sign = nil
	for _, c := range open {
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
	if err := m.vouch(ctx, label, fp, issuer, m.certifier, arm, 0); err != nil {
		return err
	}
	return m.root.Close()
}
