package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is what the run that adds a root key to a company's root has beside the run of a birth (company_run.go): the
// cards of the root keys that the company has. Each is proven before anything is made, vouches for the new key or not, and
// signs the next root list. Nothing on such a card changes.

// oldRootCard is the card of a root key that the company has.
type oldRootCard struct {
	// key names the card: its label, card, serial number and row, and nothing else.
	key    files.CompanyKeyPlan
	number uint32
	// spki are the public keys that its row must hold by purpose, and pin and fingerprint name them.
	spki             map[string][]byte
	pin, fingerprint string
	// secret is the PIN of the card, from its proof on. release wipes it.
	secret []byte
}

// runCompanyAdd is apply of the plan that adds a root key. Every fault from the attempt on is a [*StoppedError].
func (r *run) runCompanyAdd() (*Done, error) {
	return r.runCompanyKeys(kindCompanyAdd)
}

// takeOld takes the cards of the root keys that the company has from the newest trust set. A PIN that was typed stays.
func (s *companyRun) takeOld() error {
	s.set = s.due.set
	for i, k := range s.add.Signers {
		seat := files.CompanyKeyPlan{Label: k.Label, Card: k.Card, Serial: k.CardSerial, Row: k.Row}
		_, number, err := serialOfCompanyCard(seat, "nothing was written")
		if err != nil {
			return err
		}
		held, err := readCompanyOld(s.set.oldInput(k.Label))
		if err != nil {
			return fmt.Errorf("the newest trust set cannot be read for a new root key, and nothing was written: %w", err)
		}
		cert, err := x509.ParseCertificate(held.certs[held.at])
		if err != nil {
			return ownErr(err, "the certificate of %s does not parse", jsonset.EscapeExact(k.Label))
		}
		if i == len(s.old) {
			s.old = append(s.old, &oldRootCard{})
		}
		o := s.old[i]
		o.key, o.number, o.pin, o.fingerprint = seat, number, k.X509, k.OpenPGP
		o.spki = map[string][]byte{port.PurposeX509Root: cert.RawSubjectPublicKeyInfo}
		if s.add.CertificateOnly {
			continue
		}
		if o.spki[port.PurposeOpenPGPPrimary], err = x509.MarshalPKIXPublicKey(held.primaries[held.at].PublicKey()); err != nil {
			return ownErr(err, "the public key of the primary of %s does not read", jsonset.EscapeExact(k.Label))
		}
	}
	return nil
}

// left is what a refusal of an old card leaves untouched: from the attempt on, files of the ceremony stand.
func (s *companyRun) left() string {
	if s.attempt == notWritten {
		return companyPrepNothing + ", and nothing was written"
	}
	return "nothing on this card changes"
}

// proveOld proves the card of each root key that the company has, before anything of the new key is asked for.
func (s *companyRun) proveOld() error {
	for _, o := range s.old {
		if err := s.proveOldCard(o); err != nil {
			return err
		}
	}
	return nil
}

// proveOldCard holds one card to its keys, asks for its PIN once, gives it to the card and asks for the signer of each key
// without signing. A card that is not there is refused with root-absent: every root key signs the next root list.
func (s *companyRun) proveOldCard(o *oldRootCard) error {
	name := jsonset.EscapeExact(o.key.Card)
	if _, err := s.prep.bring(s.ctx, o.key, s.left()); err != nil {
		var refusal *RefusedError
		if errors.As(err, &refusal) && slices.Equal(refusal.Reasons, []string{ReasonCardUnknown}) {
			return refused(ReasonRootAbsent, "%s; every root key of the company signs the next root list, so none can be added without the card of the key %s: "+
				"plug it in and run apply again; if it is lost, revoke its key first, with ritueel revoke", refusal.Msg, jsonset.EscapeExact(o.key.Label))
		}
		return err
	}
	purposes := []string{port.PurposeOpenPGPPrimary, port.PurposeX509Root}
	if s.add.CertificateOnly {
		purposes = purposes[1:]
	}
	// a card that would refuse does so before the person is asked
	for _, p := range purposes {
		if err := s.openOld(s.ctx, o, p); err != nil {
			return err
		}
	}
	s.endSigning()
	pin, err := s.askRootPIN(s.ctx, name, func() ([]byte, error) { return s.input.Prompts.PIN(s.ctx, o.key.Card, o.key.Serial) }, s.console.Err, s.left())
	if err != nil {
		return err
	}
	o.secret = pin
	// the person took time, and the card may have been used since
	for _, p := range purposes {
		if _, err := s.signerOfOld(s.ctx, o, p, func() {}); err != nil {
			return err
		}
	}
	s.endSigning()
	s.console.Err("done: the root card %s is proven, and nothing was changed on it", name)
	return nil
}

// openOld opens an old card for the key of a purpose and holds it to its serial number, the firmware of the policy, the
// tries of the PIN and the key of the newest trust set. It sends nothing secret.
func (s *companyRun) openOld(ctx context.Context, o *oldRootCard, purpose string) error {
	name, serial := jsonset.EscapeExact(o.key.Card), jsonset.EscapeExact(o.key.Serial)
	end := "; " + s.left()
	open := s.input.Old
	if open == nil {
		open = func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Purpose: purpose, Job: rootcard.JobSign})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	s.endSigning()
	var card RootSignCard
	if err := guardCard(func() (e error) { card, e = open(ctx, o.number, int(o.key.Row), purpose); return e }); err != nil {
		return rootCardRefusal(name, o.key.Serial, err, s.left())
	}
	if isNilValue(card) {
		return ownf("the root card %s was not opened%s", name, end)
	}
	s.sign = card
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(ctx); return e }); err != nil {
		return rootCardRefusal(name, o.key.Serial, err, s.left())
	}
	var v openpgpapp.Firmware
	_, ferr := fmt.Sscanf(st.Firmware, "%d.%d.%d", &v.Major, &v.Minor, &v.Patch)
	at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Row == int(o.key.Row) && x.Column == purpose })
	switch {
	case st.Serial != o.number:
		return refused(ReasonCardUnknown, "the card that was opened for the root card %s, serial %s, is not that card%s", name, serial, end)
	case ferr != nil || olderThan(v, s.set.minFirmware):
		return refused(ReasonFirmwareOld, "the firmware of the root card %s is older than the policy of the bundle asks for%s", name, end)
	case at < 0 || st.Slots[at].Key != rootcard.Yes || !bytes.Equal(st.Slots[at].SPKI, o.spki[purpose]):
		return refused(ReasonCardUnknown, "the slot of the %s in row %d of the root card %s does not hold the key of the newest trust set%s",
			companyKind(purpose), o.key.Row, name, end)
	case st.PIN.TriesLeft < files.MainKeyPINTries:
		return rootCardRefusal(name, o.key.Serial, rootcard.ErrTriesLow, s.left())
	}
	return nil
}

// signerOfOld opens an old card for the key of a purpose, gives it its PIN once and returns the signer of that key.
func (s *companyRun) signerOfOld(ctx context.Context, o *oldRootCard, purpose string, touch func()) (signer crypto.Signer, err error) {
	name := jsonset.EscapeExact(o.key.Card)
	if err := s.openOld(ctx, o, purpose); err != nil {
		return nil, err
	}
	if err := guardCard(func() error { return s.sign.Unlock(ctx, o.secret) }); err != nil {
		return nil, rootPINRefusal(name, err, s.left())
	}
	if err := guardCard(func() (e error) { signer, e = s.sign.Signer(ctx, o.spki[purpose], touch); return e }); err != nil {
		return nil, ownErr(err, "the root card %s gave no signer for its %s: %s", name, companyKind(purpose), causeText(err))
	}
	return signer, nil
}

// oldCard is the card of the label among those of the root keys that the company has, or nil.
func (s *companyRun) oldCard(label string) *oldRootCard {
	if i := slices.IndexFunc(s.old, func(o *oldRootCard) bool { return o.key.Label == label }); i >= 0 {
		return s.old[i]
	}
	return nil
}

// oldSigner is [companyRun.signer] for the key of an old card. The new card is held to its snapshot before it is taken out.
func (s *companyRun) oldSigner(ctx context.Context, o *oldRootCard, purpose string) (crypto.Signer, error) {
	s.endSigning()
	if s.signing >= 0 {
		if err := s.checkSigned(ctx, s.signing); err != nil {
			return nil, err
		}
		s.signing = -1
	}
	if _, err := s.prep.bring(ctx, o.key, ""); err != nil {
		return nil, err
	}
	if err := s.prep.stands(); err != nil {
		return nil, err
	}
	return s.signerOfOld(ctx, o, purpose, func() { s.sayTouch(o.key) })
}

// addKey makes the signatures of the ceremony that adds the key of the birth: [CompanyAddIn] on the newest trust set.
func (s *companyRun) addKey(in CompanyMakeIn) (*CompanyMade, error) {
	label := s.add.Key.Label
	add := s.due.addIn(in.Time, in.LastRecordSHA256, in.Serials[label], plannedSerial(s.add.CrossSerial))
	add.Attested, add.Recovery = in.Attested, in.Recovery[label]
	add.Signer, add.Before, add.After = in.Signer, in.Before, in.After
	return AddCompanyKey(s.ctx, add)
}

// vouchesMade are the digests of the vouches for the new key, as its root.json names them. A certificate root has the
// cross-certificate alone.
func (s *companyRun) vouchesMade() (*files.Vouches, error) {
	vouch, cross, _ := companyVouchNames(s.add.Key.Label, s.add.VouchedBy)
	digest := map[string]string{}
	for _, f := range s.made.Files {
		if name, ok := strings.CutPrefix(f.Path, s.made.SetDir+"/"); ok {
			digest[name] = files.Digest(f.Data)
		}
	}
	if (digest[vouch] == "") != s.add.CertificateOnly || digest[cross] == "" {
		return nil, ownf("the trust set does not hold the vouches for the key %s", jsonset.EscapeExact(s.add.Key.Label))
	}
	return &files.Vouches{OpenPGPSHA256: digest[vouch], X509SHA256: digest[cross]}, nil
}

// listLabels are the labels of the keys that sign the root list of this ceremony, in label order: the second key of a birth,
// and every key of the company when one is added.
func (s *companyRun) listLabels() []string {
	if s.add == nil {
		return []string{s.birth.Keys[1].Label}
	}
	return slices.Sorted(slices.Values(append(companyAddLabels(s.add), s.add.Key.Label)))
}

// publishAddedWords says what to publish, and to whom.
func (s *companyRun) publishAddedWords() string {
	d := s.made.SetDir
	extras := s.add.SetFiles()[len(companySetNames(s.add.CertificateOnly)):]
	keys := fmt.Sprintf("%s/%s (the OpenPGP keys), ", d, trustset.KeyringFile)
	if s.add.CertificateOnly {
		keys = ""
	}
	return fmt.Sprintf("publish %s/%s (the CA bundle), %s/%s and %s/%s (the root list), %sand the revocation lists and the vouches of the same set, %s, "+
		"to every host and user that trusts the company root; a host that holds the old list takes the new one with ritueel verify root-list, and trusts the key %s only then",
		d, trustset.CABundleFile, d, trustset.RootListFile, d, trustset.RootListJWSFile, keys, strings.Join(extras, ", "), jsonset.EscapeExact(s.add.Key.Label))
}

// stoppedAddWords are what a stop of the adding of a root key says beside the words of a stopped birth.
func (s *companyRun) stoppedAddWords() string {
	if s.add == nil || s.record == written {
		return ""
	}
	var labels []string
	for _, o := range s.old {
		labels = append(labels, jsonset.EscapeExact(o.key.Label))
	}
	words := "the root keys " + strings.Join(labels, " and ") + " lost nothing, and the root of the company works as before"
	if s.attempt != notWritten {
		words += "; a label is never used again: give the new key another label than " + jsonset.EscapeExact(s.add.Key.Label) + " in root_keys of ritueel.yaml after the close"
	}
	return words
}
