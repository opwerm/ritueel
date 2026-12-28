package ceremony_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/handoff/evidence/openpgpcard"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The kit of the tests of a run in which a card makes keys. The names start with cd. The card is the model of package openpgpcardtest, and its
// attestations are those of the made-up maker of package attesttest: the model's own certificates chain to no maker.

const (
	cdUserPIN = "zq7xw4"
	// cdAdminPIN is the PIN that the sealed file of a set-up of the kit holds, of the form of one that a set-up makes.
	cdAdminPIN = "vk3jhn9pvk3jhn9pvk3jhn9p"
)

// cdCard is a model card with a made-up maker, and what a test changes of it.
type cdCard struct {
	t     testing.TB
	card  *openpgpcardtest.Card
	maker *attesttest.Maker
	// unplug is the number of commands that are answered before the card is pulled out; negative is never.
	unplug int
	// wire is the transport of the last opening.
	wire *openpgpcardtest.Transport
	// opens and asks count the openings and the questions for the user PIN.
	opens, asks int
	user        string
	// openErr and pinErr are what the two inputs of a run answer in place of the card and the PIN.
	openErr, pinErr error
	// sealed are the answers to the question for the passphrase of the sealed file, in order; the last one is given again. sealedAsks holds the
	// path of each question, and noTerminal is a run that cannot ask it.
	sealed     []string
	sealedAsks []string
	noTerminal bool
	// sealedHook runs before each answer, and pinHook before the answer for the user PIN.
	sealedHook, pinHook func()
	// proof changes what the maker writes into the certificate of a new key.
	proof func(f attesttest.CardFields) attesttest.CardFields
	// unreadable makes every read of a public key answer that it is of no known kind.
	unreadable bool
	written    map[openpgpapp.Slot]cdWritten
	// signs counts the signatures, and lost is the one whose answer does not arrive, 0 for none.
	signs, lost int
	// lostErr is what the lost signature answers, nil for data of an unexpected form.
	lostErr error
	// touched counts the waits for a touch, and missed is the one at which nobody touches, 0 for none.
	touched, missed int
	// swap puts another key into the signature slot before its public key is read the next time.
	swap bool
}

func (s cdSession) Sign(digest []byte) ([]byte, error) { return s.k.answer(s.Session.Sign(digest)) }

func (s cdSession) Authenticate(digest []byte) ([]byte, error) {
	return s.k.answer(s.Session.Authenticate(digest))
}

// answer loses the signature whose number is lost.
func (k *cdCard) answer(sig []byte, err error) ([]byte, error) {
	if k.signs++; err == nil && k.signs == k.lost {
		if k.lostErr != nil {
			return nil, k.lostErr
		}
		return nil, openpgpapp.ErrUnexpectedData
	}
	return sig, err
}

type cdWritten struct {
	created time.Time
	touch   openpgpapp.TouchSetting
}

func cdNewCard(t testing.TB, now time.Time, o openpgpcardtest.Options) *cdCard {
	t.Helper()
	if o.Serial == "" {
		o.Serial = cbSerial
	}
	if o.UserPIN == "" {
		o.UserPIN = cdUserPIN
	}
	if o.AdminPIN == "" {
		o.AdminPIN = cdAdminPIN
	}
	k := &cdCard{
		t: t, maker: attesttest.NewMaker(t, attesttest.MakerOptions{Now: now, TokenECDSA: true}),
		unplug: -1, user: cdUserPIN, sealed: []string{mgNewPass}, written: map[openpgpapp.Slot]cdWritten{},
	}
	o.Touch = func() (time.Duration, bool) {
		k.touched++
		return time.Second, k.touched != k.missed
	}
	k.card = openpgpcardtest.New(o)
	return k
}

// cdSession is the session of the model card with the attestation of the made-up maker in place of the model's own.
type cdSession struct {
	*openpgpapp.Session
	k *cdCard
}

func (s cdSession) WriteKeyMetadata(slot openpgpapp.Slot, fp [20]byte, created time.Time, o openpgpapp.MetadataOptions) error {
	err := s.Session.WriteKeyMetadata(slot, fp, created, o)
	if err == nil {
		w := s.k.written[slot]
		w.created = created
		s.k.written[slot] = w
	}
	return err
}

func (s cdSession) SetTouch(slot openpgpapp.Slot, setting openpgpapp.TouchSetting, o openpgpapp.TouchOptions) error {
	err := s.Session.SetTouch(slot, setting, o)
	if err == nil {
		w := s.k.written[slot]
		w.touch = setting
		s.k.written[slot] = w
	}
	return err
}

func (s cdSession) PublicKey(slot openpgpapp.Slot) (openpgpapp.PublicKey, error) {
	if s.k.swap && slot == openpgpapp.SlotSignature {
		s.k.swap = false
		s.k.card.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: [20]byte{9}, Created: time.Unix(1_700_000_000, 0)})
	}
	k, err := s.Session.PublicKey(slot)
	if err == nil && s.k.unreadable {
		return openpgpapp.PublicKey{}, openpgpapp.ErrUnexpectedData
	}
	return k, err
}

func (s cdSession) Attest(slot openpgpapp.Slot) (openpgpapp.Attestation, error) {
	if _, err := s.Session.Attest(slot); err != nil {
		return openpgpapp.Attestation{}, err
	}
	t := s.k.t
	model, subject := openpgpcardtest.Signature, "YubiKey OPGP Attestation SIG"
	if slot == openpgpapp.SlotAuthentication {
		model, subject = openpgpcardtest.Authentication, "YubiKey OPGP Attestation AUT"
	}
	public := s.k.card.PublicKey(model)
	written := s.k.written[slot]
	fields := attesttest.CardFieldsOf(t, attesttest.SubkeyFile(t, public, written.created))
	switch written.touch {
	case openpgpapp.TouchOff:
		fields = fields.With(attesttest.CardTouch, attesttest.Octets(t, 0))
	case openpgpapp.TouchCached:
		fields = fields.With(attesttest.CardTouch, attesttest.Octets(t, 3))
	}
	if s.k.proof != nil {
		fields = s.k.proof(fields)
	}
	leaf, token := s.k.maker.OpenPGPChain(t, public, attesttest.Slot{Subject: subject, Card: &fields})
	return openpgpapp.Attestation{Key: leaf, Card: token}, nil
}

// inputs gives a run the card, its PINs and the verifier of the maker.
func (k *cdCard) inputs(in *ceremony.RunIn) {
	v, err := openpgpcard.New(k.maker.Bundle(k.t))
	if err != nil {
		k.t.Fatal(err)
	}
	in.Change = ceremony.ChangeInputs{Evidence: map[handoff.Store]handoff.EvidenceVerifier{handoff.StoreOpenPGPCard: v}}
	in.OpenCard = func(_ context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
		k.opens++
		if k.openErr != nil {
			return nil, k.openErr
		}
		k.wire = k.card.Transport()
		if k.unplug >= 0 {
			k.wire.UnplugAfter(k.unplug)
		}
		s, err := openpgpapp.Open(k.wire, serial, openpgpapp.Options{})
		if err != nil {
			return nil, err
		}
		return cdSession{Session: s, k: k}, nil
	}
	in.CardUserPIN = func(context.Context, string, string, bool) (apdu.Secret, error) {
		k.asks++
		if k.pinHook != nil {
			k.pinHook()
		}
		return apdu.NewSecret([]byte(k.user)), k.pinErr
	}
	if k.noTerminal {
		return
	}
	in.SealedPassphrase = func(_ context.Context, path string, _ bool) ([]byte, error) {
		k.sealedAsks = append(k.sealedAsks, path)
		if k.sealedHook != nil {
			k.sealedHook()
		}
		return []byte(k.sealed[min(len(k.sealedAsks), len(k.sealed))-1]), nil
	}
}

// cdOne is a bundle that asks for a signing key on a card, with a key of the person in the authentication slot that no plan names.
func cdOne(t testing.TB) (*cgW, *cdCard) {
	t.Helper()
	w := cgNew(t)
	w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
	k := cdNewCard(t, w.now, openpgpcardtest.Options{})
	k.card.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{Fingerprint: [20]byte{1}, Created: time.Unix(1_700_000_000, 0)})
	w.ride = k.inputs
	return w, k
}

// cdTwo is a bundle that asks for a signing and an SSH key on one card, with a key of the person in the decryption slot.
func cdTwo(t testing.TB) (*cgW, *cdCard) {
	t.Helper()
	w := cbTwo(t)
	k := cdNewCard(t, w.now, openpgpcardtest.Options{})
	k.card.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Fingerprint: [20]byte{2}, Created: time.Unix(1_700_000_000, 0)})
	w.ride = k.inputs
	return w, k
}

func cdDigest(t testing.TB, key *ecdsa.PublicKey) string {
	t.Helper()
	if key == nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return files.Digest(der)
}

// requestKey is the subkey of the request that stands under the name.
func (w *cgW) requestKey(name string) *openpgp.Subkey {
	w.t.Helper()
	first, sigs, err := openpgp.SplitSubkeyFile(w.read("requests/"+name+"/"+name+".subkey.pgp"), 1)
	if err != nil || len(sigs) != 1 {
		w.t.Fatalf("the request %s: %d back signatures, %v", name, len(sigs), err)
	}
	s, err := openpgp.ReadSubkey(first)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// bound holds the end state: the certificate holds the subkeys of the adopted key, and after them exactly the key of the request of each name, each
// once; each is the key that its slot of the card holds; and the history is clean.
func (w *cgW) bound(what string, k *cdCard, slots map[string]openpgpcardtest.Slot) {
	w.t.Helper()
	w.clean(what)
	var had, got []string
	for _, e := range cgKept.tree {
		if strings.HasPrefix(e.rel, "ca/trust/1-") && strings.HasSuffix(e.rel, ".pgp") {
			for _, s := range cgSubkeysOf(w.t, e.data) {
				had = append(had, s.Fingerprint)
			}
		}
	}
	for _, s := range cgSubkeysOf(w.t, w.state().Certificate) {
		got = append(got, s.Fingerprint)
	}
	want := slices.Clone(had)
	for name, slot := range slots {
		sub := w.requestKey(name)
		want = append(want, sub.Fingerprint())
		if cdDigest(w.t, sub.PublicKey()) != cdDigest(w.t, k.card.PublicKey(slot)) {
			w.t.Errorf("%s: the card does not hold the key of the request %s", what, name)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		w.t.Errorf("%s: the certificate holds %v, want %v", what, got, want)
	}
}

// noPINs fails the test when a PIN stands in an output or in a file of the bundle.
func (w *cgW) noPINs(errs ...error) {
	w.t.Helper()
	look := func(where string, b []byte) {
		for _, secret := range []string{cdUserPIN, cdAdminPIN, mgNewPass, cdSealedPass, cdWrongPass} {
			if bytes.Contains(b, []byte(secret)) {
				w.t.Errorf("a PIN or a passphrase stands in %s", where)
			}
		}
	}
	look("standard error", w.console.Bytes())
	look("standard output", w.out.Bytes())
	for _, err := range errs {
		if err != nil {
			look("an error", []byte(err.Error()))
		}
	}
	err := filepath.WalkDir(w.dir(), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		look(path, b)
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
}
