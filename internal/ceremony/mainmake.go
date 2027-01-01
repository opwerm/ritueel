package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
)

// This file is the make step of the birth of the new main keys (record 0008, rules 19 to 22 and 34): two keys on two
// root cards, or one new standby, and all their signatures, in the order of the plan. It opens no file, asks no person and writes nothing but
// the two journals of the caller's [Trace]: it gets everything and gives back bytes. mainmake_result.go makes the
// files from what was made.

// The steps that a [*MainKeyStopError] names.
const (
	StepMainKeyInput  = "input"
	StepMainKeyCards  = "cards"
	StepMainKeyBirth  = "birth"
	StepMainKeyShow   = "fingerprints"
	StepMainKeyUnlock = "unlock"
	StepMainKeySign   = "sign"
	StepMainKeyResult = "result"
)

// mainKeyPurpose is the purpose of a birth line of a main key.
const mainKeyPurpose = "openpgp-primary"

// MainKeyBirthCard is what a birth does at a card, as a *[rootcard.Card] opened for [rootcard.JobBirth] does it.
type MainKeyBirthCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	ProveManagementKey(ctx context.Context, key []byte) error
	WritePlaceholder(ctx context.Context, managementKey []byte) (rootcard.Outcome, error)
	MakeKey(ctx context.Context, managementKey []byte) (rootcard.Born, rootcard.Outcome, error)
	CheckAttestation(ctx context.Context, spki []byte) error
	DeleteHalfBorn(ctx context.Context, slot string, spki []byte, bundle [][]byte, managementKey []byte) (rootcard.Outcome, error)
	Close() error
}

// MainKeySignCard is what the signatures need of a card, as a *[rootcard.Card] opened for [rootcard.JobSign] has it.
type MainKeySignCard interface {
	Unlock(ctx context.Context, pin []byte) error
	Signer(ctx context.Context, attested []byte, touch func()) (crypto.Signer, error)
	Close() error
}

// MainKeyCard is one root card of a birth. The secrets stay the caller's, which wipes them.
type MainKeyCard struct {
	// Birth is the card, open for the birth. It is closed before Sign is called.
	Birth MainKeyBirthCard
	// Sign opens the same card again for its signatures: a card is open for one job at a time.
	Sign func(ctx context.Context) (MainKeySignCard, error)
	// OpenBirth is in the place of Birth in a birth that a published key on its card certifies: it opens no card before it needs it.
	OpenBirth          func(ctx context.Context) (MainKeyBirthCard, error)
	PIN, ManagementKey []byte
	// Proven is true when the caller proved the management key at the card in this run, with the touch of the plan. The make
	// step then asks for no touch to prove it again. Each write and each birth still gives the card the key, with a touch.
	Proven bool
	// Doomed is the public key of a stopped birth that the person confirmed for delete, nil when there is none. Named
	// are the public keys that the bundle names, none of which is deleted.
	Doomed []byte
	Named  [][]byte
}

// Format prints no member: a card input holds the PIN and the management key.
func (MainKeyCard) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("ceremony.MainKeyCard{}")) }

// MainKeyAct is what the run is about to do: a key birth when N is 0, else the signature N of the plan.
type MainKeyAct struct {
	// Label is the key that is born or that signs.
	Label         string
	N             int64
	Kind, Subject string
	// Purpose is the purpose of the key that is born in a company's birth. A person's run leaves it empty.
	Purpose string
}

// MainKeyTouch says which card waits for a touch, and what for.
type MainKeyTouch struct {
	Card, Serial, Label string
	// Step is a step of the card_steps of the plan, or "sign" with N, Kind and Subject.
	Step          string
	N             int64
	Kind, Subject string
}

// MainKeyShown is a new key as the person sees it before the first signature.
type MainKeyShown struct{ Label, Card, Fingerprint string }

// MainKeyMakeIn is what [MakeMainKeys] needs. Every member is required, but for those that the plan leaves out.
type MainKeyMakeIn struct {
	Env Env
	// Plan is the plan that the person confirmed; the caller held it to the bundle.
	Plan *PlanOut
	// Cards are the cards of the published key and of the standby, in the order of the plan; in a birth of one key,
	// the card of the new standby alone.
	Cards []MainKeyCard
	// Certifier is the published key that certifies a new standby or a new pair, and nil in the first birth of two keys.
	Certifier *MainKeyCertifierIn
	// Adopted is the issuer of the adopted key, and AdoptedCertificate its certificate as the bundle holds it, held
	// to the record by the caller. A birth needs no revocation signature of the adopted key. Both are nil when the
	// plan does not name the adopted key.
	Adopted            *openpgp.AdoptedIssuer
	AdoptedCertificate []byte
	// Trace takes the line of each key that exists and of each signature that was made.
	Trace Trace
	// About is called before each key birth and before each signature (record 0005, rules 10 and 38). An error stops.
	About func(MainKeyAct) error
	// Show shows both fingerprints before the first signature. An error stops.
	Show func([]MainKeyShown) error
	// Touch is called before each thing that waits for a touch.
	Touch func(MainKeyTouch)
	// tell tells the events of the run, but for the begin of a wait, which Touch tells. nil tells none.
	tell *lineTeller
}

// Format prints no member: the cards hold the PINs and the management keys.
func (MainKeyMakeIn) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("ceremony.MainKeyMakeIn{}")) }

// MainKeyBorn is a key that a card holds, or may hold.
type MainKeyBorn struct {
	Label, Card, Serial, Slot string
	// SPKI is the public key as DER SubjectPublicKeyInfo. Nil when the card may hold a key that was not read.
	SPKI []byte
	// Fingerprint is empty when SPKI is nil.
	Fingerprint string
}

// MainKeyFile is a file that the run writes. Path is in the bundle, or a name only for a revocation file.
type MainKeyFile struct {
	Path string
	Data []byte
}

// MainKeyMade is what [MakeMainKeys] returns. After an error it holds Keys, Signatures, Unknown and the journals,
// and no file: what a close needs to name the keys of a birth that stopped.
type MainKeyMade struct {
	Keys       []MainKeyBorn
	Signatures []MadeAdoptSignature
	// Unknown says which act may have happened without a result, or is empty.
	Unknown string
	// Deleted are the keys of a stopped birth that were deleted, and DeleteAsked is true once a card was asked to.
	Deleted     []MainKeyBorn
	DeleteAsked bool
	// DeleteUnknown is the key whose delete has no known result, or nil.
	DeleteUnknown *MainKeyBorn
	// Births and SignatureLines are the lines that the journals took.
	Births, SignatureLines JournalRead

	// SetDir is the folder of the new trust set, and Files are the files of the bundle, in path order: the trust set,
	// the root.json and the attestation files of each key that was born. Of the trust set, a birth that a published key
	// certifies gives only the files of the new keys and their vouch files. RevocationFiles go to a folder apart.
	SetDir          string
	Files           []MainKeyFile
	RevocationFiles []MainKeyFile
	// Revocations are the entries of the record.
	Revocations []files.RevocationEntry
	// Evidence is what the store piv records of each key, by label (docs/reference/ceremony-record.md).
	Evidence map[string]map[string]any
}

// MainKeyStopError is a birth that stopped. No card command but a close follows it.
type MainKeyStopError struct {
	Step string
	Err  error
	// standby is true for the birth of one standby key.
	standby bool
}

func (e *MainKeyStopError) Error() string {
	what := "the new main keys"
	if e.standby {
		what = "the new standby key"
	}
	return fmt.Sprintf("the birth of %s stopped at the step %s: %v", what, e.Step, e.Err)
}

// Unwrap gives the cause.
func (e *MainKeyStopError) Unwrap() error { return e.Err }

// mainMaker is one run of [MakeMainKeys].
type mainMaker struct {
	in    MainKeyMakeIn
	birth *files.MainKeyBirthPlan
	step  string
	made  *MainKeyMade

	adopted  *openpgp.ForeignKey
	sequence int64 // the trust sequence of the plan
	ids      [][]openpgp.NewIdentity
	test     bool

	// The published key that certifies, its certificate without the certifications of others, and its card.
	certifier    *openpgp.ForeignKey
	certifierOwn []byte
	root         *RootSigner

	sign   []MainKeySignCard // opened for signatures
	keys   []*mainKey
	signed []signedPacket

	// current is the signature that is being made, and touched says that a card was asked for it.
	current MainKeySignature
	touched bool
}

// mainKey is what is known of one new key while it is made.
type mainKey struct {
	plan        files.MainKeyPlan
	born        rootcard.Born
	pub         *ecdsa.PublicKey
	fingerprint string
	signer      *gateSigner
	cert        []byte // what the key itself signed
	foreign     *openpgp.ForeignKey
	// placeholder is true when the slot holds the placeholder already, so writing it needs no touch.
	placeholder bool
}

// signedPacket is one signature that was made, for the checks and the files.
type signedPacket struct {
	at            MainKeySignature
	pkt           []byte
	certification *openpgp.Certification
}

// gateSigner signs once for each time it is armed: so a card is asked only for a signature that the plan lists.
type gateSigner struct {
	crypto.Signer
	armed bool
	tell  *lineTeller
}

// Sign signs when the signer is armed.
func (g *gateSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !g.armed {
		return nil, errors.New("a signature was asked for that the plan does not list")
	}
	g.armed = false
	sig, err := g.Signer.Sign(random, digest, opts)
	if err == nil {
		g.tell.touched()
	}
	return sig, err
}

// MakeMainKeys makes the main keys of a plan of a birth on their root cards, and every signature of the plan. A
// birth that a published key on its card certifies never has that card open beside another one (mainmake_one.go). The first birth of two keys runs in this order: it tries every certification with keys that are thrown away; it reads both cards and proves
// both management keys, but for a key that the caller proved; on each card it writes the placeholder, makes the key and checks its attestation; it shows
// both fingerprints; it opens both cards again, gives each its PIN once and makes the signatures of the plan in
// their order; and it reads everything back from the bytes. Any error stops the run: there is no retry, and no card
// command but a close follows. The result is not nil from the proof of the management keys on, and says what exists.
// Every card is closed on return. The caller held the plan to the bundle, wipes the secrets and writes the files.
func MakeMainKeys(ctx context.Context, in MainKeyMakeIn) (*MainKeyMade, error) {
	m := &mainMaker{in: in, step: StepMainKeyInput, made: &MainKeyMade{}}
	defer m.close()
	err := guardMake("card or key", func() error { return m.run(ctx) })
	if err == nil {
		return m.made, nil
	}
	err = &MainKeyStopError{Step: m.step, Err: err, standby: in.Plan.BearsMainKeys() && len(in.Plan.MainKeyBirth.Keys) == 1}
	m.made.Files, m.made.RevocationFiles, m.made.Revocations, m.made.Evidence, m.made.SetDir = nil, nil, nil, nil, ""
	if m.step == StepMainKeyInput || m.step == StepMainKeyCards {
		return nil, err
	}
	return m.made, err
}

func (m *mainMaker) close() {
	for _, c := range m.sign {
		_ = c.Close()
	}
	for _, c := range m.in.Cards {
		if !isNilValue(c.Birth) {
			_ = c.Birth.Close()
		}
	}
	if m.root != nil {
		m.root.Release()
	}
}

func (m *mainMaker) run(ctx context.Context) error {
	if err := m.check(); err != nil {
		return err
	}
	m.step = StepMainKeyCards
	cards := m.look
	if m.birth.Certifier != nil {
		cards = m.proveCertifier
	}
	if err := cards(ctx); err != nil {
		return err
	}
	m.step = StepMainKeyBirth
	// both management keys are proven before the first key is made
	for i := range m.keys {
		if err := m.prove(ctx, i); err != nil {
			return err
		}
	}
	// every delete comes before the first new key
	if err := m.deleteHalfBorn(ctx); err != nil {
		return err
	}
	for i := range m.keys {
		if err := m.bear(ctx, i); err != nil {
			return err
		}
	}
	if m.birth.Certifier != nil {
		if err := m.notThePublishedKey(); err != nil {
			return err
		}
	}
	if len(m.keys) == 2 && m.keys[0].pub.Equal(m.keys[1].pub) {
		return ownf("the two cards hold one key")
	}
	m.step = StepMainKeyShow
	shown := make([]MainKeyShown, len(m.keys))
	for i, k := range m.keys {
		shown[i] = MainKeyShown{Label: k.plan.Label, Card: k.plan.Card, Fingerprint: k.fingerprint}
	}
	if err := m.in.Show(shown); err != nil {
		return err
	}
	m.step = StepMainKeyUnlock
	if err := m.unlock(ctx); err != nil {
		return err
	}
	m.step = StepMainKeySign
	if err := m.signAll(ctx); err != nil {
		return err
	}
	m.step = StepMainKeyResult
	return m.result()
}

// check refuses everything that can be seen before a card is asked.
func (m *mainMaker) check() error {
	in := m.in
	p := in.Plan
	if !p.BearsMainKeys() {
		return ownf("there is no plan of a birth of main keys")
	}
	b := p.MainKeyBirth
	if p.Plan == nil || p.Plan.TrustSequence == nil {
		return ownf("the plan has no trust sequence")
	}
	m.sequence = *p.Plan.TrustSequence
	if err := checkMainKeyBirth(b, p.Time); err != nil {
		return ownErr(err, "the plan of the birth is refused: main_key_birth.%v", err)
	}
	sigs, err := mainKeySignatures(b, p.Time)
	if err != nil || !slices.Equal(sigs, p.MainKeySignatures) {
		return ownErr(err, "the signatures of the plan are not those of a birth")
	}
	certified := b.Certifier != nil
	if len(in.Cards) != len(b.Keys) || (b.Adopted != nil) != (in.Adopted != nil) || isNilValue(in.Trace) || in.About == nil || in.Show == nil || in.Touch == nil {
		return ownf("the input is not whole")
	}
	if certified != (in.Certifier != nil) || certified && (len(in.Certifier.PIN) == 0 || len(in.Certifier.Certificate) == 0) ||
		b.Adopted == nil && len(in.AdoptedCertificate) != 0 {
		return ownf("the input is not whole: the keys that certify are not those of the plan")
	}
	for _, c := range in.Cards {
		// while the published key proves its PIN, no card of a new key is open yet
		opens := !isNilValue(c.Birth) && c.OpenBirth == nil
		if certified {
			opens = isNilValue(c.Birth) && c.OpenBirth != nil
		}
		if !opens || c.Sign == nil || len(c.PIN) == 0 || len(c.ManagementKey) == 0 {
			return ownf("the input of a card is not whole")
		}
	}
	m.in.Cards = slices.Clone(in.Cards) // the run puts the card that it opened into its own list
	for i, c := range in.Cards {
		if c.Doomed != nil && (b.Keys[i].HalfBorn == nil || c.Named == nil) {
			return ownf("a key is to be deleted that the plan does not list")
		}
	}
	if b.Adopted != nil {
		if m.adopted, err = readCertificate(in.AdoptedCertificate); err != nil {
			return ownErr(err, "the certificate of the adopted key does not read")
		}
		if fp := m.adopted.Primary.Fingerprint; fp != b.Adopted.Fingerprint || in.Adopted.Fingerprint() != fp {
			return ownf("the adopted key, its certificate and the plan are not one key")
		}
		if certified && m.adopted.SigningBasis().Revoked {
			return ownf("the adopted key is revoked and certifies nothing")
		}
	}
	if certified {
		if err := m.checkCertifier(b); err != nil {
			return err
		}
	}
	m.birth = b
	m.test = openpgp.HasTestMark(b.Keys[0].UserIDs[0])
	for _, k := range b.Keys {
		var ids []openpgp.NewIdentity
		for _, text := range k.UserIDs {
			at := strings.LastIndex(text, " <")
			if at < 0 || !strings.HasSuffix(text, ">") {
				return ownf("a user ID of the key %s is not a name and an address", k.Label)
			}
			ids = append(ids, openpgp.NewIdentity{Name: text[:at], Address: text[at+2 : len(text)-1]})
		}
		m.ids = append(m.ids, ids)
		m.keys = append(m.keys, &mainKey{plan: k})
	}
	return m.tryCertifications()
}

// tryCertifications refuses, before a card is asked, a user ID that no certificate takes and an adopted key that does
// not certify: each new key gets a certificate of a key that is thrown away, and every certification of the plan is
// planned over those certificates. Nothing is signed by the adopted key.
func (m *mainMaker) tryCertifications() error {
	probes := make([]*openpgp.ForeignKey, len(m.keys))
	for i, k := range m.keys {
		label := k.plan.Label
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return ownErr(err, "no random key")
		}
		var cert []byte
		if softwareBirth(m.birth) {
			cert, _, err = m.softwarePrimary(key, k.plan)
		} else {
			params, perr := m.personParams(m.ids[i], k.plan)
			if perr != nil {
				return perr
			}
			plan, perr := openpgp.PlanPersonPrimary(&key.PublicKey, params)
			if perr != nil {
				return ownErr(perr, "a user ID of the key %s is refused: %v", label, perr)
			}
			cert, err = openpgp.NewPersonPrimary(nil, key, plan)
		}
		if err == nil {
			probes[i], err = readCertificate(cert)
		}
		if err != nil {
			return ownErr(err, "a certificate of the key %s cannot be made: %v", label, err)
		}
	}
	type trial struct {
		by     string
		issuer *openpgp.ForeignKey
		target int
	}
	var trials []trial
	if len(m.keys) == 2 {
		trials = append(trials, trial{m.keys[0].plan.Label, probes[0], 1})
	}
	if c := m.birth.Certifier; c != nil {
		for i := range m.keys {
			trials = append(trials, trial{c.Label, m.certifier, i})
		}
	}
	if a := m.birth.Adopted; a != nil {
		for i := range m.keys {
			trials = append(trials, trial{a.Label, m.adopted, i})
		}
	}
	for _, c := range trials {
		k := m.keys[c.target].plan
		for _, id := range k.UserIDs {
			if _, err := openpgp.PlanCertification(c.issuer, probes[c.target], openpgp.CertificationParams{CeremonyTime: m.in.Plan.Time, UserIDs: []string{id}}); err != nil {
				return ownErr(err, "the key %s cannot certify the key %s: %v", c.by, k.Label, err)
			}
		}
	}
	return nil
}

// readCertificate reads a certificate from its bytes.
func readCertificate(cert []byte) (*openpgp.ForeignKey, error) {
	held, err := openpgp.ParseHeldDigest(digestHex(cert))
	if err != nil {
		return nil, err
	}
	return openpgp.ReadForeignCertificate(cert, held)
}

func (m *mainMaker) personParams(ids []openpgp.NewIdentity, k files.MainKeyPlan) (openpgp.PersonPrimaryParams, error) {
	end, err := planTime(k.Expires)
	if err != nil {
		return openpgp.PersonPrimaryParams{}, ownErr(err, "the end of the key %s does not read", k.Label)
	}
	t := m.in.Plan.Time
	return openpgp.PersonPrimaryParams{CreationTime: t, CeremonyTime: t, ExpiresAt: end, UserIDs: ids, Test: m.test}, nil
}

// look holds both cards to the plan before anything is changed on either: two cards that are swapped are refused.
func (m *mainMaker) look(ctx context.Context) error {
	for i, k := range m.keys {
		p := k.plan
		s, err := m.in.Cards[i].Birth.Look(ctx)
		if err != nil {
			return ownErr(err, "the root card %s cannot be read: %v", p.Card, err)
		}
		at := slices.IndexFunc(s.Slots, func(t rootcard.SlotState) bool { return t.Slot == p.Slot })
		switch {
		case strconv.FormatUint(uint64(s.Serial), 10) != p.Serial:
			return ownf("the card given for %s is not the card of the plan, serial %s", p.Card, p.Serial)
		case s.PIN.Factory != rootcard.No || s.PIN.TriesLeft < files.MainKeyPINTries:
			return ownf("the root card %s needs a PIN of your own with %d tries left", p.Card, files.MainKeyPINTries)
		case s.ManagementKeyFactory != rootcard.No:
			return ownf("the management key of the root card %s is not the sealed one", p.Card)
		case at < 0 || s.Slots[at].Certificate == rootcard.OtherCertificate || !holdsOnly(s.Slots[at], m.in.Cards[i].Doomed):
			return ownf("the slot %s of the root card %s is not empty", p.Slot, p.Card)
		}
		k.placeholder = s.Slots[at].Certificate == rootcard.Placeholder
	}
	return nil
}

// holdsOnly reports whether the slot holds what the run expects: the key that is to be deleted, or no key.
func holdsOnly(s rootcard.SlotState, doomed []byte) bool {
	if doomed == nil {
		return s.Key == rootcard.No
	}
	return s.Key == rootcard.Yes && bytes.Equal(s.SPKI, doomed)
}

func (m *mainMaker) touch(k *mainKey, step string) {
	m.in.Touch(MainKeyTouch{Card: k.plan.Card, Serial: k.plan.Serial, Label: k.plan.Label, Step: step})
}

// prove holds the management key of one card to the card, unless the caller did so.
func (m *mainMaker) prove(ctx context.Context, i int) error {
	if err := ctx.Err(); err != nil || m.in.Cards[i].Proven {
		return err
	}
	m.touch(m.keys[i], files.StepCheckManagementKey)
	return m.in.Cards[i].Birth.ProveManagementKey(ctx, m.in.Cards[i].ManagementKey)
}

// bear makes the key of one card. The line of the birth journal is written as soon as the key exists, before
// anything about it is judged. While the card is asked to change something, the result says that the change may
// have happened: a panic of the driver leaves it so.
func (m *mainMaker) bear(ctx context.Context, i int) error {
	k, c := m.keys[i], m.in.Cards[i]
	p := k.plan
	if err := ctx.Err(); err != nil {
		return err
	}
	m.in.tell.begin(LineWritePlaceholder, p.Card)
	if !k.placeholder {
		m.touch(k, files.StepWritePlaceholder)
		m.made.Unknown = "the placeholder of the slot " + p.Slot + " of the card " + p.Card
		out, err := c.Birth.WritePlaceholder(ctx, c.ManagementKey)
		if err == nil || out != rootcard.Unknown {
			m.made.Unknown = ""
		}
		if err != nil {
			return err
		}
		m.in.tell.touched()
	}
	m.in.tell.done()
	m.in.tell.begin(LineMakeKey, p.Card)
	if err := m.in.About(MainKeyAct{Label: p.Label}); err != nil {
		return err
	}
	m.touch(k, files.StepMakeKey)
	before := len(m.made.Keys)
	m.made.Unknown = "the birth of the key " + p.Label + " on the card " + p.Card
	m.made.Keys = append(m.made.Keys, MainKeyBorn{Label: p.Label, Card: p.Card, Serial: p.Serial, Slot: p.Slot})
	born, out, err := c.Birth.MakeKey(ctx, c.ManagementKey)
	if len(born.SPKI) == 0 {
		if out == rootcard.Unchanged {
			m.made.Keys, m.made.Unknown = m.made.Keys[:before], ""
		}
		if err == nil {
			return ownf("the card gave no public key for the key %s", p.Label)
		}
		return err
	}
	// the key exists, so the touch was given, also when the card failed after it
	m.in.tell.touched()
	// born adds the key again, with its public key
	m.made.Keys, m.made.Unknown = m.made.Keys[:before], ""
	line, lineErr := m.born(k, born)
	if lineErr == nil {
		m.made.Births.Lines = append(m.made.Births.Lines, line)
	}
	if err != nil || lineErr != nil {
		return errors.Join(err, lineErr)
	}
	k.born = born
	if err := m.accept(ctx, i); err != nil {
		return err
	}
	m.in.tell.done()
	return nil
}

// born notes a key that exists and writes its line into the birth journal.
func (m *mainMaker) born(k *mainKey, born rootcard.Born) ([]byte, error) {
	p := k.plan
	key := MainKeyBorn{Label: p.Label, Card: p.Card, Serial: p.Serial, Slot: p.Slot, SPKI: slices.Clone(born.SPKI)}
	parsed, parseErr := x509.ParsePKIXPublicKey(born.SPKI)
	if pub, ok := parsed.(*ecdsa.PublicKey); ok && parseErr == nil {
		if fp, err := openpgp.Fingerprint(pub, m.in.Plan.Time); err == nil {
			k.pub, k.fingerprint, key.Fingerprint = pub, fp, fp
		}
	}
	m.made.Keys = append(m.made.Keys, key)
	at, err := m.in.Env.now()
	if err != nil {
		return nil, err
	}
	raw, err := (&files.BirthLine{At: timeText(at), Label: p.Label, Purpose: mainKeyPurpose, Store: files.StorePIV,
		Place: p.Serial + "/" + p.Slot, PublicKeySHA256: digestHex(born.SPKI)}).Canonical()
	if err == nil {
		err = m.in.Trace.Births().Append(raw)
	}
	if err != nil {
		return nil, ownErr(err, "the line of the birth of the key %s was not written: %v", p.Label, err)
	}
	return raw, nil
}

// accept holds the new key to the plan.
func (m *mainMaker) accept(ctx context.Context, i int) error {
	k := m.keys[i]
	// born sets the public key and the fingerprint together, or neither
	return checkBornKey(ctx, k.plan.Label, k.plan.Serial, k.plan.Slot, k.born, k.pub, m.in.Cards[i].Birth)
}

// checkBornKey holds a new key to its label, serial number and slot, by what the evidence of the attestation says and
// by what the card says of the slot. pub is the public key that born holds, nil when it does not read. The chain of
// the attestation is checked by package rootcard only, not here.
func checkBornKey(ctx context.Context, label, serial, slot string, born rootcard.Born, pub *ecdsa.PublicKey, card MainKeyBirthCard) error {
	e := born.Evidence
	if pub == nil || pub.Curve != elliptic.P384() {
		return ownf("the key %s is not a P-384 key", label)
	}
	var major, minor, patch int
	switch {
	case e == nil || e.Key == nil || born.Slot != slot:
		return ownf("the attestation of the key %s was not read", label)
	case !e.Key.Equal(pub):
		return ownf("the attested key is not the key %s", label)
	case e.Serial != serial:
		return ownf("the attestation of the key %s is of another card", label)
	case e.Details[attest.DetailSlot] != slot:
		return ownf("the attestation of the key %s is of another slot", label)
	case e.PINPolicy != handoff.PINAlways || e.TouchPolicy != files.MainKeyTouchPolicy:
		return ownf("the key %s does not have PIN always and touch always", label)
	}
	if _, err := fmt.Sscanf(e.Firmware, "%d.%d.%d", &major, &minor, &patch); err != nil || slices.Compare([]int{major, minor, patch}, []int{5, 7, 4}) < 0 {
		return ownf("the firmware of the card of the key %s is below %s", label, files.RootCardFirmware)
	}
	s, err := card.Look(ctx)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(s.Slots, func(t rootcard.SlotState) bool { return t.Slot == slot })
	if at < 0 || !reflect.DeepEqual(s.Slots[at].SPKI, born.SPKI) || s.Slots[at].Origin != "generated" || s.Slots[at].Algorithm != "P-384" ||
		s.Slots[at].PINPolicy != files.MainKeyPINPolicy || s.Slots[at].TouchPolicy != files.MainKeyTouchPolicy {
		return ownf("the card does not say that it made the key %s in the slot %s with PIN always and touch always", label, slot)
	}
	return nil
}

// unlock closes the cards of the birth, opens each again for its signatures and gives it its PIN once.
func (m *mainMaker) unlock(ctx context.Context) error {
	for i, k := range m.keys {
		c := m.in.Cards[i]
		if err := c.Birth.Close(); err != nil {
			return err
		}
		card, err := c.Sign(ctx)
		if err != nil {
			return ownErr(err, "the root card %s was not opened for its signatures: %v", k.plan.Card, err)
		}
		if isNilValue(card) {
			return ownf("the root card %s was not opened for its signatures", k.plan.Card)
		}
		m.sign = append(m.sign, card)
		if err := card.Unlock(ctx, c.PIN); err != nil {
			return err
		}
		signer, err := card.Signer(ctx, k.born.SPKI, func() {
			m.touched = true
			m.in.Touch(MainKeyTouch{Card: k.plan.Card, Serial: k.plan.Serial, Label: k.plan.Label, Step: "sign",
				N: m.current.N, Kind: m.current.Kind, Subject: m.current.Subject})
		})
		if err != nil {
			return err
		}
		k.signer = &gateSigner{Signer: signer, tell: m.in.tell}
	}
	return nil
}

// next holds the signature that is about to be made to the entry of the plan at its place, and says that it is
// about to be made.
func (m *mainMaker) next(ctx context.Context, want MainKeySignature) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	planned := m.in.Plan.MainKeySignatures
	i := len(m.signed)
	want.N, want.Derived = int64(i)+1, true
	if i >= len(planned) || planned[i] != want {
		return ownf("the signature %d is not the one that the plan lists at that place", i+1)
	}
	m.in.tell.sign()
	if err := m.in.About(MainKeyAct{Label: want.Key, N: want.N, Kind: want.Kind, Subject: want.Subject}); err != nil {
		return err
	}
	m.current, m.touched = want, false
	return nil
}

// count notes a signature that was made, and writes its line into the journal before anything else is signed.
func (m *mainMaker) count(s signedPacket, fingerprint string) error {
	// the signature is known from here on
	s.at, m.touched = m.current, false
	m.signed = append(m.signed, s)
	sum := digestHex(s.pkt)
	m.made.Signatures = append(m.made.Signatures, MadeAdoptSignature{N: s.at.N, Kind: s.at.Kind, Subject: s.at.Subject, Key: fingerprint, SignatureSHA256: sum})
	at, err := m.in.Env.now()
	if err != nil {
		return err
	}
	raw, err := (&files.SignatureLine{At: timeText(at), N: s.at.N, Kind: s.at.Kind, Key: fingerprint, SignatureSHA256: sum}).Canonical()
	if err == nil {
		err = m.in.Trace.Signatures().Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line of the signature %d was not written: %v", s.at.N, err)
	}
	m.made.SignatureLines.Lines = append(m.made.SignatureLines.Lines, raw)
	m.in.tell.counted()
	m.in.tell.full()
	return nil
}

// failed notes, when a card was asked for a signature and did not say that it refused, that the signature may exist.
func (m *mainMaker) failed(err error) error {
	if err != nil && m.touched && !errors.Is(err, rootcard.ErrTouchOrPIN) && !errors.Is(err, rootcard.ErrSignRefused) {
		m.made.Unknown = fmt.Sprintf("the signature %d by the key %s", m.current.N, m.current.Key)
	}
	return err
}

// signAll makes the signatures in the order of the plan.
func (m *mainMaker) signAll(ctx context.Context) error {
	t := m.in.Plan.Time
	for i, k := range m.keys {
		if err := m.selfSign(ctx, i); err != nil {
			return err
		}
		for _, word := range m.birth.Reasons {
			reason, ok := reasonOf(word)
			if !ok {
				return ownf("the reason %s is not one that is made", word)
			}
			if err := m.next(ctx, MainKeySignature{Kind: kindPrimaryRevocation, Subject: k.plan.Label, Key: k.plan.Label, Reason: word,
				SigType: sigTypeRevoke, NotBefore: timeText(t)}); err != nil {
				return err
			}
			k.signer.armed = true
			pkt, err := openpgp.RevocationSignature(nil, openpgp.PrimaryParams{Key: k.signer, CreationTime: t, CeremonyTime: t}, reason)
			if err != nil {
				return m.failed(err)
			}
			if err := m.count(signedPacket{pkt: pkt}, k.fingerprint); err != nil {
				return err
			}
		}
	}
	if len(m.keys) == 2 {
		published := m.keys[0]
		issuer, err := openpgp.NewAdoptedIssuer(published.foreign, published.signer)
		if err != nil {
			return ownErr(err, "the issuer of the published key was not made")
		}
		arm := func() error { published.signer.armed = true; return nil }
		if err := m.vouch(ctx, published.plan.Label, published.fingerprint, issuer, published.foreign, arm, 1); err != nil {
			return err
		}
	}
	if m.birth.Certifier != nil { // last of the cards: those of the new keys are closed first
		if err := m.certify(ctx); err != nil {
			return err
		}
	}
	if a := m.birth.Adopted; a != nil {
		for i := range m.keys {
			if err := m.vouch(ctx, a.Label, a.Fingerprint, m.in.Adopted, m.adopted, nil, i); err != nil {
				return err
			}
		}
	}
	if len(m.signed) != len(m.in.Plan.MainKeySignatures) {
		return ownf("not every signature of the plan was made")
	}
	return nil
}

// selfSign makes the certificate of one key: a self-signature on each user ID, in the order of the plan.
func (m *mainMaker) selfSign(ctx context.Context, i int) error {
	k := m.keys[i]
	if softwareBirth(m.birth) {
		return m.selfSignSoftware(ctx, k)
	}
	params, err := m.personParams(m.ids[i], k.plan)
	if err != nil {
		return err
	}
	plan, err := openpgp.PlanPersonPrimary(k.pub, params)
	if err != nil {
		return ownErr(err, "the certificate of the key %s was not planned", k.plan.Label)
	}
	if plan.Fingerprint() != k.fingerprint {
		return ownf("the certificate of the key %s is of another key", k.plan.Label)
	}
	j := 0
	cert, err := openpgp.NewPersonPrimaryStep(nil, k.signer, plan, func(s openpgp.PlannedSignature) error {
		j++
		if j > len(k.plan.UserIDs) || s.Subject != k.plan.UserIDs[j-1] || s.Kind != openpgp.PlannedSelfSignature {
			return ownf("the self-signature %d of the key %s is not of its user ID", j, k.plan.Label)
		}
		if err := m.next(ctx, MainKeySignature{Kind: kindPrimarySelf, Subject: userIDWord(k.plan.Label, j), Key: k.plan.Label,
			SigType: int64(s.Type), NotBefore: timeText(s.Created), NotAfter: timeText(s.End)}); err != nil {
			return err
		}
		k.signer.armed = true
		return nil
	}, func(pkt []byte) error { return m.count(signedPacket{pkt: pkt}, k.fingerprint) })
	if err != nil {
		return m.failed(err)
	}
	k.cert = cert
	if k.foreign, err = readCertificate(cert); err != nil {
		return ownErr(err, "the certificate of the key %s does not read back", k.plan.Label)
	}
	return nil
}

// selfSignSoftware makes the certificate of a main key of a key for software: the one self-signature of a release primary.
func (m *mainMaker) selfSignSoftware(ctx context.Context, k *mainKey) error {
	end, err := planTime(k.plan.Expires)
	if err != nil {
		return ownErr(err, "the end of the key %s does not read", k.plan.Label)
	}
	if err := m.next(ctx, MainKeySignature{Kind: kindPrimarySelf, Subject: userIDWord(k.plan.Label, 1), Key: k.plan.Label,
		SigType: sigTypeSelf, NotBefore: timeText(m.in.Plan.Time), NotAfter: timeText(end)}); err != nil {
		return err
	}
	k.signer.armed = true
	cert, packet, err := m.softwarePrimary(k.signer, k.plan)
	if err != nil {
		return m.failed(err)
	}
	if err := m.count(signedPacket{pkt: packet}, k.fingerprint); err != nil {
		return err
	}
	k.cert = cert
	if k.foreign, err = readCertificate(cert); err != nil {
		return ownErr(err, "the certificate of the key %s does not read back", k.plan.Label)
	}
	return nil
}

// vouch certifies each user ID of the key target by one issuer, one signature of the plan at a time. arm readies the
// signer of a card for one signature; it is nil for the adopted key, which needs no card.
func (m *mainMaker) vouch(ctx context.Context, label, issuerFingerprint string, issuer *openpgp.AdoptedIssuer, issuerKey *openpgp.ForeignKey, arm func() error, target int) error {
	k := m.keys[target]
	for j, id := range k.plan.UserIDs {
		plan, err := openpgp.PlanCertification(issuerKey, k.foreign, openpgp.CertificationParams{CeremonyTime: m.in.Plan.Time, UserIDs: []string{id}})
		if err != nil {
			return ownErr(err, "the certification of the key %s by the key %s was not planned: %v", k.plan.Label, label, err)
		}
		c := plan.Certifications()[0]
		if c.Issuer != issuerFingerprint || c.Target != k.fingerprint || c.UserID != id {
			return ownf("the certification of the key %s is not by the key %s", k.plan.Label, label)
		}
		if err := m.next(ctx, MainKeySignature{Kind: kindOpenPGPVouch, Subject: userIDWord(k.plan.Label, j+1), Key: label,
			SigType: sigTypeVouch, NotBefore: timeText(c.Created), NotAfter: timeText(c.Expires)}); err != nil {
			return err
		}
		if arm != nil {
			if err := arm(); err != nil {
				return err
			}
		}
		certs, err := openpgp.Certify(nil, issuer, plan)
		if err != nil {
			return m.failed(err)
		}
		if err := m.count(signedPacket{pkt: certs[0].Signature(), certification: certs[0]}, issuerFingerprint); err != nil {
			return err
		}
	}
	return nil
}
