// Package severaltest writes personal bundles for tests: the adoption of a key, the birth of a published and a standby
// key, and additions of subkeys under one of them. The keys are software keys made for the test, the records are made by
// hand, and the certificates are made by package openpgp. It is for tests only.
package severaltest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// Adopted, Born and Now are the times of the adoption, of the birth ceremony and of the last signature of a new bundle.
var (
	Adopted = time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	Born    = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
)

// Serial is the serial of the root cards of a new bundle, and UserID the user ID of every key.
const (
	Serial = "1234567"
	UserID = "Quokka Tester <quokka@example.org>"
)

type mainKey struct {
	label  string
	signer crypto.Signer
	// foreign is true for a key of [Bundle.Take], which another program made.
	foreign bool
	own     []byte // the certificate without certifications of others
	certs   []*openpgp.Certification
	// revocation is that of the key itself, when [Bundle.RevokeKey] put one into its certificate.
	revocation *openpgp.KeyRevocationFile
	// atBirth are the revocation files of a born key, by reason: see [Bundle.RevocationFile].
	atBirth map[string]*openpgp.KeyRevocationFile
	// armoured are the bytes of those files, by reason.
	armoured map[string][]byte
}

// Bundle is a personal bundle that is being written.
type Bundle struct {
	t       testing.TB
	Dir     string
	keys    map[string]*mainKey
	vouches map[string][]byte
	born    bool
	// labels are those of the keys in a set after the birth, and vouchedBy the key that certified each born one.
	labels    []string
	vouchedBy map[string]string
	// published is the label of the published key: the name of the folder of a set after the birth is of it.
	published string
	made      int
	sequence  int64
	end       string // the digest of the newest record
	good, bad []byte // see [Renewal.Bad]
	// newestSet is the folder of the newest trust set that a completed ceremony wrote.
	newestSet string
	// lastSubkey is the public key of the signing or authentication subkey that was bound last, as a birth journal
	// gives it.
	lastSubkey []byte

	// EditRoot, when it is set, changes the root file of a born key before [Bundle.Birth] writes it. The record of the
	// birth lists the revocations of the root files as they were before the change.
	EditRoot func(*files.RootJSON)
	// Attested makes the attestation file of the slot of a born key a certificate of that key. Else it holds its own path.
	Attested bool
	// NoRequests leaves the requests out of the record of a [Bundle.BindCard].
	NoRequests bool
	// Overlap, when it is set, is the member overlap_until of the record of [Bundle.Birth].
	Overlap string
	// Test makes every main key a test key. It is set before the first ceremony.
	Test bool
}

// New makes an empty bundle and is for several main keys.
func New(t testing.TB) *Bundle {
	t.Helper()
	b := &Bundle{t: t, Dir: t.TempDir(), keys: map[string]*mainKey{}, vouches: map[string][]byte{}, published: "B",
		labels: []string{"A"}, vouchedBy: map[string]string{}}
	b.put("ritueel.yaml", []byte("name: test\n"))
	for _, label := range []string{"A", "B", "C"} {
		b.keys[label] = b.newKey(label)
	}
	return b
}

func must[T any](b *Bundle, v T, err error) T {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
	return v
}

func (b *Bundle) newKey(label string) *mainKey {
	b.t.Helper()
	at := Adopted.Add(-time.Hour)
	s, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	s = must(b, s, err)
	plan, err := openpgp.PlanPersonPrimary(&s.PublicKey, openpgp.PersonPrimaryParams{
		CreationTime: at, CeremonyTime: Adopted, ExpiresAt: Adopted.AddDate(3, 0, 0),
		UserIDs: []openpgp.NewIdentity{{Name: "Quokka Tester", Address: "quokka@example.org"}},
	})
	plan = must(b, plan, err)
	cert, err := openpgp.NewPersonPrimary(rand.Reader, s, plan)
	return &mainKey{label: label, signer: s, own: must(b, cert, err)}
}

func (b *Bundle) read(cert []byte) *openpgp.ForeignKey {
	b.t.Helper()
	held, err := openpgp.ParseHeldDigest(files.Digest(cert))
	held = must(b, held, err)
	k, err := openpgp.ReadForeignCertificate(cert, held)
	return must(b, k, err)
}

// Fingerprint is the fingerprint of the key with the label: A, B or C.
func (b *Bundle) Fingerprint(label string) string {
	b.t.Helper()
	return b.read(b.keys[label].own).Primary.Fingerprint
}

// full is the certificate of the key as a set holds it.
func (b *Bundle) full(label string) []byte {
	b.t.Helper()
	k := b.keys[label]
	out := k.own
	if len(k.certs) > 0 {
		merged, err := openpgp.MergeCertifications(k.own, k.certs...)
		out = must(b, merged, err)
	}
	if k.revocation != nil {
		revoked, err := openpgp.MergeKeyRevocation(out, k.revocation, k.revocation.Reason())
		out = must(b, revoked, err)
	}
	return b.swapped(out)
}

// swapped puts the spoiled bytes of a [Renewal.Bad] in the place of the good ones.
func (b *Bundle) swapped(data []byte) []byte {
	if b.good == nil {
		return data
	}
	return bytes.ReplaceAll(data, b.good, b.bad)
}

func (b *Bundle) certify(issuer, target string) { b.certifyAt(issuer, target, Born) }

func (b *Bundle) certifyAt(issuer, target string, at time.Time) {
	b.t.Helper()
	i, t := b.keys[issuer], b.keys[target]
	ik, tk := b.read(i.own), b.read(t.own)
	plan, err := openpgp.PlanCertification(ik, tk, openpgp.CertificationParams{CeremonyTime: at, UserIDs: []string{UserID}})
	plan = must(b, plan, err)
	is, err := openpgp.NewAdoptedIssuer(ik, i.signer)
	is = must(b, is, err)
	certs, err := openpgp.Certify(rand.Reader, is, plan)
	certs = must(b, certs, err)
	t.certs = append(t.certs, certs...)
	file, err := openpgp.CertificationFile(certs...)
	b.vouches[personalset.VouchName(target, issuer)] = must(b, file, err)
}

// Take puts a key that another program made, as RSA, in the place of A, before [Bundle.Adopt]. The certificate is that
// of [openpgp.ForeignKey.Certificate].
func (b *Bundle) Take(certificate []byte, signer crypto.Signer) {
	b.t.Helper()
	b.read(certificate)
	b.keys["A"] = &mainKey{label: "A", signer: signer, foreign: true, own: certificate}
}

// Adopt writes the ceremony that adopts A.
func (b *Bundle) Adopt() {
	b.t.Helper()
	fp := b.Fingerprint("A")
	revocations := map[string]string{
		files.ReasonCompromised: b.RevocationFile("A", openpgp.Compromised).SHA256(),
		files.ReasonSuperseded:  b.RevocationFile("A", openpgp.Superseded).SHA256(),
	}
	root := &files.RootJSON{
		Version: 1, Label: "A", Store: files.StoreSoftware, CreatedAt: Adopted.Format(time.RFC3339),
		OpenPGPFingerprint: fp, OpenPGPCreated: b.read(b.keys["A"].own).Primary.Created.Format(time.RFC3339), Adopted: true, Revocations: revocations, Test: b.Test,
	}
	data, err := root.Canonical()
	b.apply("adopt", "openpgp/A", map[string][]byte{"roots/A/root.json": must(b, data, err)}, func(r *files.Record) {
		for reason, digest := range revocations {
			r.Revocations = append(r.Revocations, files.RevocationEntry{Label: "A", Reason: reason, SHA256: digest})
		}
		slices.SortFunc(r.Revocations, func(x, y files.RevocationEntry) int { return strings.Compare(x.Reason, y.Reason) })
	})
}

// Birth writes the ceremony that births B and C: A certifies both, and B certifies C.
func (b *Bundle) Birth() {
	b.t.Helper()
	b.certify("A", "B")
	b.certify("A", "C")
	b.certify("B", "C")
	b.born = true
	b.labels = []string{"A", "B", "C"}
	b.vouchedBy["B"], b.vouchedBy["C"] = "A", "B"
	b.publish() // a key may hold a revocation already
	extra := map[string][]byte{}
	var revocations []files.RevocationEntry
	for _, label := range []string{"B", "C"} {
		revocations = append(revocations, b.rootFile(label, Born, extra)...)
	}
	b.apply("", "", extra, func(r *files.Record) {
		r.Revocations, r.OverlapUntil = revocations, b.Overlap
		for _, label := range []string{"B", "C"} {
			r.Applied = append(r.Applied, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + label})
		}
	})
}

// FirstBirth writes the ceremony that births B and C of a person who had no key before (record 0027): B certifies C, no
// key certifies B, and no key is adopted. The root file of B and the record say so; edit, when it is not nil, changes the
// record before it is written.
func (b *Bundle) FirstBirth(edit func(*files.Record)) {
	b.t.Helper()
	b.certify("B", "C")
	b.born = true
	b.labels = []string{"B", "C"}
	b.vouchedBy["C"] = "B"
	b.publish()
	extra := map[string][]byte{}
	var revocations []files.RevocationEntry
	for _, label := range b.labels {
		revocations = append(revocations, b.rootFile(label, Born, extra)...)
	}
	b.apply("", "", extra, func(r *files.Record) {
		r.Revocations, r.NoEarlierKey = revocations, true
		r.Confirmation = &files.Confirmation{By: files.ConfirmedTyped, At: Born.Format(time.RFC3339)}
		for _, label := range b.labels {
			r.Applied = append(r.Applied, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + label})
		}
		if edit != nil {
			edit(r)
		}
		r.Version = r.LowestVersion()
	})
}

// rootFile puts into extra the root file and the attestation files of the born key that was made at the time at, and
// returns the entries of its revocations in the record. A born key with no key that certified it is the first one of a
// person who had none.
func (b *Bundle) rootFile(label string, at time.Time, extra map[string][]byte) (revocations []files.RevocationEntry) {
	b.t.Helper()
	by := b.vouchedBy[label]
	root := &files.RootJSON{
		Label: label, Store: files.StorePIV, CreatedAt: at.Format(time.RFC3339),
		OpenPGPFingerprint: b.Fingerprint(label), OpenPGPCreated: Adopted.Add(-time.Hour).Format(time.RFC3339),
		Revocations: map[string]string{
			files.ReasonCompromised: b.RevocationFile(label, openpgp.Compromised).SHA256(),
			files.ReasonSuperseded:  b.RevocationFile(label, openpgp.Superseded).SHA256(),
		},
		StoreRef: &files.StoreRef{Serial: Serial, Row: 2}, VouchedBy: by, NoEarlierKey: by == "", Test: b.Test,
	}
	if by != "" {
		root.Vouches = &files.Vouches{OpenPGPSHA256: files.Digest(b.vouches[personalset.VouchName(label, by)])}
	}
	for _, reason := range []string{files.ReasonCompromised, files.ReasonSuperseded} {
		revocations = append(revocations, files.RevocationEntry{Label: label, Reason: reason, SHA256: root.Revocations[reason]})
	}
	if b.EditRoot != nil {
		b.EditRoot(root)
	}
	root.Version = root.LowestVersion()
	data, err := root.Canonical()
	extra["roots/"+label+"/root.json"] = must(b, data, err)
	for _, p := range files.BornAttestationPaths(root) {
		extra[p] = []byte(p)
		if b.Attested && strings.Contains(p, "/slot-") {
			k := b.keys[label].signer
			template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: at, NotAfter: at.AddDate(1, 0, 0)}
			der, err := x509.CreateCertificate(rand.Reader, template, template, k.Public(), k)
			extra[p] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: must(b, der, err)})
		}
	}
	return revocations
}

// Bind writes a ceremony that binds one new subkey under the key with the label, at the time at. what is sign,
// authenticate or encrypt, and name the delegation; an encryption key has no delegation.
func (b *Bundle) Bind(label, what, name string, at time.Time) {
	b.t.Helper()
	change, object := files.ChangeBindSubkey, "delegations/"+name
	if what == "encrypt" {
		change, object = "identity", "openpgp/A" // any change of the key that is no addition of a delegated subkey
	}
	k := b.keys[label]
	k.own, _ = b.bound(label, what, at)
	b.apply(change, object, nil, nil)
}

// Revoke writes a ceremony that revokes the subkeys with the fingerprints under the key with the label, at the time at.
func (b *Bundle) Revoke(label string, at time.Time, fingerprints ...string) {
	b.t.Helper()
	k := b.keys[label]
	key := b.read(k.own)
	issuer, err := openpgp.NewAdoptedIssuer(key, k.signer)
	issuer = must(b, issuer, err)
	var revocations []*openpgp.SubkeyRevocation
	for _, fp := range fingerprints {
		plan, err := openpgp.PlanSubkeyRevocation(key, at, fp, openpgp.Superseded)
		plan = must(b, plan, err)
		r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, issuer, plan)
		revocations = append(revocations, must(b, r, err))
	}
	own, err := openpgp.MergeSubkeyRevocations(k.own, revocations...)
	k.own = must(b, own, err)
	b.apply(files.ChangeRevokeSubkey, "openpgp/"+label, nil, nil)
}

// BindAsRevocation is [Bundle.Bind] of a signing subkey in a record whose word says that it revokes: a record that no
// version of ritueel writes.
func (b *Bundle) BindAsRevocation(label string, at time.Time) {
	b.t.Helper()
	b.keys[label].own, _ = b.bound(label, "sign", at)
	b.apply(files.ChangeRevokeSubkey, "openpgp/"+label, nil, nil)
}

// AddWithoutPlan puts a new signing subkey into the certificate of the key with the label, in a record whose word says that it
// adds a subkey and whose plan names none: a record that no version of ritueel writes.
func (b *Bundle) AddWithoutPlan(label string, at time.Time) {
	b.t.Helper()
	b.AddSubkey(label, at)
	b.apply(files.ChangeAddSubkey, "openpgp/"+label, nil, func(rec *files.Record) { rec.Version = rec.LowestVersion() })
}

// Signer is the private key with the label: A, B or C.
func (b *Bundle) Signer(label string) crypto.Signer { return b.keys[label].signer }

// LastSubkey is the DER public key of the signing or authentication subkey that was bound last.
func (b *Bundle) LastSubkey() []byte { return bytes.Clone(b.lastSubkey) }

// Card is a card that a ceremony writes: the name of its card file and its serial.
type Card struct{ Name, Serial string }

// BindCard is [Bundle.Bind] with a plan that says which card holds the subkey. With born the card makes the key, and
// the plan names its serial; else the card file that the ceremony keeps does. It returns the subkey's fingerprint.
func (b *Bundle) BindCard(label, what, name string, card Card, born bool, at time.Time) string {
	b.t.Helper()
	own, fp := b.bound(label, what, at)
	b.keys[label].own = own
	r := b.bindRun(label, name, card, born)
	if !b.NoRequests {
		r.tweak = b.request(name, what, card, fp)
	}
	if born {
		r.tweak = b.birthJournal(label, what, card, r.tweak)
	}
	b.run(r)
	return fp
}

// birthJournal writes the birth journal of the subkey that was bound last, which a card made, and returns what names it
// in the record, after before.
func (b *Bundle) birthJournal(label, what string, card Card, before func(*files.Record)) func(*files.Record) {
	b.t.Helper()
	slot := "signature"
	if what == "authenticate" {
		slot = "authentication"
	}
	line, err := (&files.BirthLine{At: Born.UTC().Format(time.RFC3339), Label: label, Purpose: "openpgp-" + what,
		Store: "openpgp-card", Place: card.Serial + "/" + slot, PublicKeySHA256: files.Digest(b.lastSubkey)}).Canonical()
	journal := append(must(b, line, err), '\n')
	return func(r *files.Record) {
		if before != nil {
			before(r)
		}
		if r.Outcome == files.OutcomeCompleted {
			r.BirthsSHA256 = files.Digest(journal)
			b.put("history/"+r.Ceremony+"/"+files.BirthsFile, journal)
		}
	}
}

// request writes the two files of a request and returns what puts its entry in the record of the binding. The entry is
// that of a key in a file, the one with the least evidence; what reads it here asks for the key and the delegation.
func (b *Bundle) request(name, what string, card Card, fp string) func(*files.Record) {
	b.t.Helper()
	entry := files.RecordRequest{
		Stem: name, Type: files.RequestTypeOpenPGPSubkey, Store: files.StoreSoftware, Key: fp,
		Evidence: map[string]any{files.EvidenceUnprotected: true}, Outcome: files.RequestIssued, Artifacts: []files.FileRef{},
		Policy: &files.RequestPolicy{
			Policy:     files.PolicyCopy{Stores: []string{files.StoreSoftware}, MinFirmware: "5.7.0", PINPolicy: []string{"once"}, ValidityMonths: 13},
			Delegation: files.DelegationCopy{Type: "openpgp-subkey", Root: "A", Capability: what, Card: card.Name},
		},
	}
	entry.RequestSHA256, entry.ProofSHA256 = files.Digest([]byte("request "+fp)), files.Digest([]byte("proof "+fp))
	request, proof := entry.Files()
	b.put(request.Path, []byte("request "+fp))
	b.put(proof.Path, []byte("proof "+fp))
	return func(r *files.Record) { r.Requests = []files.RecordRequest{entry} }
}

// StoppedBind is a [Bundle.BindCard] that stopped after it wrote its trust set, and its closing record: the set stands,
// and no later set holds the subkey. It returns the subkey's fingerprint.
func (b *Bundle) StoppedBind(label, what, name string, card Card, at time.Time) string {
	b.t.Helper()
	own, fp := b.bound(label, what, at)
	before := b.keys[label].own
	b.keys[label].own = own
	r := b.bindRun(label, name, card, false)
	r.stopped = true
	b.run(r)
	b.keys[label].own = before
	return fp
}

func (b *Bundle) bindRun(label, name string, card Card, born bool) run {
	b.t.Helper()
	bindings := map[string]any{"fingerprint": b.Fingerprint(label), "subkeys": []any{map[string]any{"card": card.Name}}}
	if born {
		bindings["card_serial"] = card.Serial
	}
	raw, err := json.Marshal(bindings)
	raw = must(b, raw, err)
	return run{change: files.ChangeBindSubkey, object: "delegations/" + name, root: label, cards: []Card{card},
		plan: func(p *files.Plan) { p.Bindings = raw }}
}

// Make is a ceremony that makes an encryption key under the key with the label, and returns what a load names.
func (b *Bundle) Make(label string, generation int64, at time.Time) files.LoadKey {
	b.t.Helper()
	return b.make(label, generation, at, false, nil)
}

// StoppedMake is a [Bundle.Make] that stopped after it sealed its backup, and its closing record.
func (b *Bundle) StoppedMake(label string, generation int64, at time.Time) files.LoadKey {
	b.t.Helper()
	return b.make(label, generation, at, true, nil)
}

// FinishMake is a ceremony that finishes, under the key with the label, the backup that a stopped make left.
func (b *Bundle) FinishMake(label string, key files.LoadKey, at time.Time) {
	b.t.Helper()
	b.make(label, key.Generation, at, false, &key)
}

func (b *Bundle) make(label string, generation int64, at time.Time, stopped bool, finishes *files.LoadKey) files.LoadKey {
	b.t.Helper()
	k := b.keys[label]
	before := k.own
	var fp string
	k.own, fp = b.bound(label, "encrypt", at)
	data := []byte(fmt.Sprintf("backup %d\n", b.made))
	key := files.LoadKey{Fingerprint: fp, Generation: generation, Sealed: files.FileRef{Path: files.EncryptionKeyPath(fp, files.Digest(data)), SHA256: files.Digest(data)}}
	if finishes != nil {
		key, data = *finishes, nil
	}
	plan := &files.EncryptionKey{
		Label: label, Fingerprint: b.Fingerprint(label), CertificateSHA256: files.Digest(before), Generation: generation,
		Algorithm: files.EncryptionAlgorithm, KDF: files.EncryptionKDF, Created: at.Format(time.RFC3339),
		Ends: at.AddDate(1, 1, 0).Format(time.RFC3339), Writes: []string{"trust/a.asc"},
	}
	r := run{change: files.ChangeMakeEncryptionKey, object: "openpgp/encryption", root: label, stopped: stopped}
	if finishes != nil {
		plan.Finishes = &key.Sealed
		r.listed = []files.FileRef{key.Sealed}
	} else {
		r.extra = map[string][]byte{key.Sealed.Path: data}
	}
	r.plan = func(p *files.Plan) {
		base := b.sequence - 1
		p.EncryptionKey, p.BaseSequence = plan, base
		p.Signatures = []any{map[string]any{"n": 1, "kind": "subkey-binding", "derived": true}}
	}
	b.run(r)
	if stopped {
		k.own = before
	}
	return key
}

// Load is a ceremony that loads the key on the card.
func (b *Bundle) Load(card Card, key files.LoadKey) {
	b.t.Helper()
	b.load(card, key, false)
}

// StoppedLoad is a [Bundle.Load] that stopped after its attempt, and its closing record.
func (b *Bundle) StoppedLoad(card Card, key files.LoadKey) {
	b.t.Helper()
	b.load(card, key, true)
}

func (b *Bundle) load(card Card, key files.LoadKey, stopped bool) {
	b.t.Helper()
	b.run(run{change: files.ChangeLoadEncryptionKey, object: "cards/" + card.Name, stopped: stopped, noSet: true, plan: func(p *files.Plan) {
		p.CardLoad = &files.CardLoad{Card: card.Name, Serial: card.Serial, Generation: 1, Touch: "on", Key: key}
	}})
}

// bound is the certificate of the key with one new subkey, and the fingerprint of that subkey.
func (b *Bundle) bound(label, what string, at time.Time) ([]byte, string) {
	b.t.Helper()
	k := b.keys[label]
	key := b.read(k.own)
	issuer, err := openpgp.NewAdoptedIssuer(key, k.signer)
	issuer = must(b, issuer, err)
	var binding *openpgp.AdoptedBinding
	var fingerprint string
	if what == "encrypt" {
		scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
		scalar = must(b, scalar, err)
		sub, err := openpgp.NewEncryptionSubkey(scalar, at)
		sub = must(b, sub, err)
		binding, err = openpgp.BindAdoptedEncryptionSubkey(rand.Reader, issuer, sub, at)
		binding = must(b, binding, err)
		fingerprint = sub.Fingerprint()
	} else {
		s, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		s = must(b, s, err)
		der, err := x509.MarshalPKIXPublicKey(&s.PublicKey)
		b.lastSubkey = must(b, der, err)
		sub, err := openpgp.NewSubkey(&s.PublicKey, at)
		sub = must(b, sub, err)
		primary, err := openpgp.AdoptedPrimaryKey(key)
		primary = must(b, primary, err)
		back, err := openpgp.BackSign(digestSigner{s}, sub, []*openpgp.PrimaryKey{primary}, at)
		back = must(b, back, err)
		binding, err = openpgp.BindAdoptedSubkey(rand.Reader, issuer, openpgp.AdoptedBindParams{CeremonyTime: at, Subkey: sub.Packet(), BackSig: back[0], Capability: what})
		binding = must(b, binding, err)
		fingerprint = sub.Fingerprint()
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(k.own))
	held = must(b, held, err)
	own, err := openpgp.MergeBindings(k.own, held, binding)
	return must(b, own, err), fingerprint
}

type digestSigner struct{ key *ecdsa.PrivateKey }

func (d digestSigner) Sign(digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, d.key, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	s.FillBytes(out[48:])
	return out, nil
}

// apply writes the folder of a completed ceremony, its record, and the trust set of the keys as they are now.
func (b *Bundle) apply(change, object string, extra map[string][]byte, tweak func(*files.Record)) {
	b.t.Helper()
	b.run(run{change: change, object: object, extra: extra, tweak: tweak})
}

// run is one ceremony as [Bundle.run] writes it.
type run struct {
	change, object string
	// extra are the files that the ceremony writes beside its trust set, and listed those that it lists and that
	// stand already.
	extra  map[string][]byte
	listed []files.FileRef
	tweak  func(*files.Record)
	plan   func(*files.Plan)
	// root is the label of the root that the plan names, "" for the adopted key before the birth and none after it.
	root string
	// cards are the cards whose files the ceremony keeps a copy of.
	cards []Card
	// noSet is a ceremony that writes no trust set, and stopped one that a closing record settles.
	noSet, stopped bool
}

// run writes the folder of a ceremony and the record that settles it: its own, or a closing record.
func (b *Bundle) run(r run) {
	b.t.Helper()
	b.made++
	folder := fmt.Sprintf("2026%04dT100000Z-apply", b.made)
	artifacts := map[string][]byte{}
	for p, data := range r.extra {
		artifacts[p] = data
	}
	plan := files.Plan{Version: 1, Command: files.CommandApply, Ceremony: folder, LastRecordSHA256: b.end}
	if !r.noSet {
		b.sequence++
		seq := b.sequence
		plan.TrustSequence = &seq
		labels, named := []string{"A"}, "A"
		if b.born {
			labels, named = b.labels, b.published
		}
		set := "trust/" + personalset.SetName(b.sequence, files.Digest(b.full(named))) + "/"
		if !r.stopped {
			b.newestSet = strings.TrimSuffix(set, "/")
		}
		for _, label := range labels {
			cert := b.full(label)
			armoured, err := openpgp.ArmourPublicKey(cert)
			artifacts[set+b.Fingerprint(label)+".pgp"] = cert
			artifacts[set+b.Fingerprint(label)+".asc"] = must(b, armoured, err)
		}
		if b.born {
			for name, data := range b.vouches {
				artifacts[set+personalset.VouchesDir+"/"+name] = b.swapped(data)
			}
		}
		root := r.root
		if root == "" && !b.born {
			root = "A"
		}
		if root != "" {
			plan.Root = &files.PlanRoot{Label: root, Store: files.StoreSoftware, OpenPGP: b.Fingerprint(root), Test: b.Test, Copyable: true}
			if root != "A" {
				plan.Root.Store, plan.Root.Copyable = files.StorePIV, false
			}
		}
	}
	copies := map[string][]byte{"ritueel.yaml": []byte(fmt.Sprintf("name: bundle %d\n", b.made))}
	for _, c := range r.cards {
		copies["want/cards/"+c.Name+".yaml"] = []byte("version: 1\nserial: \"" + c.Serial + "\"\nkind: day-to-day\napplications: [openpgp]\n")
	}
	for _, p := range slices.Sorted(maps.Keys(copies)) {
		plan.Wanted = append(plan.Wanted, files.FileRef{Path: p, SHA256: files.Digest(copies[p])})
	}
	if r.change != "" {
		plan.Applies = []any{map[string]any{"change": r.change, "object": r.object}}
	}
	if r.plan != nil {
		r.plan(&plan)
	}
	listed := slices.Clone(r.listed)
	for p, data := range artifacts {
		listed = append(listed, files.FileRef{Path: p, SHA256: files.Digest(data)})
		b.put(p, data)
	}
	slices.SortFunc(listed, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	if listed == nil {
		listed = []files.FileRef{}
	}
	planBytes, err := plan.Canonical()
	planBytes = must(b, planBytes, err)
	attempt := files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}
	if plan.Root != nil {
		attempt.Root = plan.Root.Label
	}
	attemptBytes, err := attempt.Canonical()
	attemptBytes = must(b, attemptBytes, err)
	base := "history/" + folder + "/"
	b.put(base+files.PlanFile, planBytes)
	b.put(base+files.AttemptFile, attemptBytes)
	for p, data := range copies {
		b.put(base+files.WantedDir+"/"+p, data)
	}
	transcript := []byte(fmt.Sprintf("ceremony %d\n", b.made))
	record := files.Record{Version: 1, Command: files.CommandApply, Outcome: files.OutcomeCompleted, Ceremony: folder,
		PrevRecordSHA256: b.end, Wanted: plan.Wanted, TranscriptSHA256: files.Digest(transcript), PlanSHA256: files.Digest(planBytes),
		Applied: plan.Applies, Root: plan.Root, Artifacts: listed}
	if plan.TrustSequence != nil {
		record.TrustSequence = *plan.TrustSequence
	}
	if r.stopped {
		b.made++
		folder = fmt.Sprintf("2026%04dT100000Z-close", b.made)
		base = "history/" + folder + "/"
		record = files.Record{Version: 1, Command: files.CommandClose, Outcome: files.OutcomeClosed, Ceremony: folder,
			PrevRecordSHA256: b.end, Artifacts: listed, TranscriptSHA256: files.Digest(transcript),
			Closes: &files.Closes{Ceremony: plan.Ceremony, AttemptSHA256: files.Digest(attemptBytes), Reason: "the run stopped"}}
	}
	b.put(base+files.TranscriptFile, transcript)
	if r.tweak != nil {
		r.tweak(&record)
	}
	recordBytes, err := record.Canonical()
	recordBytes = must(b, recordBytes, err)
	b.put(base+files.RecordFile, recordBytes)
	b.end = files.Digest(recordBytes)
}

func (b *Bundle) put(rel string, data []byte) {
	b.t.Helper()
	p := filepath.Join(b.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		b.t.Fatal(err)
	}
}
