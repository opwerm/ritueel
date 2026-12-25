// Package severaltest writes personal bundles for tests: the adoption of a key, the birth of a published and a standby
// key, and additions of subkeys under one of them. The keys are software keys made for the test, the records are made by
// hand, and the certificates are made by package openpgp. It is for tests only.
package severaltest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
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
	signer *ecdsa.PrivateKey
	own    []byte // the certificate without certifications of others
	certs  []*openpgp.Certification
}

// Bundle is a personal bundle that is being written.
type Bundle struct {
	t        testing.TB
	Dir      string
	keys     map[string]*mainKey
	vouches  map[string][]byte
	born     bool
	made     int
	sequence int64
	end      string // the digest of the newest record

	// EditRoot, when it is set, changes the root file of a born key before [Bundle.Birth] writes it. The record of the
	// birth lists the revocations of the root files as they were before the change.
	EditRoot func(*files.RootJSON)
}

// New makes an empty bundle and turns the switch of several main keys on until the test ends.
func New(t testing.TB) *Bundle {
	t.Helper()
	history.SeveralMainKeysForTest(t)
	b := &Bundle{t: t, Dir: t.TempDir(), keys: map[string]*mainKey{}, vouches: map[string][]byte{}}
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
	if len(k.certs) == 0 {
		return k.own
	}
	out, err := openpgp.MergeCertifications(k.own, k.certs...)
	return must(b, out, err)
}

func (b *Bundle) certify(issuer, target string) {
	b.t.Helper()
	i, t := b.keys[issuer], b.keys[target]
	ik, tk := b.read(i.own), b.read(t.own)
	plan, err := openpgp.PlanCertification(ik, tk, openpgp.CertificationParams{CeremonyTime: Born, UserIDs: []string{UserID}})
	plan = must(b, plan, err)
	is, err := openpgp.NewAdoptedIssuer(ik, i.signer)
	is = must(b, is, err)
	certs, err := openpgp.Certify(rand.Reader, is, plan)
	certs = must(b, certs, err)
	t.certs = append(t.certs, certs...)
	file, err := openpgp.CertificationFile(certs...)
	b.vouches[personalset.VouchName(target, issuer)] = must(b, file, err)
}

// Adopt writes the ceremony that adopts A.
func (b *Bundle) Adopt() {
	b.t.Helper()
	fp := b.Fingerprint("A")
	revocations := map[string]string{files.ReasonCompromised: files.Digest([]byte("c")), files.ReasonSuperseded: files.Digest([]byte("s"))}
	root := &files.RootJSON{
		Version: 1, Label: "A", Store: files.StoreSoftware, CreatedAt: Adopted.Format(time.RFC3339),
		OpenPGPFingerprint: fp, OpenPGPCreated: Adopted.Add(-time.Hour).Format(time.RFC3339), Adopted: true, Revocations: revocations,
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
	extra := map[string][]byte{}
	var revocations []files.RevocationEntry
	for i, label := range []string{"B", "C"} {
		by := []string{"A", "B"}[i]
		root := &files.RootJSON{
			Version: 1, Label: label, Store: files.StorePIV, CreatedAt: Born.Format(time.RFC3339),
			OpenPGPFingerprint: b.Fingerprint(label), OpenPGPCreated: Adopted.Add(-time.Hour).Format(time.RFC3339),
			Revocations: map[string]string{files.ReasonCompromised: files.Digest([]byte("c" + label)), files.ReasonSuperseded: files.Digest([]byte("s" + label))},
			StoreRef:    &files.StoreRef{Serial: Serial, Row: 2}, VouchedBy: by,
			Vouches: &files.Vouches{OpenPGPSHA256: files.Digest(b.vouches[personalset.VouchName(label, by)])},
		}
		for _, reason := range []string{files.ReasonCompromised, files.ReasonSuperseded} {
			revocations = append(revocations, files.RevocationEntry{Label: label, Reason: reason, SHA256: root.Revocations[reason]})
		}
		if b.EditRoot != nil {
			b.EditRoot(root)
		}
		data, err := root.Canonical()
		extra["roots/"+label+"/root.json"] = must(b, data, err)
		for _, p := range files.BornAttestationPaths(root) {
			extra[p] = []byte(p)
		}
	}
	b.apply("", "", extra, func(r *files.Record) {
		r.Revocations = revocations
		for _, label := range []string{"B", "C"} {
			r.Applied = append(r.Applied, map[string]any{"change": files.ChangeMakeMainKey, "object": "openpgp/" + label})
		}
	})
}

// Bind writes a ceremony that binds one new subkey under the key with the label, at the time at. what is sign,
// authenticate or encrypt, and name the delegation; an encryption key has no delegation.
func (b *Bundle) Bind(label, what, name string, at time.Time) {
	b.t.Helper()
	k := b.keys[label]
	key := b.read(k.own)
	issuer, err := openpgp.NewAdoptedIssuer(key, k.signer)
	issuer = must(b, issuer, err)
	var binding *openpgp.AdoptedBinding
	change, object := files.ChangeBindSubkey, "delegations/"+name
	if what == "encrypt" {
		scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
		scalar = must(b, scalar, err)
		sub, err := openpgp.NewEncryptionSubkey(scalar, at)
		sub = must(b, sub, err)
		binding, err = openpgp.BindAdoptedEncryptionSubkey(rand.Reader, issuer, sub, at)
		binding = must(b, binding, err)
		change, object = "identity", "openpgp/A" // any change of the key that is no addition of a delegated subkey
	} else {
		s, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		s = must(b, s, err)
		sub, err := openpgp.NewSubkey(&s.PublicKey, at)
		sub = must(b, sub, err)
		primary, err := openpgp.AdoptedPrimaryKey(key)
		primary = must(b, primary, err)
		back, err := openpgp.BackSign(digestSigner{s}, sub, []*openpgp.PrimaryKey{primary}, at)
		back = must(b, back, err)
		binding, err = openpgp.BindAdoptedSubkey(rand.Reader, issuer, openpgp.AdoptedBindParams{CeremonyTime: at, Subkey: sub.Packet(), BackSig: back[0], Capability: what})
		binding = must(b, binding, err)
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(k.own))
	held = must(b, held, err)
	own, err := openpgp.MergeBindings(k.own, held, binding)
	k.own = must(b, own, err)
	b.apply(change, object, nil, nil)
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
	b.made++
	b.sequence++
	folder := fmt.Sprintf("2026%04dT100000Z-apply", b.made)
	labels, named := []string{"A"}, "A"
	if b.born {
		labels, named = []string{"A", "B", "C"}, "B"
	}
	artifacts := map[string][]byte{}
	for p, data := range extra {
		artifacts[p] = data
	}
	set := "trust/" + personalset.SetName(b.sequence, files.Digest(b.full(named))) + "/"
	for _, label := range labels {
		cert := b.full(label)
		armoured, err := openpgp.ArmourPublicKey(cert)
		artifacts[set+b.Fingerprint(label)+".pgp"] = cert
		artifacts[set+b.Fingerprint(label)+".asc"] = must(b, armoured, err)
	}
	if b.born {
		for name, data := range b.vouches {
			artifacts[set+personalset.VouchesDir+"/"+name] = data
		}
	}
	wanted := []byte(fmt.Sprintf("name: bundle %d\n", b.made))
	transcript := []byte(fmt.Sprintf("ceremony %d\n", b.made))
	seq := b.sequence
	plan := files.Plan{Version: 1, Command: files.CommandApply, Ceremony: folder, LastRecordSHA256: b.end, TrustSequence: &seq,
		Wanted: []files.FileRef{{Path: "ritueel.yaml", SHA256: files.Digest(wanted)}}}
	record := files.Record{Version: 1, Command: files.CommandApply, Outcome: files.OutcomeCompleted, Ceremony: folder,
		PrevRecordSHA256: b.end, TrustSequence: seq, Wanted: plan.Wanted, TranscriptSHA256: files.Digest(transcript)}
	if change != "" {
		record.Applied = []any{map[string]any{"change": change, "object": object}}
	}
	if !b.born {
		record.Root = &files.PlanRoot{Label: "A", Store: files.StoreSoftware, OpenPGP: b.Fingerprint("A"), Copyable: true}
		plan.Root = record.Root
	}
	for p, data := range artifacts {
		record.Artifacts = append(record.Artifacts, files.FileRef{Path: p, SHA256: files.Digest(data)})
		b.put(p, data)
	}
	slices.SortFunc(record.Artifacts, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	if tweak != nil {
		tweak(&record)
	}
	planBytes, err := plan.Canonical()
	planBytes = must(b, planBytes, err)
	attempt := files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}
	attemptBytes, err := attempt.Canonical()
	record.PlanSHA256 = files.Digest(planBytes)
	recordBytes, rerr := record.Canonical()
	base := "history/" + folder + "/"
	b.put(base+files.PlanFile, planBytes)
	b.put(base+files.AttemptFile, must(b, attemptBytes, err))
	b.put(base+files.WantedDir+"/ritueel.yaml", wanted)
	b.put(base+files.TranscriptFile, transcript)
	b.put(base+files.RecordFile, must(b, recordBytes, rerr))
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
