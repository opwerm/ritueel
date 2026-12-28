// Package companytest writes company bundles for tests: the birth of a company's root on two root cards, completed or
// stopped and closed. The artifacts are those of [ceremony.MakeCompany] from software keys; the plan, the journals
// and the record are made by hand, and the attestation and sealed files hold no real content. It is for tests only.
package companytest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/recoverypair"
)

func init() {
	if !testing.Testing() {
		panic("companytest: this package is test support and is linked into a program that is not a test binary")
	}
}

// Born is the ceremony time of the first birth of a bundle.
var Born = time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)

// Row is the row of the keys on both cards.
const Row = 3

// Ceremony is one ceremony of a bundle. The digests in Record are made again by [Bundle.Write].
type Ceremony struct {
	Folder string
	Record *files.Record
	// Labels, Sequence and Outside are those of a birth: the labels, the number of the trust set and the files that
	// stay apart from the bundle, by name.
	Labels   [2]string
	Sequence int64
	Outside  map[string][]byte
}

// Path is the path of a file of the ceremony folder.
func (c *Ceremony) Path(name string) string { return "history/" + c.Folder + "/" + name }

// Bundle is a company bundle that is being written.
type Bundle struct {
	t   testing.TB
	Dir string
	// Files are the files of the bundle but the records, by path.
	Files      map[string][]byte
	Ceremonies []*Ceremony
	// NoRecovery leaves the backup recovery keys out of the next birth.
	NoRecovery bool
	// Takes makes the plan of the next birth one that takes over a pair in software: it writes no file of the pair.
	Takes bool
	// Settings, when it is set, makes the ritueel.yaml of the next birth from the label of its pair in software.
	Settings func(label string) []byte
	// HalfBorn are the keys that the next birth deletes first, by label. A key with no digest has no line in the
	// journal of births; its delete writes the lines that stand before those of the new keys.
	HalfBorn map[string]*files.CompanyHalfBorn
}

// New makes an empty bundle.
func New(t testing.TB) *Bundle {
	t.Helper()
	return &Bundle{t: t, Dir: t.TempDir(), Files: map[string][]byte{"ritueel.yaml": []byte("name: Example Co\n")}}
}

func (b *Bundle) check(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *Bundle) canonical(v any) []byte {
	b.t.Helper()
	data, err := canonjson.Marshal(v)
	b.check(err)
	return data
}

// Write makes the digests of every record again from the files and the records before it, and writes the bundle anew.
// A listed file that is not in Files keeps the digest it had. It returns the digest of the newest record.
func (b *Bundle) Write() (last string) {
	b.t.Helper()
	b.check(os.RemoveAll(b.Dir))
	all := maps.Clone(b.Files)
	of := func(path, was string) string {
		if data, ok := b.Files[path]; ok {
			return files.Digest(data)
		}
		return was
	}
	for _, c := range b.Ceremonies {
		r := c.Record
		if r == nil {
			continue
		}
		r.PrevRecordSHA256 = last
		for i, a := range r.Artifacts {
			r.Artifacts[i].SHA256 = of(a.Path, a.SHA256)
		}
		for i, w := range r.Wanted {
			r.Wanted[i].SHA256 = of(c.Path("wanted/"+w.Path), w.SHA256)
		}
		r.TranscriptSHA256 = of(c.Path(files.TranscriptFile), r.TranscriptSHA256)
		if r.Command == files.CommandApply {
			r.PlanSHA256 = of(c.Path(files.PlanFile), r.PlanSHA256)
			r.AttemptSHA256 = of(c.Path(files.AttemptFile), r.AttemptSHA256)
			r.BirthsSHA256 = of(c.Path(files.BirthsFile), r.BirthsSHA256)
			r.SignaturesSHA256 = of(c.Path(files.SignaturesFile), r.SignaturesSHA256)
		} else {
			closed := "history/" + r.Closes.Ceremony + "/"
			r.Closes.AttemptSHA256 = of(closed+files.AttemptFile, r.Closes.AttemptSHA256)
			r.Closes.BirthsSHA256 = of(closed+files.BirthsFile, r.Closes.BirthsSHA256)
			r.Closes.SignaturesSHA256 = of(closed+files.SignaturesFile, r.Closes.SignaturesSHA256)
		}
		data := b.canonical(r)
		all[c.Path(files.RecordFile)] = data
		last = files.Digest(data)
	}
	for path, data := range all {
		p := filepath.Join(b.Dir, filepath.FromSlash(path))
		b.check(os.MkdirAll(filepath.Dir(p), 0o700))
		b.check(os.WriteFile(p, data, 0o600))
	}
	return last
}

// Root is the root.json of the label.
func (b *Bundle) Root(label string) *files.RootJSON {
	b.t.Helper()
	r, err := files.ReadRootJSON(b.Files["roots/"+label+"/"+files.RootJSONFile])
	b.check(err)
	return r
}

// EditRoot changes the root.json of the label.
func (b *Bundle) EditRoot(label string, edit func(*files.RootJSON)) {
	b.t.Helper()
	r := b.Root(label)
	edit(r)
	data, err := r.Canonical()
	b.check(err)
	b.Files["roots/"+label+"/"+files.RootJSONFile] = data
}

// SetDir is the folder of the trust set of a birth, trust/<number>-<8 characters>.
func (b *Bundle) SetDir(c *Ceremony) string {
	b.t.Helper()
	for _, a := range c.Record.Artifacts {
		if rest, ok := strings.CutPrefix(a.Path, "trust/"); ok {
			name, _, _ := strings.Cut(rest, "/")
			return "trust/" + name
		}
	}
	b.t.Fatal("the ceremony lists no trust set")
	return ""
}

// next is the number after those that stand under trust/.
func (b *Bundle) next() int64 {
	var high int64
	for path := range b.Files {
		rest, ok := strings.CutPrefix(path, "trust/")
		number, _, _ := strings.Cut(rest, "-")
		if n, err := strconv.ParseInt(number, 10, 64); ok && err == nil && n > high {
			high = n
		}
	}
	return high + 1
}

func (b *Bundle) folder(command string) string {
	return fmt.Sprintf("202611%02dT100000Z-%s", 14+len(b.Ceremonies), command)
}

// key is a software key in the place of one on a card, and its DER SubjectPublicKeyInfo.
func (b *Bundle) key() (*ecdsa.PrivateKey, []byte) {
	b.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	b.check(err)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	b.check(err)
	return k, der
}

// pair is the recovery-pair.json of the card's key, with a paper half that nobody keeps.
func (b *Bundle) pair(card *ecdsa.PublicKey) []byte {
	b.t.Helper()
	seed := make([]byte, recoverypair.SeedSize)
	_, _ = rand.Read(seed)
	point, err := card.ECDH()
	b.check(err)
	pair, err := recoverypair.NewPair(seed, point)
	b.check(err)
	return b.canonical(pair)
}

// certificate is a certificate of the key, in the place of the attestation of its slot.
func (b *Bundle) certificate(k *ecdsa.PrivateKey) []byte {
	b.t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: Born, NotAfter: Born.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	b.check(err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Birth adds the completed birth of the keys of the two labels.
func (b *Bundle) Birth(first, second string) *Ceremony {
	b.t.Helper()
	labels := [2]string{first, second}
	last := b.Write()
	c := &Ceremony{Folder: b.folder("apply"), Labels: labels, Sequence: b.next(), Outside: map[string][]byte{}}
	at := Born.AddDate(0, 0, len(b.Ceremonies))
	stamp := at.Format(time.RFC3339)
	cards := map[string]string{first: "root-1", second: "root-2"}
	serials := map[string]string{first: "1234567", second: "7654321"}

	in := ceremony.CompanyMakeIn{
		Name: "Example Co", Address: "release@example.com", Test: true, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		Labels: labels, Serials: map[string]*big.Int{}, Attested: map[ceremony.CompanyKey][]byte{}, Recovery: map[string][]byte{},
	}
	signers := map[ceremony.CompanyKey]crypto.Signer{}
	var births []byte
	pins, prints := map[string]string{}, map[string]string{}
	for _, l := range labels {
		h := b.HalfBorn[l]
		if h == nil {
			continue
		}
		slots := files.RootCardSlots(Row)
		for j, k := range []*files.HalfBornKey{h.X509Root, h.OpenPGPPrimary, h.BackupRecovery} {
			if k == nil || k.PublicKeySHA256 == "" {
				continue
			}
			births = append(append(births, b.canonical(&files.BirthLine{At: stamp, Label: l, Purpose: files.PurposeHalfBornDeleted,
				Store: files.StorePIV, Place: serials[l] + "/" + slots[[]int{0, 1, 3}[j]], PublicKeySHA256: k.PublicKeySHA256})...), '\n')
		}
	}
	for i, l := range labels {
		in.Serials[l] = new(big.Int).Lsh(big.NewInt(int64(i)+5), 100) // a serial has 64 bits or more
		purposes := []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary}
		if !b.NoRecovery {
			purposes = append(purposes, port.PurposeBackupRecovery)
		}
		for _, purpose := range purposes {
			k, der := b.key()
			key := ceremony.CompanyKey{Label: l, Purpose: purpose}
			signers[key], in.Attested[key] = k, der
			line := &files.BirthLine{At: stamp, Label: l, Purpose: purpose, Store: files.StorePIV, Place: "a card", PublicKeySHA256: files.Digest(der)}
			births = append(append(births, b.canonical(line)...), '\n')
			switch purpose {
			case port.PurposeX509Root:
				pins[l] = files.Digest(der)
			case port.PurposeOpenPGPPrimary:
				fp, err := openpgp.Fingerprint(&k.PublicKey, at)
				b.check(err)
				prints[l] = fp
			case port.PurposeBackupRecovery:
				in.Recovery[l] = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
				line.Purpose = files.PurposeRecoveryProven
				births = append(append(births, b.canonical(line)...), '\n')
			}
		}
	}

	var signatures []byte
	var planned, made []any
	revocations := map[string]map[string]string{first: {}, second: {}}
	for _, s := range ceremony.PlanCompanySignatures(labels, c.Sequence) {
		entry := map[string]any{"n": int64(s.N), "kind": s.Kind, "subject": s.Label, "key": s.Label}
		if s.Reason != "" {
			entry["reason"] = s.Reason
		}
		planned = append(planned, entry)
	}
	in.Signer = func(_ context.Context, key ceremony.CompanyKey) (crypto.Signer, error) { return signers[key], nil }
	in.After = func(s ceremony.CompanySignature, digest string) error {
		key := pins[s.Label]
		if s.Purpose == port.PurposeOpenPGPPrimary {
			key = prints[s.Label]
		}
		line := &files.SignatureLine{At: stamp, N: int64(s.N), Kind: s.Kind, Key: key, SignatureSHA256: digest}
		signatures = append(append(signatures, b.canonical(line)...), '\n')
		entry := maps.Clone(planned[s.N-1].(map[string]any))
		entry["signature_sha256"] = digest
		made = append(made, entry)
		if s.Reason != "" {
			revocations[s.Label][s.Reason] = digest
		}
		return nil
	}
	out, err := ceremony.MakeCompany(context.Background(), in)
	b.check(err)
	for _, f := range out.Outside {
		c.Outside[f.Path] = f.Data
	}

	rec := &files.Record{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: c.Sequence, Signatures: made, Wanted: []files.FileRef{{Path: "ritueel.yaml"}}}
	c.Record = rec
	add := func(path string, data []byte) {
		b.Files[path] = data
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: path})
	}
	for _, f := range out.Files {
		add(f.Path, f.Data)
	}
	ends, err := pki.AddMonths(at, pki.RootValidityMonths)
	b.check(err)
	plan := &files.Plan{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, TrustSequence: &c.Sequence,
		LastRecordSHA256: last, Signatures: planned, CompanyBirth: &files.CompanyBirthPlan{
			Name: in.Name, ReleaseAddress: in.Address, Test: in.Test, Ends: ends.Format(time.RFC3339),
			Reasons: []string{files.ReasonCompromised, files.ReasonSuperseded},
			Writes:  []string{"roots/*/root.json"}, OutsideFiles: []string{"*.removal.jws"},
		}}
	if !b.NoRecovery && !b.Takes {
		// the birth makes its pair in software, so its file is written
		plan.CompanyBirth.OutsideFiles = append(plan.CompanyBirth.OutsideFiles, files.SoftwarePairFile)
	}
	for _, l := range labels {
		rec.Applied = append(rec.Applied, map[string]any{"change": files.ChangeMakeCompanyKey, "object": l})
		root := &files.RootJSON{
			Version: 1, Label: l, Store: files.StorePIV, Test: true, CreatedAt: stamp, X509SPKISHA256: pins[l],
			OpenPGPFingerprint: prints[l], OpenPGPCreated: stamp, Revocations: revocations[l],
			RemovalSHA256: files.Digest(c.Outside[pins[l]+".removal.jws"]),
			StoreRef:      &files.StoreRef{Serial: serials[l], Row: Row},
		}
		data, err := root.Canonical()
		b.check(err)
		add("roots/"+l+"/"+files.RootJSONFile, data)
		for _, p := range files.CompanyAttestationPaths(root, !b.NoRecovery) {
			data := []byte(p + " " + c.Folder)
			if !b.NoRecovery && strings.HasSuffix(p, "/slot-"+files.RootCardSlots(Row)[3]+".pem") {
				k := signers[ceremony.CompanyKey{Label: l, Purpose: port.PurposeBackupRecovery}].(*ecdsa.PrivateKey)
				add(files.RecoveryPairPath(l), b.pair(&k.PublicKey))
				data = b.certificate(k)
			}
			add(p, data)
		}
		sealed := []byte("sealed " + cards[l] + " " + c.Folder)
		add(files.SealedCardPath(cards[l], files.Digest(sealed)), sealed)
		for _, reason := range []string{files.ReasonCompromised, files.ReasonSuperseded} {
			rec.Revocations = append(rec.Revocations, files.RevocationEntry{Label: l, Reason: reason, SHA256: revocations[l][reason]})
		}
		rec.Revocations = append(rec.Revocations, files.RevocationEntry{Label: l, Reason: files.ReasonRootRemoval, SHA256: root.RemovalSHA256})

		slots := files.RootCardSlots(Row)
		certificateName, err := pki.RootCommonName(in.Name, l, in.Test)
		b.check(err)
		userID, err := openpgp.UserID(in.Name, l, in.Address, in.Test)
		b.check(err)
		k := files.CompanyKeyPlan{Label: l, Card: cards[l], Serial: serials[l], Row: Row,
			Slots:             files.CompanySlots{X509Root: slots[0], OpenPGPPrimary: slots[1]},
			CertificateSerial: in.Serials[l].Text(16), Needs: files.NeedsOfCompanyKey(files.RootCardFirmware),
			CertificateName: certificateName, UserID: userID, Rules: files.RulesOfCompanyKey(Row, !b.NoRecovery),
			CardSteps: files.StepsOfCompanyKey(0, !b.NoRecovery)}
		if !b.NoRecovery {
			k.Slots.BackupRecovery = slots[3]
		}
		if h := b.HalfBorn[l]; h != nil {
			k.HalfBorn = h
			n := 0
			for _, x := range []*files.HalfBornKey{h.X509Root, h.OpenPGPPrimary, h.BackupRecovery} {
				if x != nil {
					n++
				}
			}
			k.CardSteps = files.StepsOfCompanyKey(n, !b.NoRecovery)
		}
		request, answer, err := files.CardSecretsRequestPaths("card-secrets-" + cards[l])
		b.check(err)
		k.Request = files.FileRef{Path: request, SHA256: files.Digest([]byte(request))}
		k.Answer = files.FileRef{Path: answer, SHA256: files.Digest([]byte(answer))}
		plan.CompanyBirth.Keys = append(plan.CompanyBirth.Keys, k)
	}
	if !b.NoRecovery {
		k, _ := b.key()
		record := b.pair(&k.PublicKey)
		add(files.SoftwarePairPath(labels[0]), record)
		if b.Settings != nil {
			pair, err := recoverypair.ParsePair(record)
			b.check(err)
			b.Files["ritueel.yaml"] = b.Settings(pair.Label())
		}
	}
	plan.Applies = rec.Applied

	planData := b.canonical(plan)
	b.Files[c.Path(files.PlanFile)] = planData
	b.Files[c.Path(files.AttemptFile)] = b.canonical(&files.Attempt{Version: 1, Ceremony: c.Folder, PlanSHA256: files.Digest(planData)})
	b.Files[c.Path(files.TranscriptFile)] = []byte("transcript " + c.Folder)
	b.Files[c.Path("wanted/ritueel.yaml")] = b.Files["ritueel.yaml"]
	b.Files[c.Path(files.BirthsFile)] = births
	b.Files[c.Path(files.SignaturesFile)] = signatures
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
	return c
}

// Close turns the birth into one that stopped: it has no record, the files that keep does not take are not there, and
// a closing record lists those that stand.
func (b *Bundle) Close(birth *Ceremony, keep func(path string) bool) *Ceremony {
	b.t.Helper()
	c := &Ceremony{Folder: b.folder("close")}
	c.Record = &files.Record{Version: 1, Ceremony: c.Folder, Command: files.CommandClose, Outcome: files.OutcomeClosed,
		Artifacts: []files.FileRef{}, Closes: &files.Closes{Ceremony: birth.Folder, Reason: "stopped", BirthsSHA256: files.JournalAbsent,
			SignaturesSHA256: files.JournalAbsent}}
	for _, a := range birth.Record.Artifacts {
		if keep(a.Path) {
			c.Record.Artifacts = append(c.Record.Artifacts, a)
		} else {
			delete(b.Files, a.Path)
		}
	}
	slices.SortFunc(c.Record.Artifacts, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	birth.Record = nil
	delete(b.Files, birth.Path("wanted/ritueel.yaml"))
	delete(b.Files, birth.Path(files.TranscriptFile))
	b.Files[c.Path(files.TranscriptFile)] = []byte("transcript " + c.Folder)
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
	return c
}
