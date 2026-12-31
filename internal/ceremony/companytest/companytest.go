// Package companytest writes company bundles for tests: the birth of a company's root on two root cards, completed or
// stopped and closed, its renewals, an added root key, the end of a key and the revocation of one. The artifacts are those
// of [ceremony.MakeCompany], [ceremony.RenewCompany], [ceremony.AddCompanyKey], [ceremony.RetireCompanyKey] and
// [ceremony.DraftCompanyRevocation] from software keys; the plan, the journals and the record are made by hand, and the
// attestation and sealed files hold no real content. It is for tests only.
package companytest

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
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
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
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
	// CertificateOnly makes the next birth, and each renewal after it, those of a certificate root: no OpenPGP primary.
	CertificateOnly bool
	// Takes makes the plan of the next birth one that takes over a pair in software: it writes no file of the pair.
	Takes bool
	// Settings, when it is set, makes the ritueel.yaml of the next birth from the label of its pair in software.
	Settings func(label string) []byte
	// HalfBorn are the keys that the next birth deletes first, by label. A key with no digest has no line in the
	// journal of births; its delete writes the lines that stand before those of the new keys.
	HalfBorn map[string]*files.CompanyHalfBorn
	// RevokeAfter is the time from the newest root list to the next revocation. It is 30 days when it is zero.
	RevokeAfter time.Duration
	// signers are the keys of every birth.
	signers map[ceremony.CompanyKey]crypto.Signer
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
		for _, q := range r.Requests {
			for i, a := range q.Artifacts {
				q.Artifacts[i].SHA256 = of(a.Path, a.SHA256)
			}
		}
		for i, w := range r.Wanted {
			r.Wanted[i].SHA256 = of(c.Path("wanted/"+w.Path), w.SHA256)
		}
		r.TranscriptSHA256 = of(c.Path(files.TranscriptFile), r.TranscriptSHA256)
		switch r.Command {
		case files.CommandRevoke: // it has no plan, no attempt and no journal
		case files.CommandApply:
			r.PlanSHA256 = of(c.Path(files.PlanFile), r.PlanSHA256)
			r.AttemptSHA256 = of(c.Path(files.AttemptFile), r.AttemptSHA256)
			r.BirthsSHA256 = of(c.Path(files.BirthsFile), r.BirthsSHA256)
			r.SignaturesSHA256 = of(c.Path(files.SignaturesFile), r.SignaturesSHA256)
		default:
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

// Signer is the software key in the place of the key of a label on its card, so that a test can forge what a card
// signs. It is nil when no birth made the key.
func (b *Bundle) Signer(label, purpose string) crypto.Signer {
	return b.signers[ceremony.CompanyKey{Label: label, Purpose: purpose}]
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
	if b.CertificateOnly {
		in.CertificateOnly, in.Address = true, ""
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
		purposes := []string{port.PurposeX509Root}
		if !b.CertificateOnly {
			purposes = append(purposes, port.PurposeOpenPGPPrimary)
		}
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
	in.Before = func(s ceremony.CompanySignature) error {
		entry := map[string]any{"n": int64(s.N), "kind": s.Kind, "subject": s.Label, "key": s.Label}
		if s.Kind == files.KindRootList {
			entry["subject"] = files.CompanyListSubject
		}
		if s.Reason != "" {
			entry["reason"] = s.Reason
		}
		planned = append(planned, entry)
		return nil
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
	if b.signers == nil {
		b.signers = map[ceremony.CompanyKey]crypto.Signer{}
	}
	maps.Copy(b.signers, signers)
	for _, f := range out.Outside {
		c.Outside[f.Path] = f.Data
	}

	rec := &files.Record{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: c.Sequence, Signatures: made, Wanted: []files.FileRef{{Path: "ritueel.yaml"}}, CertificateOnly: b.CertificateOnly}
	if b.CertificateOnly { // a record of version 2 has it always
		rec.Confirmation = &files.Confirmation{By: files.ConfirmedTyped, At: stamp}
	}
	rec.Version = rec.LowestVersion()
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
			CertificateOnly: b.CertificateOnly, Name: in.Name, ReleaseAddress: in.Address, Test: in.Test, Ends: ends.Format(time.RFC3339),
			Writes: []string{"roots/*/root.json"}, OutsideFiles: []string{"*.removal.jws"},
		}}
	plan.Version, plan.CompanyBirth.Reasons = plan.LowestVersion(), plan.CompanyBirth.RevocationReasons()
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
		if b.CertificateOnly {
			root.CertificateOnly, root.OpenPGPCreated, root.Revocations = true, "", nil
			root.Version = root.LowestVersion()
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
		for _, reason := range plan.CompanyBirth.RevocationReasons() {
			rec.Revocations = append(rec.Revocations, files.RevocationEntry{Label: l, Reason: reason, SHA256: revocations[l][reason]})
		}
		rec.Revocations = append(rec.Revocations, files.RevocationEntry{Label: l, Reason: files.ReasonRootRemoval, SHA256: root.RemovalSHA256})

		slots := files.SlotsOfCompanyKey(Row, b.CertificateOnly, !b.NoRecovery)
		certificateName, err := pki.RootCommonName(in.Name, l, in.Test)
		b.check(err)
		userID := ""
		if !b.CertificateOnly {
			userID, err = openpgp.UserID(in.Name, l, in.Address, in.Test)
			b.check(err)
		}
		k := files.CompanyKeyPlan{Label: l, Card: cards[l], Serial: serials[l], Row: Row, Slots: slots,
			CertificateSerial: in.Serials[l].Text(16), Needs: files.NeedsOfCompanyKey(files.RootCardFirmware),
			CertificateName: certificateName, UserID: userID, Rules: files.RulesOfCompanySlots(Row, slots),
			CardSteps: files.StepsOfCompanySlots(0, slots)}
		if h := b.HalfBorn[l]; h != nil {
			k.HalfBorn = h
			n := 0
			for _, x := range []*files.HalfBornKey{h.X509Root, h.OpenPGPPrimary, h.BackupRecovery} {
				if x != nil {
					n++
				}
			}
			k.CardSteps = files.StepsOfCompanySlots(n, slots)
		}
		request, answer, err := files.CardSecretsRequestPaths("card-secrets-" + cards[l])
		b.check(err)
		k.Request = &files.FileRef{Path: request, SHA256: files.Digest([]byte(request))}
		k.Answer = &files.FileRef{Path: answer, SHA256: files.Digest([]byte(answer))}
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

// Renewal is how [Bundle.Renew] makes a renewal.
type Renewal struct {
	// Reason is the root_reason of the plan and the record: why the card is not the card of the year.
	Reason string
	// After is the time since the ceremony of the set that is renewed. It is eleven months when it is zero.
	After time.Duration
	// Request is the request of an intermediate for the DNS names Names that the key signs too, or nil.
	Request *requesttest.Request
	Names   []string
	// Delegation is the name of the delegation of the request when it is not its stem: a renewal.
	Delegation string
	// NoVouch makes the renewal without the vouches that an overlap asks for, as no ritueel does.
	NoVouch bool
	// VouchFor makes it vouch for a key that no overlap asks for, as no ritueel does.
	VouchFor string
	// Forgets makes the CRL of the key without the entries that the history asks for, as no ritueel does.
	Forgets bool
}

// newest is the folder of the newest trust set of a completed ceremony, the lists of every such set, and the numbers of
// the sets of stopped ceremonies.
func (b *Bundle) newest() (set string, earlier []history.RootList, dead []int64) {
	b.t.Helper()
	for _, c := range b.Ceremonies {
		if c.Record == nil || c.Record.Command == files.CommandClose {
			continue
		}
		set = b.SetDir(c)
		list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
		b.check(err)
		named := history.RootList{Name: strings.TrimPrefix(set, "trust/")}
		for _, r := range list.Roots {
			named.Keys = append(named.Keys, history.RootKey{Label: r.Label, Pin: r.X509SPKISHA256, Fingerprint: r.OpenPGPFingerprint})
		}
		earlier = append(earlier, named)
	}
	// The numbers of the sets that no completed ceremony lists are those of stopped ones.
	listed := map[int64]bool{}
	for _, l := range earlier {
		number, _, _ := strings.Cut(l.Name, "-")
		n, err := strconv.ParseInt(number, 10, 64)
		b.check(err)
		listed[n] = true
	}
	for n := int64(1); n < b.next(); n++ {
		if !listed[n] {
			dead = append(dead, n)
		}
	}
	return set, earlier, dead
}

// address is the release address of the company, which a certificate root has not.
func (b *Bundle) address() string {
	if b.CertificateOnly {
		return ""
	}
	return "release@example.com"
}

// revokeAt is the time of the next revocation.
func (b *Bundle) revokeAt(list *rootlist.List) time.Time {
	if b.RevokeAfter == 0 {
		return list.SignedAt.Add(30 * 24 * time.Hour)
	}
	return list.SignedAt.Add(b.RevokeAfter)
}

// Revoke adds the completed revoke of the root key of the label, for the reason, RevokeAfter after the newest root list. The
// other key signs, or each key that stays (revoke.go). The artifacts are those of [ceremony.DraftCompanyRevocation]; the
// revocation file and the removal authorisation are those that the birth left outside. A certificate root has no
// revocation file.
func (b *Bundle) Revoke(label, reason string) *Ceremony {
	b.t.Helper()
	last := b.Write()
	set, earlier, dead := b.newest()
	list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
	b.check(err)
	if len(list.Roots) > 2 {
		return b.revokeBySeveral(label, reason)
	}
	signer := ""
	for _, r := range list.Roots {
		if r.Label != label {
			signer = r.Label
		}
	}
	gone, stays := b.Root(label), b.Root(signer)
	at := b.revokeAt(list)
	stamp := at.Format(time.RFC3339)
	c := &Ceremony{Folder: at.Format("20060102T150405Z") + "-revoke", Sequence: b.next()}
	removal := b.Outside(gone.X509SPKISHA256 + ".removal.jws")
	draft, err := ceremony.DraftCompanyRevocation(ceremony.CompanyRevocationIn{
		Name: "Example Co", Address: b.address(), Test: true, CertificateOnly: b.CertificateOnly, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		PreviousList: b.Files[set+"/root-list.json"], PreviousCABundle: b.Files[set+"/ca-bundle.pem"], PreviousKeyring: b.Files[set+"/keyring.gpg"],
		Earlier: earlier, DeadNumbers: dead, PreviousCRLs: b.CRLs(set), Label: label, Signer: signer, Removal: removal,
		Entries: map[string][]pki.CRLEntry{signer: b.entries(signer, &ceremony.KeyRevocation{Label: label, At: at, Reason: reason})}})
	b.check(err)
	made, signature, err := draft.Sign(context.Background(), b.Signer(signer, port.PurposeX509Root))
	b.check(err)
	c.Record = &files.Record{Version: files.WindowRecordVersion, Ceremony: c.Folder, Command: files.CommandRevoke, Outcome: files.OutcomeCompleted,
		StartedAt: stamp, FinishedAt: stamp, Confirmation: &files.Confirmation{By: ceremony.ConfirmedTyped, At: stamp}, TrustSequence: c.Sequence,
		Applied:    []any{map[string]any{"change": files.ChangeRevokeCompanyKey, "object": "roots/" + label}},
		Signatures: files.CompanyRevokeSignatures(signature),
		Root:       &files.PlanRoot{Label: signer, Store: files.StorePIV, X509: stays.X509SPKISHA256, OpenPGP: stays.OpenPGPFingerprint, Test: true},
		Revokes: &files.RevokedKey{Label: label, Fingerprint: gone.OpenPGPFingerprint, X509SPKISHA256: gone.X509SPKISHA256, Reason: reason,
			RevocationSHA256: gone.Revocations[reason], RemovalSHA256: files.Digest(removal), BaseSet: set, TrustSet: draft.SetDir()},
		CertificateOnly: b.CertificateOnly}
	for _, f := range made {
		b.Files[f.Path] = f.Data
		c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: f.Path})
	}
	b.Files[c.Path(files.TranscriptFile)] = []byte("transcript " + c.Folder)
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
	return c
}

// Outside is a file that a birth of the bundle left outside it, by name.
func (b *Bundle) Outside(name string) []byte {
	b.t.Helper()
	for _, c := range b.Ceremonies {
		if data, ok := c.Outside[name]; ok {
			return data
		}
	}
	b.t.Fatalf("no birth left the file %s", name)
	return nil
}

// ThiefList is a root list as a thief with the card of the label makes it: the roots of the newest list under the number
// sequence, signed with the key of that label and the certificate that it has. Its place in the history is invented when
// other is set, so that it is another list of the same number.
func (b *Bundle) ThiefList(label string, sequence int64, other bool) rootlist.Signed {
	b.t.Helper()
	set, _, _ := b.newest()
	list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
	b.check(err)
	spec := trustset.ListSpec{Sequence: sequence, SignedAt: list.SignedAt, LastRecordSHA256: list.LastRecordSHA256}
	if other || spec.LastRecordSHA256 == "" {
		spec.LastRecordSHA256 = strings.Repeat("7", 64)
	}
	at := 0
	for i, r := range list.Roots {
		spec.Roots = append(spec.Roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
		if r.Label == label {
			at = i
		}
	}
	data, err := trustset.MarshalList(spec)
	b.check(err)
	rest := b.Files[set+"/ca-bundle.pem"]
	var block *pem.Block
	for range at + 1 {
		block, rest = pem.Decode(rest)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	b.check(err)
	signer, err := trustset.NewKeySigner(label, cert, b.Signer(label, port.PurposeX509Root))
	b.check(err)
	protected := base64.RawURLEncoding.EncodeToString(b.canonical(map[string]any{"alg": jws.AlgES384, "kid": jws.Pin(cert), "typ": rootlist.ListTyp,
		"x5c": []any{base64.StdEncoding.EncodeToString(cert.Raw)}}))
	sig, err := signer.SignES384(jws.SigningInput(protected, data))
	b.check(err)
	return rootlist.Signed{JSON: data, JWS: b.canonical(map[string]any{"signatures": []any{
		map[string]any{"protected": protected, "signature": base64.RawURLEncoding.EncodeToString(sig)}}})}
}

// Renew adds the completed renewal of the company's root by the key of the label: the artifacts are those of
// [ceremony.RenewCompany] on the newest trust set of a completed ceremony.
func (b *Bundle) Renew(label string, how Renewal) *Ceremony {
	b.t.Helper()
	last := b.Write()
	set, earlier, dead := b.newest()
	list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
	b.check(err)
	after := how.After
	if after == 0 {
		after = 335 * 24 * time.Hour
	}
	at := list.SignedAt.Add(after)
	stamp := at.Format(time.RFC3339)
	c := &Ceremony{Folder: at.Format("20060102T150405Z") + "-apply", Sequence: b.next()}
	root := b.Root(label)

	vouchFor := b.overlap(list)
	if vouchFor == label || how.NoVouch {
		vouchFor = ""
	}
	if how.VouchFor != "" {
		vouchFor = how.VouchFor
	}

	var signatures []byte
	var planned, made []any
	in := ceremony.CompanyRenewIn{
		Name: "Example Co", Address: b.address(), Test: true, CertificateOnly: b.CertificateOnly, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		PreviousList: b.Files[set+"/root-list.json"], PreviousCABundle: b.Files[set+"/ca-bundle.pem"], PreviousKeyring: b.Files[set+"/keyring.gpg"],
		PreviousCRLs: b.CRLs(set), PreviousVouches: b.Vouches(set), VouchFor: vouchFor,
		Earlier: earlier, DeadNumbers: dead, Label: label, Serial: new(big.Int).Lsh(big.NewInt(int64(len(b.Ceremonies))+9), 100),
		Signer: func(_ context.Context, key ceremony.CompanyKey) (crypto.Signer, error) { return b.signers[key], nil },
		Before: func(s ceremony.CompanySignature) error {
			subject := s.Label
			switch s.Kind {
			case "intermediate-certificate":
				subject = how.Request.Stem
			case files.KindOpenPGPVouch, files.KindCrossCertificate:
				subject = vouchFor
			case files.KindRootList:
				subject = files.CompanyListSubject
			}
			planned = append(planned, map[string]any{"n": int64(s.N), "kind": s.Kind, "subject": subject})
			return nil
		},
		After: func(s ceremony.CompanySignature, digest string) error {
			key := root.X509SPKISHA256
			if s.Purpose == port.PurposeOpenPGPPrimary {
				key = root.OpenPGPFingerprint
			}
			line := &files.SignatureLine{At: stamp, N: int64(s.N), Kind: s.Kind, Key: key, SignatureSHA256: digest}
			signatures = append(append(signatures, b.canonical(line)...), '\n')
			entry := maps.Clone(planned[s.N-1].(map[string]any))
			entry["signature_sha256"] = digest
			made = append(made, entry)
			return nil
		},
	}
	if !how.Forgets {
		in.Entries = b.entries(label, nil)
	}
	if how.Request != nil {
		in.Intermediate = &ceremony.CompanyIntermediateIn{Stem: how.Request.Stem, Request: how.Request.CSR, Serial: new(big.Int).Add(in.Serial, big.NewInt(1))}
		if how.Request.Plain() {
			in.Intermediate.Plain = &ceremony.PlainIntermediateIn{Limits: pki.PlainLimits{DNS: how.Names, Servers: true, Clients: true}, FirstSigned: at}
		}
	}
	if vouchFor != "" {
		in.CrossSerial = new(big.Int).Lsh(big.NewInt(int64(len(b.Ceremonies))+121), 100)
	}
	out, err := ceremony.RenewCompany(context.Background(), in)
	b.check(err)

	rootPlan := &files.PlanRoot{Label: label, Store: files.StorePIV, X509: root.X509SPKISHA256, OpenPGP: root.OpenPGPFingerprint}
	rec := &files.Record{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: c.Sequence, Signatures: made, Root: rootPlan, RootReason: how.Reason, Wanted: []files.FileRef{{Path: "ritueel.yaml"}},
		Applied: []any{
			map[string]any{"change": files.ChangeRenew, "object": "roots/" + label},
			map[string]any{"change": files.ChangeRenew, "object": files.RenewRootList},
		}}
	c.Record = rec
	for _, f := range out.Files {
		b.Files[f.Path] = f.Data
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: f.Path})
	}

	// The ends before and after are those that the files say.
	now, err := rootlist.ParseList(b.Files[out.SetDir+"/root-list.json"])
	b.check(err)
	at0 := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == label })
	certEnd := func(set string) string {
		data := b.Files[set+"/ca-bundle.pem"]
		for i := 0; ; i++ {
			block, rest := pem.Decode(data)
			if i < at0 {
				data = rest
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			b.check(err)
			return cert.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	listEnd := func(l *rootlist.List) string { return l.ExpiresAt.UTC().Format(time.RFC3339) }
	item := func(object, key, before, ends string) files.RenewalItem {
		return files.RenewalItem{Object: object, Key: key, EndsBefore: before, Ends: ends}
	}
	plan := &files.Plan{Version: 1, Ceremony: c.Folder, Command: files.CommandApply, TrustSequence: &c.Sequence, MadeAt: stamp, CeremonyTime: stamp,
		LastRecordSHA256: last, Root: rootPlan, RootReason: how.Reason, Signatures: planned, Applies: rec.Applied,
		Renewal: &files.RenewalPlan{PreviousSet: set, Writes: []string{fmt.Sprintf("trust/%d-*/root-list.json", c.Sequence)},
			CertificateSerial: in.Serial.Text(16), Card: cardOf(root),
			CardSerial: root.StoreRef.Serial, Row: root.StoreRef.Row, Items: []files.RenewalItem{
				item("roots/"+label, root.X509SPKISHA256, certEnd(set), certEnd(out.SetDir)),
				// The primary of a company's root ends when its certificate does.
				item("roots/"+label, root.OpenPGPFingerprint, certEnd(set), certEnd(out.SetDir)),
				item(files.RenewRootList, root.X509SPKISHA256, listEnd(list), listEnd(now)),
			}}}
	if b.CertificateOnly {
		plan.Renewal.CertificateOnly = true
		plan.Renewal.Items = slices.Delete(plan.Renewal.Items, 1, 2)
	}
	if how.Request != nil {
		b.signed(how, out, rec, plan, in.Intermediate.Serial)
	}
	if vouchFor != "" {
		plan.Renewal.VouchesFor, plan.Renewal.CrossSerial = vouchFor, in.CrossSerial.Text(16)
	}
	for _, f := range out.Files {
		if name := strings.TrimPrefix(f.Path, out.SetDir+"/"); files.IsVouchName(name) || files.IsCRLName(name) {
			plan.Renewal.Writes = append(plan.Renewal.Writes, fmt.Sprintf("trust/%d-*/%s", c.Sequence, name))
		}
	}
	rec.Version, plan.Version = rec.LowestVersion(), plan.LowestVersion()
	planData := b.canonical(plan)
	b.Files[c.Path(files.PlanFile)] = planData
	b.Files[c.Path(files.AttemptFile)] = b.canonical(&files.Attempt{Version: 1, Ceremony: c.Folder, Root: label, PlanSHA256: files.Digest(planData)})
	b.Files[c.Path(files.TranscriptFile)] = []byte("transcript " + c.Folder)
	b.Files[c.Path("wanted/ritueel.yaml")] = b.Files["ritueel.yaml"]
	b.Files[c.Path(files.BirthsFile)] = []byte{}
	b.Files[c.Path(files.SignaturesFile)] = signatures
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
	return c
}

// signed adds to the record and the plan of a renewal what an intermediate adds, and its files to the bundle.
func (b *Bundle) signed(how Renewal, out *ceremony.CompanyMade, rec *files.Record, plan *files.Plan, serial *big.Int) {
	b.t.Helper()
	q := how.Request
	maps.Copy(b.Files, q.Files())
	paths := files.RequestPaths(q.Stem)
	var answer []files.FileRef
	for _, f := range out.Answer {
		b.Files[f.Path] = f.Data
		answer = append(answer, files.FileRef{Path: f.Path, SHA256: files.Digest(f.Data)})
	}
	block, _ := pem.Decode(out.Answer[0].Data)
	cert, err := x509.ParseCertificate(block.Bytes)
	b.check(err)
	key, err := pki.SPKISHA256(&q.Key.PublicKey)
	b.check(err)
	const purposes = wanted.ForBoth // what the certificates of the package requesttest are for
	rec.Confirmation = &files.Confirmation{By: files.ConfirmedTyped, At: plan.MadeAt}
	name := cmp.Or(how.Delegation, q.Stem)
	rec.Applied = append([]any{map[string]any{"change": files.ChangeSignIntermediate, "object": "delegations/" + name}}, rec.Applied...)
	plan.Applies = rec.Applied
	rec.Artifacts = append(slices.Clone(answer), rec.Artifacts...)
	rec.Requests = []files.RecordRequest{{Stem: q.Stem, Type: files.RequestTypeX509Intermediate, RequestSHA256: files.Digest(q.CSR), ProofSHA256: files.Digest(q.Proof),
		Store: files.StoreSoftware, Key: key, Evidence: map[string]any{files.EvidenceUnprotected: true}, Outcome: files.RequestIssued, Artifacts: answer,
		Policy: &files.RequestPolicy{
			Policy:     files.PolicyCopy{Stores: []string{files.StoreSoftware}, MinFirmware: "5.7.0", PINPolicy: []string{"once"}, RequireNameConstraints: true, ValidityMonths: 13},
			Delegation: files.DelegationCopy{Type: files.RequestTypeX509Intermediate, Root: "x509", PermittedDNSNames: how.Names}}}}
	if name != q.Stem {
		rec.Requests[0].Delegation = &name
	}
	plan.Inputs = []files.FileRef{{Path: paths[0], SHA256: files.Digest(q.CSR)}, {Path: paths[1], SHA256: files.Digest(q.Proof)}}
	plan.Intermediate = &files.IntermediatePlan{Stem: q.Stem, Store: files.StoreSoftware, Key: key, Subject: cert.Subject.ToRDNSequence().String(),
		PermittedDNSNames: how.Names, ExcludesEveryIP: true, CertificateSerial: serial.Text(16), ValidUntil: cert.NotAfter.UTC().Format(time.RFC3339), Writes: files.AnswerPaths(q.Stem)}
	if !q.Plain() {
		return
	}
	entry, in := &rec.Requests[0], plan.Intermediate
	entry.ProofSHA256, entry.Store, entry.Evidence, entry.Plain, entry.NotRun = "", "", nil, true, files.PlainChecksNotRun()
	entry.Policy.Delegation.PlainRequest, entry.Policy.Delegation.CertificatesFor = true, purposes
	plan.Inputs = entry.Inputs()
	in.Store, in.Plain, in.CertificatesFor, in.Writes = "", true, purposes, files.PlainAnswerPaths(q.Stem)
	in.SubjectKeyID, err = pki.ShownKeyIdentifier(&q.Key.PublicKey)
	b.check(err)
}

// Close turns the birth, or the adding of a root key, into one that stopped: it has no record, the files that keep does
// not take are not there, and a closing record lists those that stand.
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
