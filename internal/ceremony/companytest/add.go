package companytest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// Addition is how [Bundle.Add] adds a root key.
type Addition struct {
	// Reason is the root_reason of the plan and the record: why the key that vouches is not the card of the year.
	Reason string
	// After is the time since the ceremony of the set before. It is a hundred days when it is zero.
	After time.Duration
	// Replaces is the label of the key that the new one is to replace, and Until the day the overlap ends.
	Replaces, Until string
}

// Add adds the completed ceremony that adds a root key of the label, vouched for by the key by: the artifacts are those
// of [ceremony.AddCompanyKey] on the newest trust set of a completed ceremony.
func (b *Bundle) Add(label, by string, how Addition) *Ceremony {
	b.t.Helper()
	last := b.Write()
	set, earlier, dead := b.newest()
	list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
	b.check(err)
	after := how.After
	if after == 0 {
		after = 100 * 24 * time.Hour
	}
	at := list.SignedAt.Add(after)
	stamp := at.Format(time.RFC3339)
	c := &Ceremony{Folder: at.Format("20060102T150405Z") + "-apply", Sequence: b.next(), Outside: map[string][]byte{}}
	card, serial := "added-"+strings.ToLower(label), fmt.Sprintf("88000%02d", label[0]-'A')

	previous := map[string][]byte{}
	for path, data := range b.Files {
		if name, ok := strings.CutPrefix(path, set+"/"); ok {
			previous[name] = data
		}
	}
	number := int64(len(b.Ceremonies))
	in := ceremony.CompanyAddIn{
		Name: "Example Co", Address: b.address(), Test: true, CertificateOnly: b.CertificateOnly, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		Previous: previous, Earlier: earlier, DeadNumbers: dead, Label: label, Voucher: by,
		Serial: new(big.Int).Lsh(big.NewInt(number+41), 100), CrossSerial: new(big.Int).Lsh(big.NewInt(number+81), 100),
		Attested: map[ceremony.CompanyKey][]byte{}, Entries: map[string][]pki.CRLEntry{},
	}
	crls := slices.Collect(maps.Keys(b.CRLs(set)))
	for _, r := range list.Roots {
		if entries := b.entries(r.Label, nil); len(entries) > 0 {
			in.Entries[r.Label] = entries
			crls = append(crls, r.Label)
		}
	}
	signers := maps.Clone(b.signers)
	var births []byte
	line := func(purpose string, der []byte) {
		births = append(append(births, b.canonical(&files.BirthLine{At: stamp, Label: label, Purpose: purpose, Store: files.StorePIV,
			Place: "a card", PublicKeySHA256: files.Digest(der)})...), '\n')
	}
	root := &files.RootJSON{Version: files.ExtendedVersion, Label: label, Store: files.StorePIV, Test: true, CreatedAt: stamp, OpenPGPCreated: stamp,
		Revocations: map[string]string{}, VouchedBy: by, StoreRef: &files.StoreRef{Serial: serial, Row: Row}}
	purposes, reasons := []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary}, []string{files.ReasonCompromised, files.ReasonSuperseded}
	if b.CertificateOnly {
		root.CertificateOnly, root.OpenPGPCreated, root.Revocations = true, "", nil
		purposes, reasons = purposes[:1], nil
	}
	if !b.NoRecovery {
		purposes = append(purposes, port.PurposeBackupRecovery)
	}
	for _, purpose := range purposes {
		k, der := b.key()
		key := ceremony.CompanyKey{Label: label, Purpose: purpose}
		signers[key], in.Attested[key] = k, der
		line(purpose, der)
		switch purpose {
		case port.PurposeX509Root:
			root.X509SPKISHA256 = files.Digest(der)
		case port.PurposeOpenPGPPrimary:
			root.OpenPGPFingerprint, err = openpgp.Fingerprint(&k.PublicKey, at)
			b.check(err)
		case port.PurposeBackupRecovery:
			in.Recovery = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
			line(files.PurposeRecoveryProven, der)
		}
	}

	var signatures []byte
	var old []string
	var planned, made []any
	keys := map[string]*files.RootJSON{label: root}
	for _, r := range list.Roots {
		old = append(old, r.Label)
		keys[r.Label] = b.Root(r.Label)
	}
	for _, s := range ceremony.PlanCompanyAddSignatures(b.CertificateOnly, old, label, by, c.Sequence, crls...) {
		entry := map[string]any{"n": int64(s.N), "kind": s.Kind, "subject": s.Label, "key": s.Label}
		switch s.Kind {
		case files.KindOpenPGPVouch, files.KindCrossCertificate:
			entry["subject"] = label
		case files.KindRootList:
			entry["subject"] = files.CompanyListSubject
		}
		if s.Reason != "" {
			entry["reason"] = s.Reason
		}
		planned = append(planned, entry)
	}
	in.Signer = func(_ context.Context, key ceremony.CompanyKey) (crypto.Signer, error) { return signers[key], nil }
	in.After = func(s ceremony.CompanySignature, digest string) error {
		key := keys[s.Label].X509SPKISHA256
		if s.Purpose == port.PurposeOpenPGPPrimary {
			key = keys[s.Label].OpenPGPFingerprint
		}
		signatures = append(append(signatures, b.canonical(&files.SignatureLine{At: stamp, N: int64(s.N), Kind: s.Kind, Key: key, SignatureSHA256: digest})...), '\n')
		entry := maps.Clone(planned[s.N-1].(map[string]any))
		entry["signature_sha256"] = digest
		made = append(made, entry)
		if s.Reason != "" {
			root.Revocations[s.Reason] = digest
		}
		return nil
	}
	out, err := ceremony.AddCompanyKey(context.Background(), in)
	b.check(err)
	b.signers = signers
	for _, f := range out.Outside {
		c.Outside[f.Path] = f.Data
	}

	rec := &files.Record{Version: files.ExtendedVersion, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: c.Sequence, Signatures: made, Wanted: []files.FileRef{{Path: "ritueel.yaml"}}, RootReason: how.Reason, OverlapUntil: how.Until,
		CertificateOnly: b.CertificateOnly, Confirmation: &files.Confirmation{By: files.ConfirmedTyped, At: stamp},
		Applied: []any{map[string]any{"change": files.ChangeAddCompanyKey, "object": label}}}
	c.Record = rec
	add := func(path string, data []byte) {
		b.Files[path] = data
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: path})
	}
	for _, f := range out.Files {
		add(f.Path, f.Data)
	}
	vouch, cross, _ := files.CompanyVouchFiles(label, by)
	root.Vouches = &files.Vouches{X509SHA256: files.Digest(b.Files[out.SetDir+"/"+cross])}
	if !b.CertificateOnly {
		root.Vouches.OpenPGPSHA256 = files.Digest(b.Files[out.SetDir+"/"+vouch])
	}
	root.RemovalSHA256 = files.Digest(c.Outside[root.X509SPKISHA256+".removal.jws"])
	data, err := root.Canonical()
	b.check(err)
	add("roots/"+label+"/"+files.RootJSONFile, data)
	slots := files.RootCardSlots(Row)
	for _, p := range files.CompanyAttestationPaths(root, !b.NoRecovery) {
		data := []byte(p + " " + c.Folder)
		if !b.NoRecovery && strings.HasSuffix(p, "/slot-"+slots[3]+".pem") {
			k := signers[ceremony.CompanyKey{Label: label, Purpose: port.PurposeBackupRecovery}].(*ecdsa.PrivateKey)
			add(files.RecoveryPairPath(label), b.pair(&k.PublicKey))
			data = b.certificate(k)
		}
		add(p, data)
	}
	sealed := []byte("sealed " + card + " " + c.Folder)
	add(files.SealedCardPath(card, files.Digest(sealed)), sealed)
	for _, reason := range reasons {
		rec.Revocations = append(rec.Revocations, files.RevocationEntry{Label: label, Reason: reason, SHA256: root.Revocations[reason]})
	}
	rec.Revocations = append(rec.Revocations, files.RevocationEntry{Label: label, Reason: files.ReasonRootRemoval, SHA256: root.RemovalSHA256})

	plan := &files.Plan{Version: files.ExtendedVersion, Ceremony: c.Folder, Command: files.CommandApply, TrustSequence: &c.Sequence, MadeAt: stamp,
		CeremonyTime: stamp, LastRecordSHA256: last, RootReason: how.Reason, Signatures: planned, Applies: rec.Applied,
		CompanyAdd: b.addPlan(in, card, serial, keys, old, how)}
	plan.CompanyAdd.PreviousSet, plan.CompanyAdd.Reasons = set, reasons
	for _, f := range out.Files {
		if name := strings.TrimPrefix(f.Path, out.SetDir+"/"); files.IsVouchName(name) || files.IsCRLName(name) {
			plan.CompanyAdd.Writes = append(plan.CompanyAdd.Writes, fmt.Sprintf("trust/%d-*/%s", c.Sequence, name))
		}
	}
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

// overlap is the label of the key that was added to replace a key of the list and is on the list too, or "".
func (b *Bundle) overlap(list *rootlist.List) string {
	on := func(label string) bool {
		return slices.ContainsFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == label })
	}
	for _, c := range b.Ceremonies {
		p, err := files.ReadPlan(b.Files[c.Path(files.PlanFile)])
		if err == nil && c.Record != nil && p.CompanyAdd != nil && p.CompanyAdd.Replaces != "" && on(p.CompanyAdd.Replaces) && on(p.CompanyAdd.Key.Label) {
			return p.CompanyAdd.Key.Label
		}
	}
	return ""
}

// Stop turns the completed ceremony, the newest one, into one that stopped before its record: the files that keep does
// not take are not there, and the attempt is open. It returns the files that stand, by path.
func (b *Bundle) Stop(c *Ceremony, keep func(path string) bool) []string {
	b.t.Helper()
	var stand []string
	for _, a := range c.Record.Artifacts {
		if keep(a.Path) {
			stand = append(stand, a.Path)
		} else {
			delete(b.Files, a.Path)
		}
	}
	slices.Sort(stand)
	c.Record = nil
	delete(b.Files, c.Path("wanted/ritueel.yaml"))
	delete(b.Files, c.Path(files.TranscriptFile))
	b.Write()
	return stand
}

// addPlan is the member company_add of the plan, without the set before.
func (b *Bundle) addPlan(in ceremony.CompanyAddIn, card, serial string, keys map[string]*files.RootJSON, old []string, how Addition) *files.CompanyAddPlan {
	b.t.Helper()
	months := func(n int) string {
		end, err := pki.AddMonths(in.Time, n)
		b.check(err)
		return end.Format(time.RFC3339)
	}
	slots := files.SlotsOfCompanyKey(Row, b.CertificateOnly, !b.NoRecovery)
	name, err := pki.RootCommonName(in.Name, in.Label, in.Test)
	b.check(err)
	userID := ""
	if !b.CertificateOnly {
		userID, err = openpgp.UserID(in.Name, in.Label, in.Address, in.Test)
		b.check(err)
	}
	k := files.CompanyKeyPlan{Label: in.Label, Card: card, Serial: serial, Row: Row, Slots: slots,
		CertificateSerial: in.Serial.Text(16), CertificateName: name, UserID: userID, Needs: files.NeedsOfCompanyKey(files.RootCardFirmware),
		Rules: files.RulesOfCompanySlots(Row, slots), CardSteps: files.StepsOfCompanySlots(0, slots)}
	request, answer, err := files.CardSecretsRequestPaths("card-secrets-" + card)
	b.check(err)
	k.Request, k.Answer = &files.FileRef{Path: request, SHA256: files.Digest([]byte(request))}, &files.FileRef{Path: answer, SHA256: files.Digest([]byte(answer))}
	a := &files.CompanyAddPlan{CertificateOnly: b.CertificateOnly, Name: in.Name, ReleaseAddress: in.Address, Test: in.Test, Store: files.StorePIV, Ends: months(pki.RootValidityMonths), Key: k,
		VouchedBy: in.Voucher, CrossSerial: in.CrossSerial.Text(16), VouchEnds: months(pki.CrossValidityMonths), CRLEnds: months(pki.CRLValidityMonths),
		Replaces: how.Replaces, OverlapUntil: how.Until,
		Writes: []string{"roots/" + in.Label + "/root.json"}, OutsideFiles: []string{"*.removal.jws"}}
	for _, l := range slices.Sorted(slices.Values(old)) {
		r := keys[l]
		a.Signers = append(a.Signers, files.CompanyAddSigner{Label: l, X509: r.X509SPKISHA256, OpenPGP: r.OpenPGPFingerprint, Store: r.Store,
			Card: cardOf(r), CardSerial: r.StoreRef.Serial, Row: r.StoreRef.Row})
	}
	return a
}

// cardOf is the name of the card that holds the root key.
func cardOf(r *files.RootJSON) string {
	if card := map[string]string{"1234567": "root-1", "7654321": "root-2"}[r.StoreRef.Serial]; card != "" {
		return card
	}
	return "added-" + strings.ToLower(r.Label)
}
