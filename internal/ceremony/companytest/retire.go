package companytest

import (
	"context"
	"crypto"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/rootlist"
)

// Retirement is how [Bundle.Retire] ends a root key.
type Retirement struct {
	// ReplacedBy is the key that took the place, and Until the day at that key. Without them the set gets smaller: the
	// day is then the one before the ceremony, with a reason.
	ReplacedBy string
	Until      time.Time
	// After is the time since the ceremony of the set before. It is a hundred days when it is zero.
	After time.Duration
}

// Retire adds the completed ceremony that ends the root key of the label: the artifacts are those of
// [ceremony.RetireCompanyKey] on the newest trust set of a completed ceremony. No delegation is declared.
func (b *Bundle) Retire(label string, how Retirement) *Ceremony {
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
	c := &Ceremony{Folder: at.Format("20060102T150405Z") + "-apply", Sequence: b.next()}

	in := ceremony.CompanyRetireIn{
		Name: "Example Co", Address: "release@example.com", Test: true, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		Previous: map[string][]byte{}, Earlier: earlier, DeadNumbers: dead, Label: label, NeedsRead: true,
		Signer: func(_ context.Context, key ceremony.CompanyKey) (crypto.Signer, error) { return b.signers[key], nil },
	}
	member := &files.CompanyRetirePlan{Name: in.Name, ReleaseAddress: in.Address, Test: in.Test, PreviousSet: set, Label: label,
		NotSeen: []string{keyend.UnseenMachines(label)}, Writes: []string{fmt.Sprintf("trust/%d-*/root-list.json", c.Sequence)}}
	if how.ReplacedBy != "" {
		in.ReplacedBy, in.OverlapUntil = how.ReplacedBy, how.Until
		member.ReplacedBy, member.OverlapUntil = how.ReplacedBy, how.Until.Format(time.DateOnly)
	} else {
		in.RetireOn, in.Reason = at.Truncate(24*time.Hour).AddDate(0, 0, -1), "one card is enough"
		member.RetireOn, member.RetireReason = in.RetireOn.Format(time.DateOnly), in.Reason
	}
	for path, data := range b.Files {
		if name, ok := strings.CutPrefix(path, set+"/"); ok {
			in.Previous[name] = data
		}
	}

	var labels []string
	for _, r := range list.Roots {
		root := b.Root(r.Label)
		labels = append(labels, r.Label)
		card := map[string]string{"1234567": "root-1", "7654321": "root-2"}[root.StoreRef.Serial]
		if card == "" {
			card = "added-" + strings.ToLower(r.Label)
		}
		member.Signers = append(member.Signers, files.CompanyRetireSigner{Label: r.Label, X509: r.X509SPKISHA256, OpenPGP: r.OpenPGPFingerprint,
			Store: files.StorePIV, Card: card, CardSerial: root.StoreRef.Serial, Row: root.StoreRef.Row})
		if r.Label != label && in.Previous["crl-"+r.Label+".pem"] != nil {
			member.CRLs = append(member.CRLs, r.Label)
			member.CRLEnds = at.AddDate(0, 25, 0).Format(time.RFC3339)
		}
	}
	var signatures []byte
	var planned, made []any
	for _, s := range ceremony.PlanCompanyRetireSignatures(labels, member.CRLs, label, c.Sequence) {
		planned = append(planned, map[string]any{"n": int64(s.N), "kind": s.Kind, "subject": s.Label, "key": s.Label})
	}
	in.After = func(s ceremony.CompanySignature, digest string) error {
		line := &files.SignatureLine{At: stamp, N: int64(s.N), Kind: s.Kind, Key: b.Root(s.Label).X509SPKISHA256, SignatureSHA256: digest}
		signatures = append(append(signatures, b.canonical(line)...), '\n')
		entry := maps.Clone(planned[s.N-1].(map[string]any))
		entry["signature_sha256"] = digest
		made = append(made, entry)
		return nil
	}
	out, err := ceremony.RetireCompanyKey(context.Background(), in)
	b.check(err)

	rec := &files.Record{Version: files.WindowRecordVersion, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: c.Sequence, Signatures: made, Wanted: []files.FileRef{{Path: "ritueel.yaml"}},
		Confirmation: &files.Confirmation{By: files.ConfirmedTyped, At: stamp},
		Applied:      []any{map[string]any{"change": files.ChangeRetireCompanyKey, "object": label}}}
	c.Record = rec
	for _, f := range out.Files {
		b.Files[f.Path] = f.Data
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: f.Path})
	}
	now, err := rootlist.ParseList(b.Files[out.SetDir+"/root-list.json"])
	b.check(err)
	member.ListEnds = now.ExpiresAt.UTC().Format(time.RFC3339)
	plan := &files.Plan{Version: files.WindowRecordVersion, Ceremony: c.Folder, Command: files.CommandApply, TrustSequence: &c.Sequence,
		MadeAt: stamp, CeremonyTime: stamp, LastRecordSHA256: last, Signatures: planned, Applies: slices.Clone(rec.Applied), CompanyRetire: member}
	planData := b.canonical(plan)
	b.Files[c.Path(files.PlanFile)] = planData
	b.Files[c.Path(files.AttemptFile)] = b.canonical(&files.Attempt{Version: 1, Ceremony: c.Folder, PlanSHA256: files.Digest(planData)})
	b.Files[c.Path(files.TranscriptFile)] = []byte("transcript " + c.Folder)
	b.Files[c.Path("wanted/ritueel.yaml")] = b.Files["ritueel.yaml"]
	b.Files[c.Path(files.BirthsFile)] = []byte{}
	b.Files[c.Path(files.SignaturesFile)] = signatures
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
	return c
}
