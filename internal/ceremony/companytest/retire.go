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
	"ritueel.id/ritueel/internal/pki"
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
	// Forgets leaves the cross-certificates for the key out of the CRLs and the plan, as no ritueel does.
	Forgets bool
}

// answers are the certificates that completed renewals gave as the answer to a request, and the plan of each.
func (b *Bundle) answers() (given []ceremony.CompanyAnswer, plans []*files.Plan) {
	b.t.Helper()
	for _, c := range b.Ceremonies {
		if c.Record == nil || c.Record.Command != files.CommandApply || len(c.Record.Requests) == 0 {
			continue
		}
		p, err := files.ReadPlan(b.Files[c.Path(files.PlanFile)])
		b.check(err)
		q := c.Record.Requests[0]
		path := files.AnswerPaths(q.Stem)[0]
		given = append(given, ceremony.CompanyAnswer{Delegation: q.DelegationName(), Path: path, Certificate: b.Files[path]})
		plans = append(plans, p)
	}
	return given, plans
}

// carried are the certificates of the other keys that carry each live intermediate of the key of the label at the time at.
func (b *Bundle) carried(label, at string) (out []files.CompanyCarried) {
	b.t.Helper()
	given, plans := b.answers()
	for i, old := range plans {
		if old.Root.Label != label || old.Intermediate.ValidUntil <= at {
			continue
		}
		var x files.CompanyCarried
		for _, p := range plans {
			if in := p.Intermediate; p.Root.Label != label && in.Key == old.Intermediate.Key && in.ValidUntil > x.Until {
				x = files.CompanyCarried{Object: "delegations/" + given[i].Delegation, Type: files.RequestTypeX509Intermediate, By: p.Root.Label,
					CertificateSerial: in.CertificateSerial, Until: in.ValidUntil}
			}
		}
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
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
		Name: "Example Co", Address: b.address(), Test: true, CertificateOnly: b.CertificateOnly, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		Previous: map[string][]byte{}, Entries: map[string][]pki.CRLEntry{}, Earlier: earlier, DeadNumbers: dead, Label: label, NeedsRead: true,
		Signer: func(_ context.Context, key ceremony.CompanyKey) (crypto.Signer, error) { return b.signers[key], nil },
	}
	member := &files.CompanyRetirePlan{CertificateOnly: b.CertificateOnly, Name: in.Name, ReleaseAddress: in.Address, Test: in.Test, PreviousSet: set,
		Label: label, Carried: b.carried(label, stamp), NotSeen: []string{keyend.UnseenMachineTrust}, Writes: []string{fmt.Sprintf("trust/%d-*/root-list.json", c.Sequence)}}
	in.Answers, _ = b.answers()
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
	for _, r := range list.Roots {
		root := b.Root(r.Label)
		if r.Label != label {
			entries := b.entries(r.Label, &ceremony.KeyRevocation{Label: label, At: at, Reason: ceremony.ReasonCessation})
			slices.SortFunc(entries, func(x, y pki.CRLEntry) int { return x.Serial.Cmp(y.Serial) })
			for _, e := range entries {
				if e.RevokedAt.Equal(at) && !e.NotAfter.Before(at) {
					member.RevokedCertificates = append(member.RevokedCertificates, files.CompanyRevokedCertificate{By: r.Label,
						CertificateSerial: e.Serial.Text(16), Until: e.NotAfter.UTC().Format(time.RFC3339)})
				}
			}
			if how.Forgets {
				entries, member.RevokedCertificates = b.entries(r.Label, nil), nil
			}
			if len(entries) > 0 {
				in.Entries[r.Label] = entries
			}
		}
		member.Signers = append(member.Signers, files.CompanyRetireSigner{Label: r.Label, X509: r.X509SPKISHA256, OpenPGP: r.OpenPGPFingerprint,
			Store: files.StorePIV, Card: cardOf(root), CardSerial: root.StoreRef.Serial, Row: root.StoreRef.Row})
	}

	var signatures []byte
	var planned, made []any
	crls := false
	signs, err := ceremony.CheckCompanyRetire(in)
	b.check(err)
	for _, s := range signs {
		entry := map[string]any{"n": int64(s.N), "kind": s.Kind, "subject": s.Label, "key": s.Label}
		if s.Kind == files.KindRootList {
			entry["subject"] = files.CompanyListSubject
		} else {
			crls = true
		}
		planned = append(planned, entry)
	}
	if crls {
		end, err := pki.AddMonths(at, pki.CRLValidityMonths)
		b.check(err)
		member.CRLEnds = end.Format(time.RFC3339)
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

	rec := &files.Record{Version: files.ExtendedVersion, Ceremony: c.Folder, Command: files.CommandApply, Outcome: files.OutcomeCompleted,
		TrustSequence: c.Sequence, Signatures: made, Wanted: []files.FileRef{{Path: "ritueel.yaml"}}, CertificateOnly: b.CertificateOnly,
		Confirmation: &files.Confirmation{By: files.ConfirmedTyped, At: stamp},
		Applied:      []any{map[string]any{"change": files.ChangeRetireCompanyKey, "object": label}}}
	c.Record = rec
	for _, f := range out.Files {
		b.Files[f.Path] = f.Data
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: f.Path})
		if name := strings.TrimPrefix(f.Path, out.SetDir+"/"); files.IsVouchName(name) || files.IsCRLName(name) {
			member.Writes = append(member.Writes, fmt.Sprintf("trust/%d-*/%s", c.Sequence, name))
		}
	}
	now, err := rootlist.ParseList(b.Files[out.SetDir+"/root-list.json"])
	b.check(err)
	member.ListEnds = now.ExpiresAt.UTC().Format(time.RFC3339)
	plan := &files.Plan{Version: files.ExtendedVersion, Ceremony: c.Folder, Command: files.CommandApply, TrustSequence: &c.Sequence,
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
