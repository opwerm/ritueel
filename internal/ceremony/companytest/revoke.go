package companytest

import (
	"context"
	"crypto"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootlist"
)

// CRLs are the CRL files of the trust set, by the label of their key.
func (b *Bundle) CRLs(set string) map[string][]byte {
	out := map[string][]byte{}
	for path, data := range b.Files {
		if name, ok := strings.CutPrefix(path, set+"/crl-"); ok {
			out[strings.TrimSuffix(name, ".pem")] = data
		}
	}
	return out
}

// revokeBySeveral is [Bundle.Revoke] when two or more keys stay: each signs, and the artifacts are those of
// [ceremony.DraftCompanyRevocationBySeveral].
func (b *Bundle) revokeBySeveral(label, reason string) *Ceremony {
	b.t.Helper()
	last := b.Write()
	set, earlier, dead := b.newest()
	list, err := rootlist.ParseList(b.Files[set+"/root-list.json"])
	b.check(err)
	gone, at := b.Root(label), list.SignedAt.Add(revokeAfter)
	stamp := at.Format(time.RFC3339)
	c := &Ceremony{Folder: at.Format("20060102T150405Z") + "-revoke", Sequence: b.next()}
	removal := b.Outside(gone.X509SPKISHA256 + ".removal.jws")
	draft, err := ceremony.DraftCompanyRevocationBySeveral(ceremony.CompanyRevocationIn{
		Name: "Example Co", Address: "release@example.com", Test: true, Time: at, Sequence: c.Sequence, LastRecordSHA256: last,
		PreviousList: b.Files[set+"/root-list.json"], PreviousCABundle: b.Files[set+"/ca-bundle.pem"], PreviousKeyring: b.Files[set+"/keyring.gpg"],
		PreviousCRLs: b.CRLs(set), Earlier: earlier, DeadNumbers: dead, Label: label, Removal: removal})
	b.check(err)
	made, signed, err := draft.Sign(context.Background(), func(_ context.Context, label string) (crypto.Signer, error) {
		return b.Signer(label, port.PurposeX509Root), nil
	})
	b.check(err)
	c.Record = &files.Record{Version: files.ExtendedVersion, Ceremony: c.Folder, Command: files.CommandRevoke, Outcome: files.OutcomeCompleted,
		StartedAt: stamp, FinishedAt: stamp, Confirmation: &files.Confirmation{By: ceremony.ConfirmedTyped, At: stamp}, TrustSequence: c.Sequence,
		Applied:    []any{map[string]any{"change": files.ChangeRevokeCompanyKey, "object": "roots/" + label}},
		Signatures: files.CompanyRevokeSignatures(signed),
		Revokes: &files.RevokedKey{Label: label, Fingerprint: gone.OpenPGPFingerprint, X509SPKISHA256: gone.X509SPKISHA256, Reason: reason,
			RevocationSHA256: gone.Revocations[reason], RemovalSHA256: files.Digest(removal), BaseSet: set, TrustSet: draft.SetDir()}}
	for _, f := range made {
		b.Files[f.Path] = f.Data
		c.Record.Artifacts = append(c.Record.Artifacts, files.FileRef{Path: f.Path})
	}
	b.Files[c.Path(files.TranscriptFile)] = []byte("transcript " + c.Folder)
	b.Ceremonies = append(b.Ceremonies, c)
	b.Write()
	return c
}
