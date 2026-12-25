package ceremony

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/trustset"
)

// The artifacts of an adoption (record 0008, rule 5): the root.json of the adopted key and the personal trust set, which
// holds the certificate and its armoured form and nothing else: no root list, no CA bundle and no keyring (record 0006,
// rule 12). The builders make them from the plan that was run and what [MakeAdoption] returned; the checks judge them
// again with code that did not make them, as the checks of the first apply do. They are twins of the X.509 checks and
// do not share their code.

// adoptedArt is the name that the errors of these checks give to the artifacts of an adoption.
const adoptedArt = "adopted key"

// AdoptedArtifacts is what an adoption writes into the bundle besides its own folder.
type AdoptedArtifacts struct {
	// RootJSONPath and RootJSON are the path of the root.json of the key, roots/<label>/root.json, and its bytes: the
	// canonical form, the file that is written.
	RootJSONPath string
	RootJSON     []byte
	// SetDir is the folder of the personal trust set, trust/1-<8 characters of the digest of the certificate>, and
	// SetFiles its two files, <fingerprint>.pgp and <fingerprint>.asc, with the file mode of a trust set.
	SetDir   string
	SetFiles []fsx.NewFile
	// Revocations are the entries of the record's list of revocations, in the order of the plan.
	Revocations []files.RevocationEntry
}

// BuildAdoptedArtifacts makes the artifacts of an adoption from the plan that was run and what [MakeAdoption] made. It
// holds the two to each other first (the label, the fingerprint, the digest of the certificate, the revocations and their
// digests), and returns an [*ArtifactError] when they do not agree. It writes nothing.
func BuildAdoptedArtifacts(p *PlanOut, made *AdoptionMade) (*AdoptedArtifacts, error) {
	revs, err := adoptedInputs(p, made)
	if err != nil {
		return nil, err
	}
	a := p.Adoption
	b, err := (&files.RootJSON{
		Version: files.FormatVersion, Label: a.Label, Store: files.StoreSoftware, CreatedAt: timeText(p.Time),
		OpenPGPFingerprint: a.Fingerprint, OpenPGPCreated: a.Created, Revocations: revs, Adopted: true, Test: p.testKey(),
	}).Canonical()
	if err != nil {
		return nil, artifactCause(adoptedArt, "root.json", err, "cannot be written in the form that ritueel writes")
	}
	name, err := trustset.SetName(firstTrustSequence, made.CertificateSHA256)
	if err != nil {
		return nil, artifactCause(adoptedArt, "trust set", err, "has no name that a trust set can have")
	}
	out := &AdoptedArtifacts{
		RootJSONPath: rootJSONPath(a.Label),
		RootJSON:     b,
		SetDir:       trustDir + "/" + name,
		SetFiles: []fsx.NewFile{
			{Name: a.Fingerprint + ".pgp", Data: bytes.Clone(made.Certificate), Perm: trustset.FileMode},
			{Name: a.Fingerprint + ".asc", Data: bytes.Clone(made.Armoured), Perm: trustset.FileMode},
		},
	}
	for _, r := range made.Revocations {
		out.Revocations = append(out.Revocations, files.RevocationEntry{Label: a.Label, Reason: r.Reason, SHA256: r.SHA256})
	}
	return out, nil
}

// Paths are the paths in the bundle of the three files, in the byte order of the path text: what the record lists as
// artifacts.
func (a *AdoptedArtifacts) Paths() []string {
	out := []string{a.RootJSONPath}
	for _, f := range a.SetFiles {
		out = append(out, a.SetDir+"/"+f.Name)
	}
	slices.Sort(out)
	return out
}

// WriteSet writes the personal trust set as one folder, all or none, through the writer of the set.
func (a *AdoptedArtifacts) WriteSet(w *fsx.Writer) error {
	if w == nil {
		return artifactErr(adoptedArt, "trust set", "there is no writer")
	}
	return w.WriteSet(a.SetDir, a.SetFiles)
}

// adoptedInputs holds the plan and what was made to each other, and returns the revocations of the key by reason: the
// digest of each stored packet, which is the digest of the line of the journal for it.
func adoptedInputs(p *PlanOut, made *AdoptionMade) (map[string]string, error) {
	bad := func(member, format string, args ...any) error {
		return artifactErr(adoptedArt, member, format, args...)
	}
	if !p.Adopts() || p.SHA256 == "" || made == nil {
		return nil, bad("input", "there is no plan of an adoption, or nothing was made")
	}
	a := p.Adoption
	if made.Label != a.Label || made.Fingerprint != a.Fingerprint || !isRootLabel(a.Label) || !isLowerHex(a.Fingerprint, 40) {
		return nil, bad("input", "what was made is not the key of the plan")
	}
	sum := sha256.Sum256(made.Certificate)
	if len(made.Certificate) == 0 || len(made.Armoured) == 0 || made.CertificateSHA256 != hex.EncodeToString(sum[:]) {
		return nil, bad("certificate", "is empty, or is not the one whose digest was given")
	}
	var at []int
	for i, s := range p.AdoptSignatures {
		if s.Kind == kindPrimaryRevocation {
			at = append(at, i)
		}
	}
	if len(at) != len(made.Revocations) || len(at) != len(a.Reasons) || len(made.Signatures) != len(p.AdoptSignatures) {
		return nil, bad("revocations", "are not as many as the plan lists")
	}
	out := make(map[string]string, len(at))
	for k, i := range at {
		s, r := p.AdoptSignatures[i], made.Revocations[k]
		if s.Reason != r.Reason || r.Reason != a.Reasons[k] || made.Signatures[i].SignatureSHA256 != r.SHA256 || !isPin(r.SHA256) {
			return nil, bad("revocations", "the revocation %d is not the one that the plan lists", k+1)
		}
		out[r.Reason] = r.SHA256
	}
	if len(out) != len(at) {
		return nil, bad("revocations", "a reason stands twice")
	}
	return out, nil
}

// CheckAdoptedRootJSON reads the bytes of a root.json with files.ReadRootJSON, requires the canonical form, and holds
// every member to the plan and to what was made: the label, store software, created_at the ceremony time, the
// fingerprint and the creation time of the key, the revocations by reason with their digests, adopted true and the
// test mark of the plan; and no X.509 pin and no removal authorisation. The error is an [*ArtifactError].
func CheckAdoptedRootJSON(b []byte, p *PlanOut, made *AdoptionMade) error {
	revs, err := adoptedInputs(p, made)
	if err != nil {
		return err
	}
	a := p.Adoption
	art := "root.json " + a.Label
	bad := func(member, format string, args ...any) error { return artifactErr(art, member, format, args...) }
	r, err := files.ReadRootJSON(b)
	if err != nil {
		return artifactCause(art, "file", err, "%s", rootJSONFault(err))
	}
	if ok, err := canonjson.IsCanonical(b); err != nil || !ok {
		return bad("file", "is not in the canonical form of RFC 8785")
	}
	switch {
	case r.Label != a.Label:
		return bad("label", "is not the label of the key")
	case r.Store != files.StoreSoftware:
		return bad("store", "is not software")
	case r.CreatedAt != timeText(p.Time):
		return bad("created_at", "is not the ceremony time")
	case r.OpenPGPFingerprint != a.Fingerprint:
		return bad("openpgp_fingerprint", "is not the fingerprint of the key")
	case r.OpenPGPCreated != a.Created:
		return bad("openpgp_created", "is not the creation time of the key")
	case !maps.Equal(r.Revocations, revs):
		return bad("revocations", "are not the digests of the revocations that were made")
	case !r.Adopted:
		return bad("adopted", "is not true")
	case r.Test != p.testKey():
		return bad("test", "is not the test mark of the plan")
	case r.X509SPKISHA256 != "" || r.RemovalSHA256 != "":
		return bad("adopted", "stands with a member of a root key that was made by a ceremony")
	}
	return nil
}

// rootJSONFault says in plain words why a root.json was refused: a version that this program does not read, or a form that
// it does not write.
func rootJSONFault(err error) string {
	var ve *files.VersionError
	if errors.As(err, &ve) {
		return "has a version that this program does not read"
	}
	return "is not a root.json of the form that ritueel writes"
}

// CheckAdoptedSet judges the personal trust set of an adoption: [CheckPersonalSet] at the first trust sequence.
func CheckAdoptedSet(fsys fsx.FS, dir, fingerprint, certSHA256 string) error {
	return CheckPersonalSet(fsys, dir, firstTrustSequence, fingerprint, certSHA256)
}

// CheckPersonalSet judges the personal trust set that stands at dir in the bundle that fsys reads, with [personalset.Check]:
// the folder is trust/<sequence>-<8 characters of the digest of the certificate>; it holds exactly two plain files, <fingerprint>.pgp
// and <fingerprint>.asc, and nothing else; the certificate is read as a later ceremony reads it, against certSHA256; the
// armoured form is exactly what the armour writer makes of the certificate, byte for byte, so that no second block, no text
// around the block, no header and no other checksum passes; and the fingerprint in the two names is the one of the
// certificate and the one that the caller expects. The adoption writes the first set (sequence 1) and a change of user IDs the next.
//
// certSHA256 is the digest that the caller holds for the certificate: the entry for the .pgp file in the artifacts list
// of the written record, or the digest that [MakeAdoption] or [MakeIdentity] returned. It is never the digest of a file that stands in the
// bundle, which would compare the file with itself. The error is an [*ArtifactError].
func CheckPersonalSet(fsys fsx.FS, dir string, sequence int64, fingerprint, certSHA256 string) error {
	const art = "personal trust set"
	if !isLowerHex(fingerprint, 40) || dir != trustDir+"/"+path.Base(dir) {
		return artifactErr(art, "input", "the fingerprint or the folder is not in its form")
	}
	fp, err := personalset.Check(fsys, dir, sequence, certSHA256)
	if err != nil {
		var pe *personalset.Error
		if errors.As(err, &pe) {
			member := pe.Member
			if member == "" {
				member = "folder"
			}
			return artifactCause(art, member, err, "%s", pe.Reason)
		}
		return artifactCause(art, "folder", err, "cannot be read")
	}
	if fp != fingerprint {
		return artifactErr(art, "files", "are the files of another key than the one that was expected")
	}
	return nil
}

// RevocationReader is what [CheckStoredRevocations] uses of a key store: the revocation packet that it keeps for a label
// and a reason. A reason with no file is an error that wraps fs.ErrNotExist.
type RevocationReader interface {
	ReadRevocation(ctx context.Context, label, reason string) ([]byte, error)
}

// CheckStoredRevocations holds the revocations that the key store keeps to the root.json of the key: for each of the four
// reasons, the store holds a packet exactly when root.json lists the reason, and the SHA-256 of the packet is the digest
// that root.json lists. A reason that root.json lists and the store lacks, a reason that the store holds and root.json
// does not list, and another digest are each refused. It reads only. The error is an [*ArtifactError].
func CheckStoredRevocations(ctx context.Context, store RevocationReader, label string, rootJSON []byte) error {
	art := "stored revocations " + label
	bad := func(member, format string, args ...any) error { return artifactErr(art, member, format, args...) }
	if ctx == nil || isNilValue(store) || !isRootLabel(label) {
		return bad("input", "there is no key store, or the label is not one letter")
	}
	r, err := files.ReadRootJSON(rootJSON)
	if err != nil {
		return artifactCause(art, "root.json", err, "%s", rootJSONFault(err))
	}
	if r.Label != label {
		return bad("root.json", "is not the root.json of the key")
	}
	for _, reason := range []string{files.ReasonCompromised, files.ReasonSuperseded, files.ReasonRetired, files.ReasonNoReason} {
		var pkt []byte
		err := guardMake("key store", func() (e error) { pkt, e = store.ReadRevocation(ctx, label, reason); return e })
		want, listed := r.Revocations[reason]
		switch {
		case err != nil && errors.Is(err, fs.ErrNotExist):
			if listed {
				return artifactCause(art, reason, err, "is listed in root.json and the key store does not hold it")
			}
		case err != nil:
			return artifactCause(art, reason, err, "cannot be read from the key store")
		case !listed:
			return bad(reason, "is held by the key store and root.json does not list it")
		case digestHex(pkt) != want:
			return bad(reason, "is not the revocation whose digest root.json holds")
		}
	}
	return nil
}
