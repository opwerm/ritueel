package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// revoke of a company's root key ends one of the two keys of the company, after its root card is lost, stolen or broken
// (record 0007, rules 11 to 13). It waits for nothing but the material that the birth of the key left with the holder:
// the revocation file of the OpenPGP half and the removal authorisation of the X.509 half. Both are held to the digests
// in the root.json of the key. The other root card signs the next root list, with one touch. When its key has a CRL, or
// made a cross-certificate for the lost key, it signs its next CRL first, with a touch of its own (company_crl.go). The
// lost card is not needed. A certificate root has no OpenPGP half, so its birth left the removal authorisation only, and
// a revocation file is refused.
//
// Like the revoke of a person's key it makes no plan and opens no attempt, and it judges by no wanted file: the files
// may already ask for the replacement. Up to the write of the trust set nothing is written, so a stop leaves nothing.
// The set is written whole or not at all, then the record. After a stop between the two, the same command finds the set
// that the card signed, holds it to the same rules, and writes the record only: no card is asked again.
//
// company_revoke_make.go makes and judges the set, and company_revoke_words.go says what a person reads.
//
// During the overlap after a root key was added three keys are active. Then each of the two keys that stay signs, one card
// after the other (company_revoke_several.go), and everything else is the same.

// The reason codes of a refusal of revoke for a company's root key, beside those of a person's key
// (docs/reference/transitions.md, "Revoking a root key").
const (
	// ReasonLastRoot is a key that no other active root key stands beside, so no key can sign a list without it.
	ReasonLastRoot = "last-root"
	// ReasonRootAbsent is a root card of a key that stays, which must sign and was not found.
	ReasonRootAbsent = "root-absent"
	// ReasonRevocationMismatch is stored material that is of another key or reason, or whose digest is not the one in the root.json of the key.
	ReasonRevocationMismatch = "revocation-mismatch"
	// ReasonRevocationInvalid is stored material that cannot be read or does not verify with the key.
	ReasonRevocationInvalid = "revocation-invalid"
)

// companyRevokeNothing is what a refusal left untouched. Nothing is written before the last question is answered and the card has signed.
const companyRevokeNothing = "no key is made and nothing on a card changes, and nothing was written"

// CompanyRevokeIn is what [RevokeCompany] needs.
type CompanyRevokeIn struct {
	// Writer is the bundle folder, opened once.
	Writer *fsx.Writer
	// Env gives the clock, the terminal of the typed confirmation and the console.
	Env Env
	// Window asks for the yes in the window of the app, in place of the terminal: the person types the name.
	Window Window
	// Label is the label of the key, and Reason compromised or superseded.
	Label  string
	Reason openpgp.Reason
	// Revocation is the content of the revocation file for the reason, and Removal that of the removal authorisation, as the birth of the key wrote
	// them. Revocation is empty for a certificate root.
	Revocation, Removal []byte
	// Prompts asks for the PIN of each root card that signs, once.
	Prompts RootSignerPrompts
	// Open opens such a card for the key of one purpose; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error)
	// Swap asks the person to put in a card that was not found, and returns when the person says that it is done. It is asked only when two or
	// more cards sign, since a machine may have one port. With nil a card that is not there is refused at once.
	Swap func(ctx context.Context, ask CompanySwap) error

	// looks is a look at a run that stopped, which has no revocation file to show: see [LeftByRevoke]. Every other rule holds for it, and it
	// writes nothing.
	looks bool
}

// revocationDraft is a revocation that was checked and has no signature yet: [CompanyRevocationBySeveral], or
// [CompanyRevocation] as [byOne].
type revocationDraft interface {
	SetDir() string
	// Signers are the labels of the keys that sign, in the order in which they do.
	Signers() []string
	SignerSPKI(label string) []byte
	Touches(label string) []string
	revoked(label string) int
	Sign(ctx context.Context, ask func(ctx context.Context, label string) (crypto.Signer, error)) ([]CompanyFile, []files.ListSignature, error)
	Judge(made []CompanyFile) ([]files.ListSignature, error)
}

// byOne is a revocation with one key that stays.
type byOne struct{ d *CompanyRevocation }

func (o byOne) SetDir() string           { return o.d.SetDir() }
func (o byOne) Signers() []string        { return []string{o.d.in.Signer} }
func (o byOne) SignerSPKI(string) []byte { return o.d.SignerSPKI() }
func (o byOne) Touches(string) []string  { return o.d.Touches() }
func (o byOne) revoked(string) int       { return o.d.revoked() }

func (o byOne) Sign(ctx context.Context, ask func(context.Context, string) (crypto.Signer, error)) ([]CompanyFile, []files.ListSignature, error) {
	key, err := ask(ctx, o.d.in.Signer)
	if err != nil {
		return nil, nil, err
	}
	made, signed, err := o.d.Sign(ctx, key)
	return made, []files.ListSignature{signed}, err
}

func (o byOne) Judge(made []CompanyFile) ([]files.ListSignature, error) {
	signed, err := o.d.Judge(made)
	return []files.ListSignature{signed}, err
}

// companyRevocation is what the look at the bundle and the two files came to.
type companyRevocation struct {
	past companyPast
	// last is the end of the history, and baseSet the newest trust set.
	last, baseSet string
	sequence      int64
	test          bool
	// key is the key that is revoked, and stay those that stay and sign, in label order, with their places on their cards.
	key  files.CompanyKeyPlan
	stay []files.CompanyKeyPlan
	// keyRoot and stayRoots are the entries of the same keys on the newest root list.
	keyRoot          rootlist.Root
	stayRoots        []rootlist.Root
	revocationSHA256 string
	removalSHA256    string
	draft            revocationDraft
	// stands are the files of the set when it stands on the disk already, as a run that stopped before its record left it, and signatures the digests
	// of the signatures that they hold.
	stands     []CompanyFile
	signatures []files.ListSignature
}

// staying is the key of the label among those that stay.
func (p *companyRevocation) staying(label string) files.CompanyKeyPlan {
	return p.stay[slices.IndexFunc(p.stay, func(k files.CompanyKeyPlan) bool { return k.Label == label })]
}

// IsCompanyRoot reports whether the bundle holds the root.json of a company's key, on a root card or in the cloud key service, whatever its history
// says: revoke then asks for the material of such a key. certificateOnly is true for a certificate root, whose keys have no revocation file.
func IsCompanyRoot(fsys fsx.FS) (company, certificateOnly bool, err error) {
	r, err := companyRootJSON(fsys)
	return r != nil, r != nil && r.CertificateOnly, err
}

// RefuseCloudRevoke refuses to revoke the key of a root in the cloud key service: that root has no other key that could sign a list without it. It says
// what is left to do by hand, and needs no terminal, no session and no stored file. For every other bundle it returns nil.
func RefuseCloudRevoke(ctx context.Context, w *fsx.Writer, out *Console, label string) error {
	if r, err := companyRootJSON(w.FS); err != nil || !r.CompanyInCloud() {
		return err
	}
	if _, err := judgeCompanyRevoke(ctx, CompanyRevokeIn{Writer: w, Env: Env{Out: out}, Label: label}, time.Time{}); err != nil {
		return err
	}
	return ownf("the root of this company is in the cloud key service, and revoke is not built for a second key there; nothing was written")
}

// companyRootJSON is the root.json of a company's key, or nil.
func companyRootJSON(fsys fsx.FS) (*files.RootJSON, error) {
	ents, err := fsx.ReadDir(fsys, rootsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", rootsDir, err)
	}
	for _, e := range ents {
		data, err := fsx.ReadFile(fsys, rootsDir+"/"+e.Name()+"/"+files.RootJSONFile)
		if err != nil {
			continue // the check of the history says what is wrong with it
		}
		if r, err := files.ReadRootJSON(data); err == nil && (r.CompanyOnCard() || r.CompanyInCloud()) {
			return r, nil
		}
	}
	return nil, nil
}

// RevokeCompany runs the command. A refusal is a *[RefusedError] or a *[BackendError] and writes nothing, and nothing is written when the person does
// not confirm ([ErrNotConfirmed]). When the record was written and the run still ended in an error, the [RevokeDone] is returned with the error.
func RevokeCompany(ctx context.Context, in CompanyRevokeIn) (*RevokeDone, error) {
	if in.Writer == nil || in.Writer.FS == nil || in.Env.Out == nil || isNilValue(in.Prompts) {
		return nil, errors.New("revoke needs the bundle folder, a console and somebody to ask, and is not built in this program")
	}
	now, err := in.Env.now()
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Second)
	p, err := judgeCompanyRevoke(ctx, in, now)
	if err != nil {
		return nil, err
	}
	out := in.Env.Out
	p.describe(out, in.Reason)
	if in.Window == nil && (!in.Env.InIsTerminal || in.Env.In == nil) {
		out.Err("not confirmed: standard input is not a terminal, and revoke asks a person")
		return nil, ErrNotConfirmed
	}
	cards := newRevokeSigners(in, p)
	defer cards.release()
	if p.stands == nil {
		// a card that is not there, or would refuse, says so before the person is asked
		if err := cards.look(ctx); err != nil {
			return nil, err
		}
	}
	by := ConfirmedTyped
	if in.Window != nil {
		var signs int
		var cards []WindowCard
		if p.stands == nil {
			for _, label := range p.draft.Signers() {
				k := p.staying(label)
				signs += len(p.draft.Touches(label))
				cards = append(cards, WindowCard{Name: k.Card, Serial: k.Serial})
			}
		}
		if by, err = askRevoke(ctx, in.Writer.FS, out, in.Window, in.Removal, signs, cards); err != nil {
			return nil, err
		}
	} else {
		out.Err("type the first %d characters of the X.509 pin of key %s, and nothing more, and press Enter:", typedLength, p.key.Label)
		if line, err := readTypedLine(in.Env.In); err != nil || !typedMatches(line, p.keyRoot.X509SPKISHA256) {
			out.Err("not confirmed: what was typed is not the first %d characters of the pin", typedLength)
			return nil, ErrNotConfirmed
		}
		out.Err("confirmed by typing the first %d characters of the pin", typedLength)
	}
	confirmed, err := in.Env.now()
	if err != nil {
		return nil, err
	}
	if p.stands == nil {
		if err := cards.prove(ctx); err != nil {
			return nil, err
		}
	}
	// The bundle is judged again after the person was waited for.
	again, err := judgeCompanyRevoke(ctx, in, now)
	if err != nil {
		return nil, err
	}
	if again.last != p.last || again.draft.SetDir() != p.draft.SetDir() || (again.stands == nil) != (p.stands == nil) || !slices.Equal(again.signatures, p.signatures) {
		return nil, refused(ReasonBundleChanged, "the bundle changed while revoke waited; run it again and read what it shows")
	}
	p = again
	set, signatures := p.stands, p.signatures
	if set == nil {
		if set, signatures, err = cards.sign(ctx, p.draft); err != nil {
			return nil, err
		}
	}
	return p.write(ctx, in, by, now, confirmed, set, signatures)
}

// write writes the trust set, reads it back, and writes the record last.
func (p *companyRevocation) write(ctx context.Context, in CompanyRevokeIn, by string, now, confirmed time.Time, set []CompanyFile, signatures []files.ListSignature) (*RevokeDone, error) {
	out, dir := in.Env.Out, p.draft.SetDir()
	out.Err("writes: the trust set %s, and then the record", dir)
	transcript, err := out.Transcript()
	if err != nil {
		return nil, err
	}
	if err := checkTranscript(transcript); err != nil {
		return nil, fmt.Errorf("the transcript cannot be written, and nothing was written: %w", err)
	}
	finished, err := in.Env.now()
	if err != nil {
		return nil, err
	}
	name := now.Format(ceremonyTimeLayout) + "-" + files.CommandRevoke
	rec, data, err := p.record(name, in.Reason, transcript, by, [3]string{timeText(now), timeText(confirmed), timeText(finished)}, set, signatures)
	if err != nil {
		return nil, fmt.Errorf("the record cannot be made, and nothing was written: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	const way = "run the same command again, with the same files and the same reason"
	if p.stands == nil {
		if err := writeCompanySet(in.Writer, dir, set); err != nil {
			return nil, fmt.Errorf("revoke stopped while it wrote %s, and no record is written; %s: %w", dir, way, err)
		}
	}
	for _, f := range set {
		if back, err := fsx.ReadFile(in.Writer.FS, f.Path); err != nil || !bytes.Equal(back, f.Data) {
			return nil, fmt.Errorf("revoke stopped: %s does not read back as it was written; no record is written", f.Path)
		}
	}
	// The last look, right before the record: the set is written by now, so this is no refusal that says nothing was written.
	if err := lookBeforeRevokeRecord(ctx, in.Writer.FS, dir, p.last); err != nil {
		return nil, fmt.Errorf("revoke stopped and wrote no record: %s stands, and no record lists it; %w; run ritueel status and read what it says, then run the same command again", dir, err)
	}
	done := &RevokeDone{Ceremony: name, RecordPath: historyDir + "/" + name + "/" + files.RecordFile, RecordSHA256: digestHex(data),
		Artifacts: rec.Artifacts, TrustSequence: p.sequence}
	err = in.Writer.WriteSet(historyDir+"/"+name, []fsx.NewFile{
		{Name: files.TranscriptFile, Data: transcript, Perm: fileMode},
		{Name: files.RecordFile, Data: data, Perm: fileMode},
	})
	if err != nil {
		var fe *fsx.Error
		if errors.As(err, &fe) && recordStands(fe) {
			return done, fmt.Errorf("the record history/%s is written, but the flush of history/ after it failed; ritueel check history says whether it stands: %w", name, err)
		}
		return nil, fmt.Errorf("revoke stopped before its record was written; %s: %w", way, err)
	}
	return done, p.finish(context.WithoutCancel(ctx), in, done)
}

// record is the record of the command, held to the reader of records before anything is written. times are when the command started, was confirmed and
// had its signatures. With two or more keys that stay it has no one root, and each signature names its key.
func (p *companyRevocation) record(name string, reason openpgp.Reason, transcript []byte, by string, times [3]string, set []CompanyFile, signatures []files.ListSignature) (*files.Record, []byte, error) {
	rec := &files.Record{
		Version: files.ExtendedVersion, Ceremony: name, Command: files.CommandRevoke, Outcome: files.OutcomeCompleted,
		PrevRecordSHA256: p.last, StartedAt: times[0], FinishedAt: times[2], RanOn: RanOnWorkstation,
		Confirmation:     &files.Confirmation{By: by, At: times[1]},
		TranscriptSHA256: files.Digest(transcript),
		TrustSequence:    p.sequence,
		Applied:          []any{map[string]any{"change": files.ChangeRevokeCompanyKey, "object": rootsDir + "/" + p.key.Label}},
		Signatures:       files.CompanyRevokeSignatures(signatures...),
		Revokes: &files.RevokedKey{Label: p.key.Label, Fingerprint: p.keyRoot.OpenPGPFingerprint, X509SPKISHA256: p.keyRoot.X509SPKISHA256,
			Reason: reason.Text, RevocationSHA256: p.revocationSHA256, RemovalSHA256: p.removalSHA256,
			BaseSet: p.baseSet, TrustSet: p.draft.SetDir()},
		CertificateOnly: p.past.made.CertificateOnly,
	}
	if len(p.stay) == 1 {
		rec.Root = &files.PlanRoot{Label: p.stay[0].Label, Store: files.StorePIV, X509: p.stayRoots[0].X509SPKISHA256,
			OpenPGP: p.stayRoots[0].OpenPGPFingerprint, Test: p.test}
	}
	for _, f := range set {
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: f.Path, SHA256: files.Digest(f.Data)})
	}
	data, err := rec.Canonical()
	if err != nil {
		return nil, nil, err
	}
	if _, err := files.ReadRecord(data); err != nil {
		return nil, nil, err
	}
	return rec, data, nil
}

// judgeCompanyRevoke holds the bundle and the two files to every rule, and drafts the next trust set for the time at. It writes nothing.
func judgeCompanyRevoke(ctx context.Context, in CompanyRevokeIn, at time.Time) (*companyRevocation, error) {
	view, left, insp, err := inspectForRevoke(ctx, in.Writer.FS)
	if err != nil {
		return nil, err
	}
	past, err := readCompanyPast(view, insp.State)
	if err != nil {
		return nil, err
	}
	made := past.root()
	if made == nil {
		return nil, refused(ReasonNoBornKey, "the root of this company is not made: the bundle holds no root key to revoke")
	}
	p := &companyRevocation{past: past, last: insp.State.End, test: made.Test, removalSHA256: files.Digest(in.Removal)}
	newest, err := newestCompanySet(view, made, insp.State)
	if err != nil {
		return nil, err
	}
	p.baseSet = newest.setDir
	if err := p.pickKeys(in, view); err != nil {
		return nil, err
	}
	list, err := rootlist.ParseList(newest.list)
	if err != nil {
		return nil, ownErr(err, "the newest root list cannot be read")
	}
	if at.Before(list.SignedAt) {
		return nil, refused(ReasonClockBehind, "the clock shows %s, which is before the newest root list was signed, %s: set the clock", timeText(at), timeText(list.SignedAt))
	}
	p.stayRoots = make([]rootlist.Root, len(p.stay))
	entries := map[string]*rootlist.Root{p.key.Label: &p.keyRoot}
	labels := []string{p.key.Label}
	for i, k := range p.stay {
		entries[k.Label], labels = &p.stayRoots[i], append(labels, k.Label)
	}
	for _, label := range labels {
		i := slices.IndexFunc(list.Roots, func(r rootlist.Root) bool { return r.Label == label })
		if i < 0 {
			return nil, ownf("the newest root list does not hold the key %s, which the history has; nothing was written", label)
		}
		*entries[label] = list.Roots[i]
	}
	if err := p.judgeMaterial(in, view, newest); err != nil {
		return nil, err
	}
	if p.sequence, err = nextCompanySequence(view, past); err != nil {
		return nil, err
	}
	draft := func(at time.Time) (revocationDraft, error) {
		next := map[string][]pki.CRLEntry{}
		for _, k := range p.stay {
			var err error
			if next[k.Label], err = NextCRLEntries(view, insp.State, k.Label, &KeyRevocation{Label: p.key.Label, At: at, Reason: in.Reason.Text}); err != nil {
				return nil, err
			}
		}
		of := CompanyRevocationIn{
			Name: newest.name, Address: newest.address, Test: newest.test, CertificateOnly: newest.certificateOnly, Time: at, Sequence: p.sequence, LastRecordSHA256: p.last,
			PreviousList: newest.list, PreviousCABundle: newest.caBundle, PreviousKeyring: newest.keyring, PreviousCRLs: newest.extras.crls,
			Entries: next,
			Earlier: newest.earlier, DeadNumbers: newest.dead, Label: p.key.Label, Removal: in.Removal}
		if len(p.stay) > 1 {
			of.PreviousVouches = newest.extras.vouches
			d, err := DraftCompanyRevocationBySeveral(of)
			if err != nil {
				return nil, fmt.Errorf("the new trust set cannot be made, and nothing was written: %w", err)
			}
			return d, nil
		}
		of.Signer = p.stay[0].Label
		d, err := DraftCompanyRevocation(of)
		if err != nil {
			return nil, fmt.Errorf("the new trust set cannot be made, and nothing was written: %w", err)
		}
		return byOne{d}, nil
	}
	if left == "" {
		p.draft, err = draft(at)
		return p, err
	}
	return p, p.takeStanding(in.Writer.FS, trustDir+"/"+left, at, draft)
}

// inspectForRevoke judges the history. A run of revoke that stopped leaves its set, which no record lists: the bundle is then judged without it, left
// is the name of its folder, and view hides it.
func inspectForRevoke(ctx context.Context, fsys fsx.FS) (view fsx.FS, left string, insp *history.Inspection, err error) {
	view = fsys
	if insp, err = history.Inspect(ctx, fsys); err != nil {
		return nil, "", nil, err
	}
	if len(insp.Unfinished) > 0 {
		return nil, "", nil, refused(ReasonAttemptOpen, "a ceremony attempt is open in history/%s: settle it first with ritueel close and the name of that folder", jsonset.EscapeExact(insp.Unfinished[0]))
	}
	if insp.Report != nil && !insp.Report.Clean() {
		if left = unlistedSet(insp.Report); left != "" {
			view = hiddenSet{FS: fsys, name: left}
			if insp, err = history.Inspect(ctx, view); err != nil {
				return nil, "", nil, err
			}
		}
	}
	if insp.Report == nil || !insp.Report.Clean() || insp.State == nil {
		return nil, "", nil, refused(ReasonHistory, "the history of the bundle does not hold; run ritueel check history and read what it says")
	}
	return view, left, insp, nil
}

// pickKeys finds the key to revoke and those that sign. The last active key is never revoked: no key could sign the list without it.
func (p *companyRevocation) pickKeys(in CompanyRevokeIn, view fsx.FS) error {
	active := p.past.active()
	i := slices.IndexFunc(active, func(k files.CompanyKeyPlan) bool { return k.Label == in.Label })
	if i < 0 {
		if j := slices.IndexFunc(p.past.revoked, func(k CompanyRevokedKey) bool { return k.Label == in.Label }); j >= 0 {
			// the next steps are said again: a person may have lost the last words of the run that revoked it
			companyRevokedSteps(in.Env.Out, p.past.revoked[j], active)
			return refused(ReasonKeyRevoked, "key %s is revoked already", p.past.revoked[j].Label)
		}
		if j := slices.IndexFunc(p.past.retired, func(k CompanyRetiredKey) bool { return k.Label == in.Label }); j >= 0 {
			return refused(ReasonNoBornKey, "key %s ended in good order in the ceremony history/%s: it is on no root list since, and no key that left is revoked; "+
				"publish the newest trust set, so that no host trusts it any more", p.past.retired[j].Label, jsonset.EscapeExact(p.past.retired[j].Ceremony))
		}
		var labels []string
		for _, k := range active {
			labels = append(labels, k.Label)
		}
		return refused(ReasonNoBornKey, "the bundle holds no active root key of that label; its keys are %s", strings.Join(labels, ", "))
	}
	p.key = active[i]
	// none stays: always so for a root in the cloud key service, which has one key
	if p.stay = slices.Delete(slices.Clone(active), i, i+1); len(p.stay) == 0 {
		noRootLeft(in.Env.Out, p.past.root().CertificateOnly, p.past.cloud != nil)
		return refused(ReasonLastRoot, "key %s is the last active root key of this company, so no key can sign a root list without it, and revoke does nothing; "+
			"what is left to do by hand is said above", p.key.Label)
	}
	return nil
}

// judgeMaterial holds the stored files to the key and to the digests that its birth wrote into its root.json: the revocation file and the removal
// authorisation, or the second alone for a certificate root. The words name no file and no path.
func (p *companyRevocation) judgeMaterial(in CompanyRevokeIn, view fsx.FS, newest *dueCompanyRenewal) error {
	data, err := fsx.ReadFile(view, rootsDir+"/"+p.key.Label+"/"+files.RootJSONFile)
	if err != nil {
		return fmt.Errorf("the root.json of key %s cannot be read, and nothing was written: %w", p.key.Label, err)
	}
	root, err := files.ReadRootJSON(data)
	if err != nil || root.X509SPKISHA256 != p.keyRoot.X509SPKISHA256 || root.OpenPGPFingerprint != p.keyRoot.OpenPGPFingerprint {
		return ownErr(err, "the root.json of key %s is not that of the key on the newest root list; nothing was written", p.key.Label)
	}
	if !newest.certificateOnly {
		if !in.looks {
			if err := p.judgeRevocation(in, root, newest); err != nil {
				return err
			}
		}
	} else if len(in.Revocation) != 0 {
		return refused(ReasonRevocationInvalid, "key %s is of a certificate root, which has no OpenPGP key and no revocation file: leave --material out", p.key.Label)
	}

	entry := rootlist.Removal{Label: p.key.Label, X509SPKISHA256: p.keyRoot.X509SPKISHA256, Authorisation: string(in.Removal)}
	pins := []string{entry.X509SPKISHA256}
	for _, r := range p.stayRoots {
		pins = append(pins, r.X509SPKISHA256)
	}
	for i, r := range p.stayRoots {
		other := rootlist.Removal{Label: p.stay[i].Label, X509SPKISHA256: r.X509SPKISHA256, Authorisation: string(in.Removal)}
		if rootlist.CheckRemoval(other, nil, pins) == nil {
			return refused(ReasonRevocationMismatch, "the file of --removal is the removal authorisation of key %s, which stays, and not of key %s", p.stay[i].Label, p.key.Label)
		}
	}
	switch {
	case rootlist.CheckRemoval(entry, nil, pins) != nil:
		return refused(ReasonRevocationInvalid, "the file of --removal is not a removal authorisation that verifies with key %s", p.key.Label)
	case files.Digest(in.Removal) != root.RemovalSHA256:
		return refused(ReasonRevocationMismatch, "the file of --removal is not the removal authorisation that was made at the birth of key %s: its digest is not the one in the root.json of the key", p.key.Label)
	}
	return nil
}

// judgeRevocation holds the revocation file of the OpenPGP half to the key, to the reason and to its digest in root, the root.json of the key.
func (p *companyRevocation) judgeRevocation(in CompanyRevokeIn, root *files.RootJSON, newest *dueCompanyRenewal) error {
	r, err := openpgp.ReadKeyRevocation(in.Revocation)
	switch {
	case err != nil:
		return refused(ReasonRevocationInvalid, "the file of --material is not a revocation file of a key as a birth writes it: one armour block with one revocation, of at most %d bytes", openpgp.MaxSignatureFileBytes)
	case r.Issuer() != p.keyRoot.OpenPGPFingerprint:
		return refused(ReasonRevocationMismatch, "the file of --material is a revocation of another key than key %s", p.key.Label)
	case r.Reason() != in.Reason:
		return refused(ReasonRevocationMismatch, "the file of --material holds another reason than --reason %s says", in.Reason.Text)
	}
	cert, err := newest.keyringOf(p.key.Label)
	if err != nil {
		return err
	}
	if _, err := openpgp.MergeKeyRevocation(cert, r, in.Reason); err != nil {
		return refused(ReasonRevocationInvalid, "the revocation in the file of --material does not verify with key %s", p.key.Label)
	}
	p.revocationSHA256 = root.Revocations[in.Reason.Text]
	if r.SHA256() != p.revocationSHA256 {
		return refused(ReasonRevocationMismatch, "the file of --material is not the %s revocation that was made at the birth of key %s: its digest is not the one in the root.json of the key", in.Reason.Text, p.key.Label)
	}
	return nil
}

// keyringOf is the certificate of the OpenPGP primary of the label in the newest keyring.
func (r *dueCompanyRenewal) keyringOf(label string) ([]byte, error) {
	old, err := readCompanyOld(r.oldInput(label))
	if err != nil {
		return nil, fmt.Errorf("the newest trust set cannot be read, and nothing was written: %w", err)
	}
	return bytes.Join(old.keys[old.at], nil), nil
}

// takeStanding holds the folder dir, which no record lists, to this revocation: the set that it makes at the time that the standing list says, with the
// signatures of the keys that stay, and a list that a host accepts. Any other folder is refused, and is never asked to be removed: it may be the only copy of a newer
// state.
func (p *companyRevocation) takeStanding(fsys fsx.FS, dir string, at time.Time, draft func(time.Time) (revocationDraft, error)) error {
	name := jsonset.EscapeExact(dir)
	other := refused(ReasonSetStands, "the folder %s is listed by no record, and it is not the trust set that this revocation makes. "+
		"It may be of a revoke of the other key that stopped, or of a newer state of the bundle whose record is missing. "+
		"Check that this is the newest copy of the bundle: if another copy holds the record of this folder, use that copy. "+
		"If a revoke stopped, run that one again first. Only when neither fits, move the folder out of the bundle, keep it, and run this command again", name)
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		return fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", name, err)
	}
	var names []string
	for _, e := range ents {
		if e.Name() != personalset.VouchesDir || !e.IsDir() {
			names = append(names, e.Name())
			continue
		}
		vouches, err := fsx.ReadDir(fsys, dir+"/"+e.Name())
		if err != nil || len(vouches) == 0 {
			return other
		}
		for _, v := range vouches {
			names = append(names, e.Name()+"/"+v.Name())
		}
	}
	var stands []CompanyFile
	for _, n := range names {
		data, err := fsx.ReadFile(fsys, dir+"/"+n) // it refuses what is not a regular file
		if err != nil {
			return other
		}
		stands = append(stands, CompanyFile{Path: dir + "/" + n, Data: data})
	}
	slices.SortFunc(stands, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
	i := slices.IndexFunc(stands, func(f CompanyFile) bool { return f.Path == dir+"/"+trustset.RootListFile })
	if i < 0 {
		return other
	}
	list, err := rootlist.ParseList(stands[i].Data)
	if err != nil {
		return other
	}
	if p.draft, err = draft(list.SignedAt); err != nil || p.draft.SetDir() != dir {
		return other
	}
	if p.signatures, err = p.draft.Judge(stands); err != nil {
		return other
	}
	if at.Before(list.SignedAt) {
		return refused(ReasonClockBehind, "the clock shows %s, which is before the list of the stopped run was signed, %s: set the clock", timeText(at), timeText(list.SignedAt))
	}
	p.stands = stands
	return nil
}

// revokeSigners are the root cards that stay. Each is looked at, given its PIN and asked for the signatures that Touches of the draft names. One card
// is open at a time.
type revokeSigners struct {
	in   CompanyRevokeIn
	p    *companyRevocation
	pins map[string][]byte // by the label of the key
	card RootSignCard      // the open card, or nil
}

func newRevokeSigners(in CompanyRevokeIn, p *companyRevocation) *revokeSigners {
	if in.Open == nil {
		in.Open = func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Purpose: purpose, Job: rootcard.JobSign})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	return &revokeSigners{in: in, p: p, pins: map[string][]byte{}}
}

func (s *revokeSigners) closeCard() {
	if s.card != nil {
		_ = guardCard(s.card.Close)
		s.card = nil
	}
}

func (s *revokeSigners) release() {
	s.closeCard()
	for _, pin := range s.pins {
		clear(pin)
	}
	clear(s.pins)
}

// open opens the card for its X.509 root key and holds it to its serial number, the tries of its PIN and the key of the newest trust set. It sends
// nothing secret. The firmware is not held to policy.min_firmware: revoke reads no wanted file, and the key was born on this card.
func (s *revokeSigners) open(ctx context.Context, k files.CompanyKeyPlan) error {
	name := jsonset.EscapeExact(k.Card)
	n, err := strconv.ParseUint(k.Serial, 10, 32)
	if err != nil || n == 0 {
		return ownErr(err, "the serial number of the root card %s is not one of a card; nothing was written", name)
	}
	s.closeCard()
	card, err := s.bring(ctx, k, func() (card RootSignCard, err error) {
		err = guardCard(func() (e error) { card, e = s.in.Open(ctx, uint32(n), int(k.Row), port.PurposeX509Root); return e })
		return card, err
	})
	if err != nil {
		return err
	}
	if isNilValue(card) {
		return ownf("the root card %s was not opened; %s", name, companyRevokeNothing)
	}
	s.card = card
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(ctx); return e }); err != nil {
		return s.cardRefusal(k, err)
	}
	at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Row == int(k.Row) && x.Column == port.PurposeX509Root })
	switch {
	case uint64(st.Serial) != n:
		return refused(ReasonCardUnknown, "the card that was opened for the root card %s, serial %s, is not that card", name, jsonset.EscapeExact(k.Serial))
	case at < 0 || st.Slots[at].Key != rootcard.Yes || !bytes.Equal(st.Slots[at].SPKI, s.p.draft.SignerSPKI(k.Label)):
		return refused(ReasonCardUnknown, "the slot of the X.509 root key in row %d of the root card %s does not hold the key of the newest trust set", k.Row, name)
	case st.PIN.TriesLeft == 0:
		return pinLocked(name, companyRevokeNothing)
	case st.PIN.TriesLeft < files.MainKeyPINTries:
		return s.cardRefusal(k, rootcard.ErrTriesLow)
	}
	return nil
}

// bring opens the card of the key. When two or more cards sign, a card that is not there is asked for, maxPassphraseTries times at most.
func (s *revokeSigners) bring(ctx context.Context, k files.CompanyKeyPlan, open func() (RootSignCard, error)) (RootSignCard, error) {
	name, serial := jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial)
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		card, err := open()
		if err == nil {
			return card, nil
		}
		away := errors.Is(err, rootcard.ErrNoCard) || errors.Is(err, rootcard.ErrWrongCard)
		if !away || len(s.p.stay) < 2 || s.in.Swap == nil || n >= maxPassphraseTries {
			return nil, s.cardRefusal(k, err)
		}
		s.in.Env.Out.Err("the root card %s, serial %s, is wanted: it was not found", name, serial)
		if err := guardPrompt(func() error { return s.in.Swap(ctx, CompanySwap{Card: k.Card, Serial: k.Serial}) }); err != nil {
			return nil, (&run{ctx: ctx}).answered("the swap of the root cards", err)
		}
	}
}

// cardRefusal is the refusal of the card that must sign. One that is not there may be lost too, so its words say what is left then.
func (s *revokeSigners) cardRefusal(k files.CompanyKeyPlan, err error) error {
	name, serial := jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial)
	if away := errors.Is(err, rootcard.ErrNoCard) || errors.Is(err, rootcard.ErrWrongCard); away && len(s.p.stay) > 1 {
		s.in.Env.Out.Err("if the root card %s, serial %s, is lost too:", name, serial)
		left := slices.DeleteFunc(slices.Clone(s.p.stay), func(x files.CompanyKeyPlan) bool { return x.Label == k.Label })
		twoKeysLost(s.in.Env.Out, s.p.key.Label, k.Label, left, func(label string) string { return files.Digest(s.p.draft.SignerSPKI(label)) }, s.p.past.made.CertificateOnly)
		return refused(ReasonRootAbsent, "the root card %s, serial %s, of the key %s, which must sign the new root list, was not found: plug it in and run revoke again; "+
			"every key that stays signs the list, and nothing was written; if this card is lost too, this version cannot take two keys off the list, "+
			"and what is left to do by hand is said above", name, serial, k.Label)
	} else if away {
		s.in.Env.Out.Err("if the root card %s, serial %s, is lost too:", name, serial)
		noRootLeft(s.in.Env.Out, s.p.past.made.CertificateOnly, false)
		return refused(ReasonRootAbsent, "the root card %s, serial %s, which must sign the new root list, was not found: plug it in and run revoke again; "+
			"if it is lost too, no key can sign, and what is left to do by hand is said above", name, serial)
	}
	return revokeWords(rootCardRefusal(name, k.Serial, err, companyRevokeNothing))
}

// revokeWords says revoke in the place of apply in a refusal that the runs of apply share.
func revokeWords(err error) error {
	const apply, revoke = "run apply again", "run revoke again"
	var refusal *RefusedError
	var backend *BackendError
	switch {
	case errors.As(err, &refusal):
		return &RefusedError{Reasons: refusal.Reasons, Msg: strings.ReplaceAll(refusal.Msg, apply, revoke)}
	case errors.As(err, &backend):
		return &BackendError{Reasons: backend.Reasons, Msg: strings.ReplaceAll(backend.Msg, apply, revoke)}
	}
	return err
}

func (s *revokeSigners) look(ctx context.Context) error {
	defer s.closeCard()
	for _, k := range s.p.stay {
		if err := s.open(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

// prove proves each card. It starts with the one that was looked at last, and ends with the one that signs first: with one port each card is then put
// in the fewest times.
func (s *revokeSigners) prove(ctx context.Context) error {
	for _, k := range slices.Backward(s.p.stay) {
		if err := s.proveCard(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

// proveCard asks for the PIN once, gives it to the card and asks for the signer without signing. A wrong PIN is never asked for again.
func (s *revokeSigners) proveCard(ctx context.Context, k files.CompanyKeyPlan) error {
	name := jsonset.EscapeExact(k.Card)
	pin, err := (&run{ctx: ctx}).askRootPIN(ctx, name, func() ([]byte, error) { return s.in.Prompts.PIN(ctx, k.Card, k.Serial) },
		func(format string, args ...any) { s.in.Env.Out.Err(format, args...) }, companyRevokeNothing)
	if err != nil {
		return err
	}
	s.pins[k.Label] = pin
	// the person took time, and the card may have been used since
	defer s.closeCard()
	return s.unlock(ctx, k, func() error {
		return guardCard(func() error { _, e := s.card.Signer(ctx, s.p.draft.SignerSPKI(k.Label), func() {}); return e })
	})
}

// unlock opens the card, gives it the PIN and then does what follows.
func (s *revokeSigners) unlock(ctx context.Context, k files.CompanyKeyPlan, then func() error) error {
	name := jsonset.EscapeExact(k.Card)
	if err := s.open(ctx, k); err != nil {
		return err
	}
	if err := guardCard(func() error { return s.card.Unlock(ctx, s.pins[k.Label]) }); err != nil {
		return revokeWords(rootPINRefusal(name, err, companyRevokeNothing))
	}
	if err := then(); err != nil {
		return ownErr(err, "the root card %s gave no signer for its X.509 root key: %s; %s", name, causeText(err), companyRevokeNothing)
	}
	return nil
}

// sign has each card sign what the draft needs, with one touch for each signature.
func (s *revokeSigners) sign(ctx context.Context, d revocationDraft) ([]CompanyFile, []files.ListSignature, error) {
	defer s.release()
	all, n := 0, 0
	for _, label := range d.Signers() {
		all += len(d.Touches(label))
	}
	var name string // the card that was asked last
	var refusal error
	made, signatures, err := d.Sign(ctx, func(ctx context.Context, label string) (signer crypto.Signer, err error) {
		k := s.p.staying(label)
		name = jsonset.EscapeExact(k.Card)
		touches, m := d.Touches(label), 0
		refusal = s.unlock(ctx, k, func() error {
			return guardCard(func() (e error) {
				signer, e = s.card.Signer(ctx, d.SignerSPKI(label), func() {
					if m < len(touches) { // the draft asks for no signature more
						n++
						s.in.Env.Out.Err("touch %d of %d: touch the root card %s, serial %s, when it blinks, for %s", n, all, name, jsonset.EscapeExact(k.Serial), touches[m])
					}
					m++
				})
				return e
			})
		})
		return signer, refusal
	})
	if refusal != nil {
		return nil, nil, refusal
	}
	if err != nil {
		return nil, nil, ownErr(err, "the root card %s did not sign the new root list: %s; %s: run revoke again", name, causeText(err), companyRevokeNothing)
	}
	return made, signatures, nil
}
