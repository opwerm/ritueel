package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is what differs in the run of a change when the published key on a root card signs it (record 0008, rules 25
// to 30): the root card signs in place of a key file, and the trust set holds every main key. The PIN of the root card is
// proven before the day card is opened, and the root card signs after the day card is closed. One card is open at a time.

// RootSignIn is how the run of a plan that the published key signs reaches its root card.
type RootSignIn struct {
	// Prompts asks for the PIN of the root card; it is required.
	Prompts RootSignerPrompts
	// Open opens the root card; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (RootSignCard, error)
}

// underRoot reports whether a root card signs what the plan of the run says.
func (r *run) underRoot() bool { return r.plan.SignsOnRootCard() }

// proveRoot makes the signer of the root card of the plan and proves its PIN. The card is closed when it returns.
func (r *run) proveRoot(p *changePrep) error {
	// the make of an encryption key uses no day card
	card, day := (*files.RootSigner)(nil), ""
	if b := r.plan.Bindings; b != nil {
		card, day = b.RootCard, b.CardSerial
	} else if k := r.plan.revocations(); k != nil {
		card, day = k.RootCard, k.DayCard
	} else if x := p.op.renewal; x != nil {
		card = x.signer
	} else {
		card = r.plan.EncryptionKey.RootCard
	}
	touches := 0
	for _, s := range r.plan.changeSignatures() {
		if s.kind != files.KindSubkeyBackSignature { // the new keys sign those, on the day card
			touches++
		}
	}
	cert, _ := signingCert(r.state)
	if x := p.op.renewal; x != nil {
		cert = x.own // the standby's own in its visit
	}
	if k := r.signsAsReplaced(); k != nil {
		cert = k.OwnCertificate
	}
	var firmware string
	if p.op.revoke != nil {
		firmware = p.op.revoke.minFirmware
	} else {
		firmware = p.op.found.Settings.Policy.MinFirmware
	}
	s, err := NewRootSigner(RootSignerIn{
		Card: card.Card, Serial: card.Serial, Row: int(card.Row), Certificate: cert, DayCardSerial: day,
		MinFirmware: firmware, Touches: touches, Key: r.rootKeyWords(),
		Prompts: r.in.RootSign.Prompts, Say: r.console.Err, Open: r.in.RootSign.Open, tell: r.tell,
	})
	if err != nil {
		return err
	}
	p.root = s
	return s.Prove(r.ctx)
}

// signsAsReplaced is the key that a new pair of main keys replaces, when the plan changes its day-to-day keys; else nil (record 0035).
func (r *run) signsAsReplaced() *personalstate.MainKey {
	if r.state == nil || !r.plan.underEarlier() {
		return nil
	}
	if k := r.state.Replaced(); k != nil && k.Role == personalstate.RoleReplaced && k.Fingerprint == r.plan.revocations().Fingerprint {
		return k
	}
	return nil
}

// dayCardWords names the day-to-day card in the error of a step at it, since a run with a root card uses two cards.
func dayCardWords(card string, err error) error {
	prefix := "day card " + jsonset.EscapeExact(card) + ": "
	var refusal *RefusedError
	var backend *BackendError
	switch {
	case errors.As(err, &refusal):
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: prefix + refusal.Msg}
	case errors.As(err, &backend):
		return &BackendError{Reasons: slices.Clone(backend.Reasons), Msg: prefix + backend.Msg}
	}
	return fmt.Errorf("%s%w", prefix, err)
}

// openRoot opens the root card for the signatures of the make step, and has the change announce each one and make the next
// trust set from the bindings.
func (r *run) openRoot(prep *changePrep, m *changeMaker) (*RootSigner, error) {
	s := prep.root
	m.announce = func(sub PlanSubkey, fingerprint string) error {
		if sub.Delegation == "" { // the encryption key has none
			return s.Next(fmt.Sprintf("the encryption subkey %s, ends %s", fingerprint, sub.Ends))
		}
		return s.Next(fmt.Sprintf("the subkey %s of the delegation %s, %s, ends %s", fingerprint, jsonset.EscapeExact(sub.Delegation), sub.Capability, sub.Ends))
	}
	// a renewal says of each signature itself what it is, and makes its trust set itself
	m.touch = s.Next
	m.revoking = func(sub personalstate.CardSubkey) error {
		return s.Next(fmt.Sprintf("the revocation of the subkey %s, %s", sub.Fingerprint, sub.Capability))
	}
	// a revocation of a card sets join itself, from the signatures that it made
	m.join = func(ext *openpgp.Extension, made []*openpgp.AdoptedBinding) ([]byte, error) {
		set, err := r.nextRootSet(ext, made)
		if err != nil {
			return nil, err
		}
		m.set = set
		return rootCertificate(set, r.state.Fingerprint)
	}
	return s, nil
}

// rootCertificate is the certificate of the published key in the new set.
func rootCertificate(set *MainSet, fingerprint string) ([]byte, error) {
	for _, f := range set.Files {
		if f.Path == set.Dir+"/"+fingerprint+personalset.CertificateExt {
			return bytes.Clone(f.Data), nil
		}
	}
	return nil, ownf("the new trust set holds no certificate of the published key")
}

// nextRootSet makes the next trust set from the newest one, the bindings and the extension that they need, nil for none.
func (r *run) nextRootSet(ext *openpgp.Extension, made []*openpgp.AdoptedBinding) (*MainSet, error) {
	in, err := r.newestRootSet()
	if err != nil {
		return nil, err
	}
	in.Change = MainKeyChange{Extension: ext, Bindings: made}
	set, err := NextMainSet(in)
	if err != nil {
		return nil, ownErr(err, "the next trust set was not made: %s", causeText(err))
	}
	return set, nil
}

// newestRootSet is the newest trust set, read with the digests of the record that lists it, and the number of the next
// one; it holds no change yet.
func (r *run) newestRootSet() (MainSetIn, error) {
	st, fsys := r.state, r.in.Writer.FS
	var none MainSetIn
	last := st.Sets[len(st.Sets)-1]
	rec, err := fsx.ReadFile(fsys, historyDir+"/"+last.Folder+"/"+files.RecordFile)
	if err != nil {
		return none, ownErr(err, "the record of the newest trust set cannot be read")
	}
	record, err := files.ReadRecord(rec)
	if err != nil {
		return none, ownErr(err, "the record of the newest trust set is refused by its reader")
	}
	listed, present := map[string]string{}, map[string][]byte{}
	for _, a := range record.Artifacts {
		name, ok := strings.CutPrefix(a.Path, last.Dir+"/")
		if !ok {
			continue
		}
		listed[name] = a.SHA256
		if present[name], err = fsx.ReadFile(fsys, a.Path); err != nil {
			return none, ownErr(err, "a file of the newest trust set cannot be read")
		}
	}
	labels := make([]string, len(st.MainKeys))
	for i, k := range st.MainKeys {
		labels[i] = k.Label
	}
	keys, err := mainKeysOnDisk(fsys, labels)
	if err != nil {
		return none, err
	}
	return MainSetIn{
		Dir: last.Dir, Sequence: last.Sequence, Files: present, Listed: listed, Keys: keys, Published: st.Fingerprint,
		Next: *r.plan.Plan.TrustSequence, Closed: r.changeFacts.ClosedSequence,
	}, nil
}

// mainKeysOnDisk reads the root.json of each main key with one of the labels.
func mainKeysOnDisk(fsys fsx.FS, labels []string) ([]personalset.MainKey, error) {
	var out []personalset.MainKey
	for _, label := range labels {
		data, err := fsx.ReadFile(fsys, rootsDir+"/"+label+"/"+files.RootJSONFile)
		if err != nil {
			return nil, fmt.Errorf("the root file of the key %s cannot be read: %w", jsonset.EscapeExact(label), err)
		}
		r, err := files.ReadRootJSON(data)
		if err != nil {
			return nil, fmt.Errorf("the root file of the key %s is refused by its reader: %w", jsonset.EscapeExact(label), err)
		}
		k := personalset.MainKey{Label: r.Label, Fingerprint: r.OpenPGPFingerprint, Adopted: r.Adopted, First: r.NoEarlierKey, ForSoftware: r.ForSoftware, VouchedBy: r.VouchedBy}
		if r.Vouches != nil {
			k.VouchSHA256 = r.Vouches.OpenPGPSHA256
		}
		out = append(out, k)
	}
	return out, nil
}

// writeRootSet judges the bundle as it would stand with the new set and its record, then writes the set, whole or not at
// all, and reads each file back.
func (r *run) writeRootSet(set *MainSet, requests []files.RecordRequest) (*changeSet, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	out := &changeSet{dir: set.Dir}
	planned := map[string][]byte{}
	var top, vouches []fsx.NewFile
	for _, f := range set.Files {
		out.paths = append(out.paths, f.Path)
		planned[f.Path] = f.Data
		name := strings.TrimPrefix(f.Path, set.Dir+"/")
		if v, ok := strings.CutPrefix(name, personalset.VouchesDir+"/"); ok {
			vouches = append(vouches, fsx.NewFile{Name: v, Data: bytes.Clone(f.Data), Perm: trustset.FileMode})
		} else {
			top = append(top, fsx.NewFile{Name: name, Data: bytes.Clone(f.Data), Perm: trustset.FileMode})
		}
	}
	if err := r.judgePlanned(out, planned, requests); err != nil {
		return nil, err
	}
	r.wrote.set, r.wrote.setDir = true, set.Dir
	if err := r.in.Writer.WriteSetWithFolder(set.Dir, top, personalset.VouchesDir, vouches); err != nil {
		return nil, err
	}
	for _, f := range set.Files {
		got, err := fsx.ReadFile(r.in.Writer.FS, f.Path)
		if err != nil {
			return nil, err
		}
		if files.Digest(got) != f.SHA256 {
			return nil, ownf("a file of the trust set on disk is not what was written")
		}
	}
	return out, nil
}

// judgePlanned runs the history check on the bundle as it would stand with the files of the set and the record.
func (r *run) judgePlanned(set *changeSet, planned map[string][]byte, requests []files.RecordRequest) error {
	view := &plannedFS{in: r.in.Writer.FS, files: maps.Clone(planned)}
	in, err := r.changeRecordIn(set, requests)
	if err != nil {
		return err
	}
	record, err := r.folder.preview(in, view, stateTranscribed)
	if err != nil {
		return err
	}
	view.files[historyDir+"/"+r.plan.Name+"/"+files.RecordFile] = record
	rep, err := history.Check(r.ctx, view)
	if err != nil {
		return ownErr(err, "the history check could not judge the bundle as it would stand")
	}
	if !rep.Clean() || rep.Records != r.recordsBefore+1 {
		var found []string
		for _, f := range rep.Findings {
			found = append(found, f.Line())
		}
		return ownf("the bundle with the new trust set would be refused, and the set was not written: %s", jsonset.Escape(strings.Join(found, "; ")))
	}
	return nil
}

var errPlannedReadOnly = errors.New("ceremony: the planned bundle is read and never written")

// plannedFS is a folder with files that are not written yet, by their path from the root: a read-only view.
type plannedFS struct {
	in    fsx.FS // nil for a folder that only the planned files make
	path  string
	files map[string][]byte
}

func (p *plannedFS) OpenDir(name string) (fsx.FS, error) {
	full := path.Join(p.path, name)
	planned := false
	for file := range p.files {
		planned = planned || strings.HasPrefix(file, full+"/")
	}
	out := &plannedFS{path: full, files: p.files}
	if p.in != nil {
		in, err := p.in.OpenDir(name)
		switch {
		case err == nil:
			out.in = in
		case !planned || !errors.Is(err, fs.ErrNotExist):
			return nil, err
		}
	}
	if out.in == nil && !planned {
		return nil, fs.ErrNotExist
	}
	return out, nil
}

func (p *plannedFS) ReadFile(name string) ([]byte, error) {
	if data, ok := p.files[path.Join(p.path, name)]; ok {
		return bytes.Clone(data), nil
	}
	if p.in == nil {
		return nil, fs.ErrNotExist
	}
	return p.in.ReadFile(name)
}

func (p *plannedFS) ReadDir() ([]fs.DirEntry, error) {
	names := map[string]fs.DirEntry{}
	if p.in != nil {
		ents, err := p.in.ReadDir()
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			names[e.Name()] = e
		}
	}
	for file := range p.files {
		rest := file
		if p.path != "" {
			var ok bool
			if rest, ok = strings.CutPrefix(file, p.path+"/"); !ok {
				continue
			}
		}
		name, _, dir := strings.Cut(rest, "/")
		names[name] = setEntry{name: name, dir: dir}
	}
	out := make([]fs.DirEntry, 0, len(names))
	for _, name := range slices.Sorted(maps.Keys(names)) {
		out = append(out, names[name])
	}
	return out, nil
}

func (p *plannedFS) Close() error {
	if p.in == nil || p.path == "" { // the root belongs to the writer
		return nil
	}
	return p.in.Close()
}

func (p *plannedFS) Mkdir(string, fs.FileMode) error { return errPlannedReadOnly }

func (p *plannedFS) CreateExcl(string, fs.FileMode) (fsx.File, error) { return nil, errPlannedReadOnly }

func (p *plannedFS) RenameNoReplace(string, string) error { return errPlannedReadOnly }

func (p *plannedFS) Sync() error { return errPlannedReadOnly }

// recordedMainKeyLabels are the labels of the main keys as the records hold them: those whose root.json a completed apply
// of the chain lists. A folder under roots/ alone says nothing: a closed birth leaves its folders there.
func recordedMainKeyLabels(fsys fsx.FS, chain []history.CeremonyInfo) ([]string, error) {
	labels := map[string]bool{}
	for _, c := range chain {
		if c.Command != files.CommandApply || c.Outcome != files.OutcomeCompleted {
			continue
		}
		b, err := fsx.ReadFile(fsys, historyDir+"/"+c.Folder+"/"+files.RecordFile)
		if err != nil {
			return nil, err
		}
		rec, err := files.ReadRecord(b)
		if err != nil {
			return nil, err
		}
		for _, a := range rec.Artifacts {
			if label := path.Base(path.Dir(a.Path)); isRootLabel(label) && a.Path == rootJSONPath(label) {
				labels[label] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(labels)), nil
}

// rootCloseSet judges the folder of a trust set of several keys that a stopped run of a change left: every file of it, in
// path order, or what is wrong with it. chain are the records of the history, which say what the main keys are.
func rootCloseSet(fsys fsx.FS, dir string, sequence int64, published string, chain []history.CeremonyInfo) ([]files.FileRef, error) {
	refs, got, err := judgeCloseSet(fsys, dir, sequence, chain)
	if err != nil {
		return nil, err
	}
	if got != published {
		return nil, ownf("its published key is not the key of the plan")
	}
	return refs, nil
}

// judgeCloseSet is [rootCloseSet] without a key to hold the set to: it returns the files and the fingerprint of the
// published key of the set.
func judgeCloseSet(fsys fsx.FS, dir string, sequence int64, chain []history.CeremonyInfo) ([]files.FileRef, string, error) {
	listed, set := map[string]string{}, map[string][]byte{}
	labels, err := recordedMainKeyLabels(fsys, chain)
	if err != nil {
		return nil, "", err
	}
	for _, sub := range []string{"", personalset.VouchesDir} {
		ents, err := fsx.ReadDir(fsys, path.Join(dir, sub))
		if err != nil {
			return nil, "", err
		}
		for _, e := range ents {
			name := path.Join(sub, e.Name())
			if sub == "" && e.IsDir() && name == personalset.VouchesDir {
				continue
			}
			if set[name], err = fsx.ReadFile(fsys, dir+"/"+name); err != nil {
				return nil, "", err
			}
			listed[name] = files.Digest(set[name])
		}
	}
	keys, err := mainKeysOnDisk(fsys, labels)
	if err != nil {
		return nil, "", err
	}
	judged, err := judgeMainSet(dir, set, sequence, listed, keys)
	if err != nil {
		return nil, "", err
	}
	var out []files.FileRef
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		out = append(out, files.FileRef{Path: dir + "/" + name, SHA256: listed[name]})
	}
	slices.SortFunc(out, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	return out, judged.Published, nil
}

// rootNextSteps are the next steps of a change that the published key signed.
func rootNextSteps(done *Done) []NextStep {
	steps := changeNextSteps(done)
	for i, s := range steps {
		switch s.Code {
		case NextImportCertificate:
			steps[i].Text = fmt.Sprintf("Compare the result with the plan on a second device. Only then publish the certificate, or import it into your own OpenPGP program: %s/%s.asc in the bundle.", done.TrustSet, done.Roots[0].OpenPGPFingerprint)
		case NextKeepDigest:
			steps[i].Text = fmt.Sprintf("Write down the digest of the newest record apart from the bundle, in place of the one before it: %s.", done.RecordSHA256)
		}
	}
	return steps
}
