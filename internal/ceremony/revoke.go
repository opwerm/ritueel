package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// revoke ends a main key with the revocation that was made at its birth on a root card, or at its adoption (record 0007,
// rule 11; record 0008, rules 23 and 31). It asks no card and opens no key file: it judges the bundle and the revocation,
// shows what stops being valid, asks the person to type the first eight characters of the fingerprint of the key, and
// writes the next trust set and then the record. It makes no plan. For a born key it asks for no passphrase, and it judges by
// a wanted file only the day of a key that a new pair replaced (revoke_replaced.go); the words of the next steps look at them
// too. The adopted key is in revoke_adopted.go.
//
// The set is written whole or not at all, and its files depend on the bundle and the revocation file only. After a stop
// the same command finds no set, or the whole set with the same bytes, and then writes the record only. A set that
// stands with other bytes, as after a stop of a run with another reason, is refused: the person removes the folder. What
// a cut write leaves under a temporary name beside the set is a notice of the history check, and stays.
//
// The revocation file is bytes that the caller read. Neither its packet nor its name is printed or recorded.

// The reason codes of a refusal of revoke, beside [ReasonHistory], [ReasonAttemptOpen], [ReasonKeyRevoked],
// [ReasonNotPersonal], [ReasonSetStands] and [ReasonBundleChanged].
const (
	// ReasonNoBornKey is a bundle that holds no key that was born on a card, or no key of the label.
	ReasonNoBornKey = "no-born-key"
	// ReasonAdoptedKey is the adopted key without the key directory of its adoption, which holds its revocations.
	ReasonAdoptedKey = "adopted-key"
	// ReasonRevocationFile is a file that is not a revocation of the key as ritueel writes one.
	ReasonRevocationFile = ReasonRevocation
	// ReasonRevocationOtherKey is a revocation of another key, ReasonRevocationReason one with another reason than
	// --reason says, and ReasonRevocationNotOfBirth one that is not the file of the birth.
	ReasonRevocationOtherKey   = "revocation-other-key"
	ReasonRevocationReason     = "revocation-reason"
	ReasonRevocationNotOfBirth = "revocation-not-of-birth"
)

// SupersededWarning is said before the confirmation of a revocation as superseded: what was measured on 2026-12-26.
var SupersededWarning = []string{
	"WARNING: this revocation file carries the date of the birth of the key, so superseded does not hold.",
	"gpg 2.4.9 treats it as it treats compromised. sqv 1.5.0 accepted later signatures of the key again after a newer self-signature of it.",
	"For a key on a card that is lost, broken or stolen, use compromised.",
}

// RevokeIn is what revoke needs.
type RevokeIn struct {
	// Writer is the bundle folder, opened once.
	Writer *fsx.Writer
	// Env gives the clock, the terminal of the typed confirmation and the console.
	Env Env
	// Window asks for the yes in the window of the app, in place of the terminal: the person types the name.
	Window Window
	// Label is the label of the key, Reason compromised or superseded, and File the content of the revocation file of a key
	// that was born on a card.
	Label  string
	Reason openpgp.Reason
	File   []byte
	// KeyDir is the key directory of the adoption, for the adopted key in place of File. It is only read. BundleDir is the
	// bundle folder, which the key directory must not be in. Passphrases gives the passphrase of the adoption, and
	// PassphrasesAgain says that a person can be asked again after a wrong one.
	KeyDir, BundleDir string
	Passphrases       software.PassphraseSource
	PassphrasesAgain  bool
	// OpenStore opens the key store over the key directory. Nil is the software store in the passphrase mode.
	OpenStore func(keyDir, bundleDir string, src software.PassphraseSource) (RevocationStore, error)
}

// RevocationStore is the key store of the end of the adopted key: it reads one stored revocation, opens no key and writes nothing.
type RevocationStore interface {
	ReadRevocation(ctx context.Context, label, reason string) ([]byte, error)
	Close() error
}

var _ RevocationStore = (*software.Store)(nil)

// RevokeDone is what revoke wrote.
type RevokeDone struct {
	Ceremony     string
	RecordPath   string
	RecordSHA256 string
	// Artifacts are the files of the new trust set.
	Artifacts []files.FileRef
	// TrustSequence is the number of the new root list of a company, and 0 for a person's key.
	TrustSequence int64
}

// revocation is what the look at the bundle and the file came to.
type revocation struct {
	st     *personalstate.State
	key    personalstate.MainKey
	before personalstate.MainKey // the published key of the present set, or the adopted key when it is the only one
	after  personalstate.MainKey // that of the new set
	set    *MainSet
	// day is the day of the end as superseded of the adopted key, or of the published key that a new pair replaced. It is nil
	// for every other revocation.
	day *endDay
	// stands says that the folder of the set stands already, with the files of the set.
	stands bool
}

// Revoke runs the command. A refusal is a *[RefusedError] and writes nothing, and nothing is written when the person
// does not confirm ([ErrNotConfirmed]). When the record was written and the run still ended in an error, the
// [RevokeDone] is returned with the error.
func Revoke(ctx context.Context, in RevokeIn) (*RevokeDone, error) {
	if in.Writer == nil || in.Writer.FS == nil || in.Env.Out == nil {
		return nil, errors.New("revoke needs the bundle folder and a console, and is not built in this program")
	}
	now, err := in.Env.now()
	if err != nil {
		return nil, err
	}
	var packet []byte // the stored revocation of the adopted key, read once
	defer func() { clear(packet) }()
	p, err := judgeRevocation(ctx, in, &packet)
	if err != nil {
		return nil, err
	}
	out := in.Env.Out
	material := in.File
	if p.key.Role == personalstate.RoleAdopted {
		material = packet
	}
	p.describe(out, in.Reason, now)
	by := ConfirmedTyped
	switch {
	case in.Window != nil:
		if by, err = askRevoke(ctx, in.Writer.FS, out, in.Window, material, 0, nil); err != nil {
			return nil, err
		}
	case !in.Env.InIsTerminal || in.Env.In == nil:
		out.Err("not confirmed: standard input is not a terminal, and revoke asks a person")
		return nil, ErrNotConfirmed
	default:
		out.Err("type the first %d characters of the fingerprint of key %s, and nothing more, and press Enter:", typedLength, p.key.Label)
		if line, err := readTypedLine(in.Env.In); err != nil || !typedMatches(line, p.key.Fingerprint) {
			out.Err("not confirmed: what was typed is not the first %d characters of the fingerprint", typedLength)
			return nil, ErrNotConfirmed
		}
		out.Err("confirmed by typing the first %d characters of the fingerprint", typedLength)
	}
	confirmed, err := in.Env.now()
	if err != nil {
		return nil, err
	}
	transcript, err := out.Transcript()
	if err != nil {
		return nil, err
	}
	if err := checkTranscript(transcript); err != nil {
		return nil, fmt.Errorf("the transcript cannot be written, and nothing was written: %w", err)
	}
	// The bundle is judged again after the person was waited for.
	again, err := judgeRevocation(ctx, in, &packet)
	if err != nil {
		return nil, err
	}
	sameDay := (p.day == nil) == (again.day == nil) && (p.day == nil || *p.day == *again.day)
	if !sameDay || again.st.Last != p.st.Last || again.set.Dir != p.set.Dir || !slices.EqualFunc(again.set.Files, p.set.Files, sameSetFile) {
		return nil, refused(ReasonBundleChanged, "the bundle changed while revoke waited; run it again and read what it shows")
	}
	p = again

	name := now.UTC().Format(ceremonyTimeLayout) + "-" + files.CommandRevoke
	rec, data, err := p.record(name, in.Reason, transcript, by, timeText(now), timeText(confirmed))
	if err != nil {
		return nil, fmt.Errorf("the record cannot be made, and nothing was written: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	way := "run the same command again, with the same file and the same reason"
	if p.key.Role == personalstate.RoleAdopted {
		way = "run the same command again, with the same key directory and the same reason"
	}
	if !p.stands {
		if err := writeRevokedSet(in.Writer, p.set); err != nil {
			return nil, fmt.Errorf("revoke stopped while it wrote %s, and no record is written; %s: %w", p.set.Dir, way, err)
		}
	}
	for _, f := range p.set.Files {
		if back, err := fsx.ReadFile(in.Writer.FS, f.Path); err != nil || !bytes.Equal(back, f.Data) {
			return nil, fmt.Errorf("revoke stopped: %s does not read back as it was written; no record is written", f.Path)
		}
	}
	// The last look, right before the record: the set is written by now, so this is no refusal that says nothing was written.
	if err := lookBeforeRevokeRecord(ctx, in.Writer.FS, p.set.Dir, p.st.Last); err != nil {
		return nil, fmt.Errorf("revoke stopped and wrote no record: %s stands, and no record lists it; %w; run ritueel status and read what it says, then run the same command again", p.set.Dir, err)
	}
	done := &RevokeDone{Ceremony: name, RecordPath: historyDir + "/" + name + "/" + files.RecordFile, RecordSHA256: digestHex(data), Artifacts: rec.Artifacts}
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

// lookBeforeRevokeRecord judges the history once more, without the set of this run, setDir: no attempt is open, and the history still ends at last,
// the record that was judged.
func lookBeforeRevokeRecord(ctx context.Context, fsys fsx.FS, setDir, last string) error {
	insp, err := history.Inspect(ctx, hiddenSet{FS: fsys, name: strings.TrimPrefix(setDir, trustDir+"/")})
	switch {
	case err != nil:
		return fmt.Errorf("the bundle could not be looked at again: %w", err)
	case len(insp.Unfinished) > 0:
		return fmt.Errorf("an attempt was opened in history/%s while revoke ran", jsonset.EscapeExact(insp.Unfinished[0]))
	case insp.Report == nil || !insp.Report.Clean() || insp.State == nil || insp.State.End != last:
		return errors.New("the history moved while revoke ran, or it does not hold now")
	}
	return nil
}

// judgeRevocation holds the bundle and the revocation to every rule, and makes the next trust set. It writes nothing. For
// the adopted key it asks for the passphrase once everything that needs none holds, and packet keeps what it read.
func judgeRevocation(ctx context.Context, in RevokeIn, packet *[]byte) (*revocation, error) {
	fsys := in.Writer.FS
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	if len(insp.Unfinished) > 0 {
		return nil, refused(ReasonAttemptOpen, "a ceremony attempt is open in history/%s: settle it first with ritueel close and the name of that folder", jsonset.EscapeExact(insp.Unfinished[0]))
	}
	// A run of this command that stopped leaves its set, which no record lists. The bundle is judged without it, and
	// its files are held to the ones that this run writes.
	view, left := fsys, ""
	if insp.Report != nil && !insp.Report.Clean() {
		if left = unlistedSet(insp.Report); left != "" {
			view = hiddenSet{FS: fsys, name: left}
			if insp, err = history.Inspect(ctx, view); err != nil {
				return nil, err
			}
		}
	}
	if insp.Report == nil || !insp.Report.Clean() || insp.State == nil {
		return nil, refused(ReasonHistory, "the history of the bundle does not hold; run ritueel check history and read what it says")
	}
	st, err := personalstate.ReadFrom(view, insp)
	var se *personalstate.Error
	switch {
	case errors.Is(err, personalstate.ErrNotPersonal):
		return nil, refused(ReasonNotPersonal, "revoke of a key is built for a personal bundle only")
	case errors.As(err, &se) && !se.ReadFault:
		return nil, refused(ReasonKeyState, "the keys of the bundle cannot be judged: %s; ritueel status says more", jsonset.Escape(se.Reason))
	case err != nil:
		return nil, err
	}
	if SoftwareKey(st) {
		return nil, fmt.Errorf("%w: revoke of a software key is not built yet; its revocation files are kept as they are; nothing was written", ErrNotBuilt)
	}
	p := &revocation{st: st}
	labels := make([]string, 0, len(st.MainKeys))
	found := false
	for _, k := range st.MainKeys {
		labels = append(labels, k.Label)
		if k.Label == in.Label {
			p.key, found = k, true
		}
	}
	adopted := p.key.Role == personalstate.RoleAdopted
	switch {
	case !st.SeveralKeys() && !found:
		return nil, refused(ReasonNoBornKey, "the bundle holds no key that was born on a card, and no main key of that label")
	case !found:
		return nil, refused(ReasonNoBornKey, "the bundle holds no main key of that label; its keys are %s", strings.Join(labels, ", "))
	case !st.SeveralKeys() && !adopted:
		return nil, refused(ReasonNoBornKey, "the bundle holds no key that was born on a card")
	case p.key.Revoked:
		// the next steps are said again: a person may have lost the last words of the run that revoked it
		now, err := in.Env.now()
		if err != nil {
			return nil, err
		}
		sayNextSteps(in.Env.Out, fsys, st, p.key, now)
		return nil, refused(ReasonKeyRevoked, "key %s is revoked already", p.key.Label)
	case adopted && in.KeyDir == "":
		return nil, refused(ReasonAdoptedKey, "key %s is the main key that you brought along. Its revocations were made at its adoption and are in the key directory: give --key-dir DIR, that folder or a copy of it, in place of --material", p.key.Label)
	case !adopted && in.KeyDir != "":
		return nil, refused(ReasonRevocationFile, "key %s was born on a card, and its revocation is a file that its birth wrote: give --material FILE in place of --key-dir", p.key.Label)
	}
	if in.Reason == openpgp.Superseded && (adopted || p.key.Role == personalstate.RoleReplaced) {
		now, err := in.Env.now()
		if err != nil {
			return nil, err
		}
		if p.day, err = judgeEndDay(fsys, st, &p.key, now); err != nil {
			return nil, err
		}
	}
	var r *openpgp.KeyRevocationFile
	if adopted {
		r, err = adoptedRevocation(ctx, in, p.key, packet)
	} else {
		r, err = bornRevocation(in, p.key)
	}
	if err != nil {
		return nil, err
	}
	active := st.Published()
	if active == nil && adopted {
		active = &p.key
	}
	if active == nil || len(st.Sets) == 0 {
		return nil, refused(ReasonNoBornKey, "the bundle holds no published key")
	}
	p.before = *active
	present, err := presentSet(view, st)
	if err != nil {
		return nil, err
	}
	present.Change = MainKeyChange{Key: p.key.Fingerprint, Revocation: r, Reason: in.Reason, RevocationSHA256: p.key.Revocations[in.Reason.Text]}
	if p.set, err = NextMainSet(*present); err != nil {
		return nil, fmt.Errorf("revoke wrote nothing: %w", err)
	}
	i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Fingerprint == p.set.Published })
	if i < 0 {
		return nil, fmt.Errorf("revoke wrote nothing: the new set has no published key of the bundle")
	}
	p.after = st.MainKeys[i]
	stands, whole := folderStands(fsys, p.set)
	switch other := "trust/" + left; {
	case left != "" && other != p.set.Dir:
		return nil, standsRefusal(fsys, st, *present, other, in.Label)
	case stands && !whole:
		return nil, standsRefusal(fsys, st, *present, p.set.Dir, in.Label)
	}
	p.stands = whole
	return p, nil
}

// bornRevocation judges the file of --material, for the key k that was born on a root card.
func bornRevocation(in RevokeIn, k personalstate.MainKey) (*openpgp.KeyRevocationFile, error) {
	r, err := openpgp.ReadKeyRevocation(in.File)
	switch {
	case err != nil:
		return nil, refused(ReasonRevocationFile, "the file of --material is not a revocation file of a key as a birth writes it: one armour block with one revocation, of at most %d bytes", openpgp.MaxSignatureFileBytes)
	case r.Issuer() != k.Fingerprint:
		return nil, refused(ReasonRevocationOtherKey, "the file of --material is a revocation of another key than key %s", k.Label)
	case r.Reason() != in.Reason:
		return nil, refused(ReasonRevocationReason, "the file of --material holds another reason than --reason %s says", in.Reason.Text)
	}
	if _, err := openpgp.MergeKeyRevocation(k.Certificate, r, in.Reason); err != nil {
		return nil, refused(ReasonRevocationFile, "the revocation in the file of --material does not verify with key %s", k.Label)
	}
	if r.SHA256() != k.Revocations[in.Reason.Text] {
		return nil, refused(ReasonRevocationNotOfBirth, "the file of --material is not the %s revocation that was made at the birth of key %s: its digest is not the one in the root.json of the key", in.Reason.Text, k.Label)
	}
	return r, nil
}

// materialFlag is how a person gives the revocation of the key to the command, with the words that explain it.
func materialFlag(k personalstate.MainKey, reason openpgp.Reason) (flag, words string) {
	if k.Role == personalstate.RoleAdopted {
		return "--key-dir DIR", "with the key directory of the adoption of key " + k.Label
	}
	return "--material FILE", "with the " + reason.Text + " revocation file of key " + k.Label
}

// standsRefusal refuses a trust set that no record lists and that is not the set of this run. It says which revocation
// the folder is of only when the folder holds, byte for byte, the set that this revocation makes of the present set.
// It never asks to remove the folder: it may be the only copy of newer certificates.
func standsRefusal(fsys fsx.FS, st *personalstate.State, present MainSetIn, dir, asked string) error {
	const newest = "Check that this is the newest copy of the bundle: if another copy holds the record of this folder, use that copy. "
	name := jsonset.EscapeExact(dir)
	if k, reason, ok := revocationOfSet(fsys, st, present, dir); ok {
		then := "then this command again"
		if k.Label == asked {
			then = "a key is revoked once, so this run is then not needed"
		}
		flag, with := materialFlag(k, reason)
		return refused(ReasonSetStands, "the folder %s is listed by no record. It holds the trust set that revoke of key %s as %s writes, and no record of it. "+
			newest+"Else run ritueel revoke %s --reason %s %s, %s, first; %s",
			name, k.Label, reason.Text, k.Label, reason.Text, flag, with, then)
	}
	return refused(ReasonSetStands, "the folder %s is listed by no record, and this command cannot tell what wrote it. "+
		"It may be of a revoke of another key or reason that stopped, or of a newer state of the bundle whose record is missing. "+
		newest+"If a revoke stopped, run that one again first. Only when neither fits, move the folder out of the bundle, keep it, and run this command again", name)
}

// revocationOfSet is the main key and the reason whose revocation made the folder dir of the present set, when that is
// sure: one certificate of the folder adds the revocation of the birth or of the adoption and nothing else, and the folder
// is the whole set that this revocation makes.
func revocationOfSet(fsys fsx.FS, st *personalstate.State, present MainSetIn, dir string) (personalstate.MainKey, openpgp.Reason, bool) {
	for _, k := range st.MainKeys {
		if k.Revoked {
			continue
		}
		cert, err := fsx.ReadFile(fsys, dir+"/"+k.Fingerprint+personalset.CertificateExt)
		if err != nil {
			continue
		}
		r, err := openpgp.AddedKeyRevocation(k.Certificate, cert)
		if err != nil || r.SHA256() != k.Revocations[r.Reason().Text] {
			continue
		}
		present.Change = MainKeyChange{Key: k.Fingerprint, Revocation: r, Reason: r.Reason(), RevocationSHA256: r.SHA256()}
		set, err := NextMainSet(present)
		if err != nil || set.Dir != dir {
			continue
		}
		if _, whole := folderStands(fsys, set); whole {
			return k, r.Reason(), true
		}
	}
	return personalstate.MainKey{}, openpgp.Reason{}, false
}

// unlistedSet is the folder name of the one trust set that no record lists, when the history fails on that folder and
// on nothing else, and else "".
func unlistedSet(r *history.Report) string {
	name, unlisted := "", false
	for _, f := range r.Failing() {
		rest, ok := strings.CutPrefix(f.Path, "trust/")
		n, _, inside := strings.Cut(rest, "/")
		if !ok || (name != "" && n != name) {
			return ""
		}
		name = n
		unlisted = unlisted || !inside && f.Code == history.TrustSetUnlisted
	}
	if !unlisted {
		return ""
	}
	return name
}

// hiddenSet is the bundle without the folder name of trust/. It is for reading only.
type hiddenSet struct {
	fsx.FS
	name    string
	inTrust bool
}

func (h hiddenSet) OpenDir(name string) (fsx.FS, error) {
	switch {
	case h.inTrust && name == h.name:
		return nil, fs.ErrNotExist
	case h.inTrust:
		return h.FS.OpenDir(name)
	}
	sub, err := h.FS.OpenDir(name)
	if err != nil || name != trustDir {
		return sub, err
	}
	return hiddenSet{FS: sub, name: h.name, inTrust: true}, nil
}

func (h hiddenSet) ReadDir() ([]fs.DirEntry, error) {
	ents, err := h.FS.ReadDir()
	if !h.inTrust {
		return ents, err
	}
	return slices.DeleteFunc(ents, func(e fs.DirEntry) bool { return e.Name() == h.name }), err
}

// presentSet reads the files of the newest trust set, with the digests of the record that lists it, and the main keys
// as their root files name them. The history and the state held all of it already.
func presentSet(fsys fsx.FS, st *personalstate.State) (*MainSetIn, error) {
	last := st.Sets[len(st.Sets)-1]
	raw, err := fsx.ReadFile(fsys, historyDir+"/"+last.Folder+"/"+files.RecordFile)
	if err != nil {
		return nil, err
	}
	rec, err := files.ReadRecord(raw)
	if err != nil {
		return nil, fmt.Errorf("the record of the newest trust set cannot be read: %w", err)
	}
	active := st.Published()
	if active == nil {
		active = st.Adopted() // a bundle with the adopted key alone
	}
	if active == nil {
		return nil, errors.New("the bundle holds no main key")
	}
	in := &MainSetIn{Dir: last.Dir, Sequence: last.Sequence, Files: map[string][]byte{}, Listed: map[string]string{},
		Published: active.Fingerprint, Next: st.Facts.NextSequence(), Closed: st.Facts.ClosedSequence}
	for _, a := range rec.Artifacts {
		name, ok := strings.CutPrefix(a.Path, last.Dir+"/")
		if !ok {
			continue
		}
		if in.Files[name], err = fsx.ReadFile(fsys, a.Path); err != nil {
			return nil, err
		}
		in.Listed[name] = a.SHA256
	}
	for _, k := range st.MainKeys {
		b, err := fsx.ReadFile(fsys, "roots/"+k.Label+"/root.json")
		if err != nil {
			return nil, err
		}
		root, err := files.ReadRootJSON(b)
		if err != nil {
			return nil, fmt.Errorf("the root file of key %s cannot be read: %w", k.Label, err)
		}
		key := personalset.MainKey{Label: k.Label, Fingerprint: k.Fingerprint, Adopted: root.Adopted, First: root.NoEarlierKey, ForSoftware: root.ForSoftware, VouchedBy: root.VouchedBy}
		if root.Vouches != nil {
			key.VouchSHA256 = root.Vouches.OpenPGPSHA256
		}
		in.Keys = append(in.Keys, key)
	}
	return in, nil
}

// folderStands says whether the folder of the set stands, and whether it is whole: the files of the set and nothing
// else, as a run that stopped before its record leaves it.
func folderStands(fsys fsx.FS, set *MainSet) (stands, whole bool) {
	if _, err := fsx.ReadDir(fsys, set.Dir); errors.Is(err, fs.ErrNotExist) {
		return false, false
	}
	want := map[string][]byte{}
	for _, f := range set.Files {
		want[f.Path] = f.Data
	}
	found := 0
	for _, dir := range []string{set.Dir, set.Dir + "/" + personalset.VouchesDir} {
		ents, err := fsx.ReadDir(fsys, dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return true, false
		}
		for _, e := range ents {
			path := dir + "/" + e.Name()
			switch {
			case dir == set.Dir && e.Name() == personalset.VouchesDir && e.IsDir():
			case !e.Type().IsRegular() || want[path] == nil:
				return true, false
			default:
				if b, err := fsx.ReadFile(fsys, path); err != nil || !bytes.Equal(b, want[path]) {
					return true, false
				}
				found++
			}
		}
	}
	return true, found == len(set.Files)
}

func sameSetFile(a, b MainSetFile) bool { return a.Path == b.Path && a.SHA256 == b.SHA256 }

// writeRevokedSet writes the set with its vouch files, if it has any, whole or not at all.
func writeRevokedSet(w *fsx.Writer, set *MainSet) error {
	var top, vouches []fsx.NewFile
	for _, f := range set.Files {
		name := strings.TrimPrefix(f.Path, set.Dir+"/")
		if v, ok := strings.CutPrefix(name, personalset.VouchesDir+"/"); ok {
			vouches = append(vouches, fsx.NewFile{Name: v, Data: f.Data, Perm: fileMode})
		} else {
			top = append(top, fsx.NewFile{Name: name, Data: f.Data, Perm: fileMode})
		}
	}
	if len(vouches) == 0 { // the set of the adopted key alone is its two files and no folder
		return w.WriteSet(set.Dir, top)
	}
	return w.WriteSetWithFolder(set.Dir, top, personalset.VouchesDir, vouches)
}

// record is the record of the command, held to the reader of records before anything is written.
func (p *revocation) record(name string, reason openpgp.Reason, transcript []byte, by, now, confirmed string) (*files.Record, []byte, error) {
	rec := &files.Record{
		Version: files.RecordVersion(by), Ceremony: name, Command: files.CommandRevoke, Outcome: files.OutcomeCompleted,
		PrevRecordSHA256: p.st.Last, StartedAt: now, FinishedAt: confirmed, RanOn: RanOnWorkstation,
		Confirmation:     &files.Confirmation{By: by, At: confirmed},
		TranscriptSHA256: files.Digest(transcript),
		TrustSequence:    p.st.Facts.NextSequence(),
		Applied:          []any{map[string]any{"change": files.ChangeRevokeMainKey, "object": "openpgp/" + p.key.Label}},
		Root:             &files.PlanRoot{Label: p.after.Label, Store: files.StorePIV, OpenPGP: p.after.Fingerprint, Test: p.st.Test},
		Revokes: &files.RevokedKey{Label: p.key.Label, Fingerprint: p.key.Fingerprint, Reason: reason.Text,
			RevocationSHA256: p.key.Revocations[reason.Text], BaseSet: p.st.SetDir, TrustSet: p.set.Dir},
	}
	if p.after.Role == personalstate.RoleAdopted {
		rec.Root.Store, rec.Root.Copyable = files.StoreSoftware, true
	}
	for _, f := range p.set.Files {
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: f.Path, SHA256: f.SHA256})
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

// describe says what the command would do, before the confirmation.
func (p *revocation) describe(out *Console, reason openpgp.Reason, now time.Time) {
	k := p.key
	out.Err("revoke key %s, fingerprint %s, as %s", k.Label, k.Fingerprint, reason.Text)
	if p.st.Test {
		out.Err("this is a TEST key (TEST ONLY)")
	}
	if k.Role == personalstate.RoleAdopted {
		p.describeAdopted(out, reason, now)
		return
	}
	switch left := p.st.LiveStandby(); {
	case k.Role == personalstate.RoleReplaced:
		p.describeReplaced(out, now)
	case left != nil && left.Label != k.Label && p.after.Fingerprint == p.before.Fingerprint && !p.after.Revoked:
		// a standby that a new pair left behind the key that it replaced
		out.Err("the published key stays key %s, and key %s stays its standby; key %s stands behind key %s, whose place key %s took, and never becomes the published key",
			p.before.Label, left.Label, k.Label, k.VouchedBy, p.before.Label)
	case p.after.Revoked || p.after.Fingerprint == k.Fingerprint:
		// there is no standby behind the key that is revoked, or the key that the set falls back to is revoked
		out.Err("no standby can take over: no key that was born on a card will be published, and nothing can be bound under any")
	case p.after.Fingerprint != p.before.Fingerprint:
		out.Err("key %s, fingerprint %s, becomes the published key", p.after.Label, p.after.Fingerprint)
	default:
		out.Err("the published key stays key %s; key %s is a standby, and no standby will be left behind key %s", p.before.Label, k.Label, p.before.Label)
	}
	out.Err("what stops being valid, for programs that read the revocation:")
	out.Err("  the certificate of key %s, and what key %s certified", k.Label, k.Label)
	if reason == openpgp.Compromised {
		out.Err("  every signature that key %s and its subkeys made, older ones too", k.Label)
	}
	for _, s := range k.Subkeys {
		if !s.Revoked {
			out.Err("  subkey %s (%s)", s.Fingerprint, strings.Join(s.Capabilities, ", "))
		}
	}
	for _, d := range k.Delegations {
		out.Err("  the binding of %s under key %s", jsonset.Escape(d), k.Label)
	}
	out.Err("this command publishes nothing: it writes the bundle only")
	if reason == openpgp.Superseded {
		for _, w := range SupersededWarning {
			out.Err("%s", w)
		}
	}
}

// finish checks the history after the record, and says the last words.
func (p *revocation) finish(ctx context.Context, in RevokeIn, done *RevokeDone) error {
	out := in.Env.Out
	rep, err := history.Check(ctx, in.Writer.FS)
	if err != nil {
		return fmt.Errorf("the record is written, and the history could not be checked after it: %w", err)
	}
	if !rep.Clean() || len(rep.Ends) != 1 || rep.Ends[0] != done.RecordSHA256 {
		return errors.New("the record is written, and the check of the history refuses the bundle or does not end at it: run ritueel check history and read what it says")
	}
	st, err := personalstate.Read(ctx, in.Writer.FS)
	if err != nil {
		return fmt.Errorf("the record is written, and the keys could not be read after it: %w", err)
	}
	now, err := in.Env.now()
	if err != nil {
		return err
	}
	out.Err("the record is %s, digest %s", done.RecordPath, done.RecordSHA256)
	out.Err("key %s is revoked (%s)", p.key.Label, in.Reason.Text)
	i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Fingerprint == p.key.Fingerprint })
	if i < 0 {
		return errors.New("the record is written, and the keys after it do not hold the revoked key: run ritueel status")
	}
	sayNextSteps(out, in.Writer.FS, st, st.MainKeys[i], now)
	out.Out("%s", rep.EndLine())
	return nil
}

// entryStands reports whether a wanted root file still has a key with the label. When the files cannot be read, or
// none of them lists a key, it reports true: the step is then said.
func entryStands(fsys fsx.FS, label string) bool {
	roots, err := wanted.ListRoots(fsys)
	if err != nil {
		return true
	}
	var keys []wanted.Key
	for _, r := range roots {
		keys = append(keys, r.Keys()...)
	}
	return len(keys) == 0 || slices.ContainsFunc(keys, func(k wanted.Key) bool { return k.Label == label })
}

// unboundOnOldCards are the wanted delegations that no ceremony bound and that name an old card, as delegations/NAME.
// A wanted file that cannot be read is left to apply, which says what is wrong with it.
func unboundOnOldCards(fsys fsx.FS, st *personalstate.State) []string {
	settings, err := wanted.LoadSettings(fsys)
	if err != nil {
		return nil
	}
	delegations, err := wanted.ListDelegations(fsys, settings)
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range delegations {
		object := leftOutDelegationPrefix + d.Name
		if d.Type != wanted.TypeOpenPGPSubkey || slices.ContainsFunc(st.MainKeys, func(k personalstate.MainKey) bool { return slices.Contains(k.Delegations, object) }) {
			continue
		}
		card, err := wanted.LoadCard(fsys, d.Card)
		if err == nil && st.OldCard(card.SerialKey()) {
			out = append(out, object)
		}
	}
	return out
}

// sayNextSteps says what the person does after the revocation of the key k, whichever main key it is.
func sayNextSteps(out *Console, fsys fsx.FS, st *personalstate.State, k personalstate.MainKey, now time.Time) {
	if k.Role == personalstate.RoleAdopted {
		nextStepsAdopted(out, st, k, now)
		return
	}
	nextSteps(out, fsys, st, k, now)
}

// sayPublishStep begins the next steps after the end of the key k with the one that sends it, and returns the number of the step after
// it. A test key is never sent, so it has no such step.
func sayPublishStep(out *Console, st *personalstate.State, k personalstate.MainKey) int {
	out.Err("next steps, in this order:")
	if st.Test {
		out.Err("this is a TEST key (TEST ONLY): publish nothing")
		return 1
	}
	out.Err("1. run ritueel keys publish: it asks first, and then sends the ended public key of key %s to the servers of your list", k.Label)
	return 2
}

// nextSteps says what the person does after the revocation of the born key k, in order. It is said after the record, and
// again by a run for a key that is revoked already.
func nextSteps(out *Console, fsys fsx.FS, st *personalstate.State, k personalstate.MainKey, now time.Time) {
	due, published := st.DueUnderPublished(now), st.Published()
	// the published key whose place a new pair took was never taken over by a standby
	replaces := st.PublishedReplaces()
	replaced := k.Role == personalstate.RoleFormer && replaces != nil && replaces.Label == k.Label
	step := sayPublishStep(out, st, k)
	if !st.Test {
		out.Err("  by hand these are the files, from %s:", st.SetDir)
		out.Err("  %s%s (key %s, with its revocation)", k.Fingerprint, personalset.ArmouredExt, k.Label)
		if due != nil {
			out.Err("  %s%s (key %s, the published key)", published.Fingerprint, personalset.ArmouredExt, published.Label)
		}
	}
	out.Err("%d. run ritueel status, which shows what is due", step)
	if due == nil {
		out.Err("no key that was born on a card is published now: nothing can be bound under any of them")
		out.Err("no new standby can be made: the published key would have to certify it")
		sayWhatIsLeft(out, st, now)
	} else {
		out.Err("the published key is key %s, fingerprint %s", published.Label, published.Fingerprint)
		if len(due.Capabilities) > 0 || due.Encryption || len(due.Delegations) > 0 {
			takenOver := k.Role == personalstate.RoleFormer && !replaced
			if takenOver {
				out.Err("%d. make the daily keys, the delegations and the encryption key under key %s, again where key %s had them", step+1, published.Label, k.Label)
			} else {
				out.Err("%d. make what is due under key %s", step+1, published.Label)
			}
			sayDue(out, due)
			if takenOver {
				// once the entry is out of the root file, that edit was made
				if entryStands(fsys, k.Label) {
					with := "replaces: " + wanted.ReplacesNone
					if replaces != nil {
						with = "replaces: " + replaces.Label + " and the same overlap_until"
					}
					out.Err("  in the root file: take the entry of key %s out of keys, give key %s role: published with %s, "+
						"keep its card and user_ids; with encryption: true, raise encryption_generation in the same edit", k.Label, published.Label, with)
				}
				out.Err("  add a card file for a new day-to-day card and delegations with new names, then run ritueel apply until it says nothing to apply")
			}
		}
		if k.Role == personalstate.RoleFormer {
			for _, d := range unboundOnOldCards(fsys, st) {
				out.Err("  take out %s: it was never bound and names an old card, so apply refuses it", jsonset.EscapeExact(d))
			}
		}
		if due.Standby {
			out.Err("due: a new standby key behind key %s", due.Label)
		}
		if replaced {
			sayAfterReplaced(out, st, k)
		}
	}
	// a standby that never took over has no day-to-day cards
	if k.Role != personalstate.RoleStandby || k.TookOver {
		out.Err("the day-to-day cards of key %s are old now: ritueel writes them no more; keep them to read old mail", k.Label)
	}
	out.Err("delete the working copy of the revocation file that you gave; keep the stored copies of the revocation files")
}
