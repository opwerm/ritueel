package ceremony

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
)

// What close does with a stopped birth of main keys. The run leaves the attempt and two journals; which act was under
// way is not on disk. So every key of the plan without a line of the journal of births may exist, and every signature
// after the last line may have been made. The run writes the files of the bundle one by one, so a stop can leave a part
// of them: the closing record lists each file that stands. A file that no run of the plan could have written is a
// refusal with nothing listed.

// birthLeft is what a stopped birth left in the bundle.
type birthLeft struct {
	// files are the files under roots/ and in the trust set, in path order.
	files []files.FileRef
	// set is the folder of the trust set that holds them, without trust/, "" when none does.
	set string
	// dirs are the folders that the run writes in.
	dirs []string
}

func (l *birthLeft) same(o *birthLeft) bool { return l.set == o.set && slices.Equal(l.files, o.files) }

var errBirthFolder = errors.New("a folder of a birth holds something that no run writes")

// filesBelow are the finished files below dir, by their paths, at most depth folders down. A temporary name is skipped,
// as every reader of the bundle skips it, and a folder that does not exist has no file.
func filesBelow(fsys fsx.FS, dir string, depth int) ([]string, error) {
	ents, err := fsx.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the folder %s cannot be listed, and nothing was written: %w", jsonset.EscapeExact(dir), err)
	}
	var out []string
	for _, e := range ents {
		path := dir + "/" + e.Name()
		switch {
		case fsx.HasTempPrefix(e.Name()):
		case fsx.CheckName(e.Name()) != nil:
			return nil, errBirthFolder
		case e.IsDir() && depth > 0:
			inner, err := filesBelow(fsys, path, depth-1)
			if err != nil {
				return nil, err
			}
			out = append(out, inner...)
		case !e.Type().IsRegular():
			return nil, errBirthFolder
		default:
			out = append(out, path)
		}
	}
	return out, nil
}

// birthFiles says which files the run of a planned birth writes: RootFile a path under roots/, SetFile a name below
// the folder of its trust set.
type birthFiles interface {
	RootFile(path string) bool
	SetFile(name string) bool
}

// standingBirth is [standingFiles] for the plan of a birth of main keys, or of a root in the cloud key service.
func standingBirth(fsys fsx.FS, st *history.State, plan *files.Plan) (*birthLeft, error) {
	if b := plan.CloudBirth; b != nil {
		left, err := standingFiles(fsys, st, b, []string{b.Label}, plan.TrustSequence)
		if err != nil {
			return nil, err
		}
		return left, refuseOutsideFiles(fsys, left.files)
	}
	return standingFiles(fsys, st, plan.MainKeyBirth, keyLabels(plan.MainKeyBirth), plan.TrustSequence)
}

// standingFiles looks for the files that the stopped run of a birth left: under roots/ those that the plan names for
// the labels, and the files of the one unlisted trust set of the number of the plan, sequence. An unlisted folder that
// holds no finished file is not a set: no record can list it.
func standingFiles(fsys fsx.FS, st *history.State, b birthFiles, labels []string, sequence *int64) (*birthLeft, error) {
	what, whose := "birth", "a birth"
	if _, adds := b.(*files.CompanyAddPlan); adds {
		what, whose = "adding of a root key", "that adding"
	}
	odd := func(format string, args ...any) error {
		return refused(ReasonSetStands, "the stopped "+what+" left a state that close will not list: "+format+"; nothing was written; ritueel check history says what stands", args...)
	}
	out := &birthLeft{}
	var paths []string
	for _, l := range labels {
		dir := "roots/" + l
		found, err := filesBelow(fsys, dir, 1)
		if errors.Is(err, errBirthFolder) {
			return nil, odd("%s/ holds something that no run writes", jsonset.EscapeExact(dir))
		}
		if err != nil {
			return nil, err
		}
		for _, p := range found {
			if !b.RootFile(p) {
				return nil, odd("%s is not a file that the plan writes", jsonset.EscapeExact(p))
			}
		}
		paths = append(paths, found...)
		out.dirs = append(out.dirs, dir, dir+"/attestation")
	}
	if sequence == nil {
		return nil, odd("the plan of the ceremony names no trust set")
	}
	for _, u := range st.Unlisted {
		dir := trustDir + "/" + u.Name
		shown := jsonset.EscapeExact(dir)
		found, err := filesBelow(fsys, dir, 1)
		switch {
		case errors.Is(err, errBirthFolder):
			return nil, odd("%s/ holds something that no run writes", shown)
		case err != nil:
			return nil, err
		}
		if u.Number == *sequence {
			out.dirs = append(out.dirs, dir, dir+"/vouches")
		}
		switch {
		case len(found) == 0:
			continue
		case u.Number != *sequence:
			return nil, odd("%s has another number than the one that the plan names, %d", shown, *sequence)
		case out.set != "":
			return nil, odd("two folders have the number %d that the plan names, and a run writes one", *sequence)
		}
		for _, p := range found {
			if !b.SetFile(strings.TrimPrefix(p, dir+"/")) {
				return nil, odd("%s is not a file of a trust set of "+whose, jsonset.EscapeExact(p))
			}
		}
		out.set = u.Name
		paths = append(paths, found...)
	}
	slices.Sort(paths)
	for _, p := range paths {
		data, err := fsx.ReadFile(fsys, p)
		if err != nil {
			return nil, fmt.Errorf("the file %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(p), err)
		}
		out.files = append(out.files, files.FileRef{Path: p, SHA256: files.Digest(data)})
	}
	return out, nil
}

// signerNames are the fingerprints of the keys of the plan that the journal of signatures shows, by label.
func (f *closeFacts) signerNames() map[string]string {
	var planned []struct {
		N   int64  `json:"n"`
		Key string `json:"key"`
	}
	raw, err := json.Marshal(f.plan.Signatures)
	if err != nil || json.Unmarshal(raw, &planned) != nil {
		return nil
	}
	out := map[string]string{}
	for _, l := range f.signs {
		line, err := files.ReadSignatureLine(l)
		if err != nil {
			continue
		}
		for _, p := range planned {
			// a company's label signs with two keys: the OpenPGP fingerprint, of 40 digits, is the one that names files
			if p.N == line.N && (f.company == nil || len(line.Key) == 40) {
				out[p.Key] = line.Key
			}
		}
	}
	return out
}

// birthLines are the lines of close for a stopped birth: the keys that exist or may exist, the signatures, the files
// that were left and the revocation files.
func (f *closeFacts) birthLines() []string {
	b, esc := f.plan.MainKeyBirth, jsonset.EscapeExact
	var lines []string
	switch c := b.Certifier; {
	case c == nil && b.Adopted == nil: // the reader of the plan takes it only with no_earlier_key
		lines = append(lines, fmt.Sprintf("the attempt is of the birth of your first main keys, %s to publish and %s as its standby",
			esc(b.Keys[0].Label), esc(b.Keys[1].Label)))
	case b.NewPair():
		lines = append(lines, fmt.Sprintf("the attempt is of the birth of two new main keys, %s to publish and %s as its standby, which the published key %s was to certify",
			esc(b.Keys[0].Label), esc(b.Keys[1].Label), esc(c.Label)))
	case c != nil:
		by := "the published key " + esc(c.Label) + " was"
		if a := b.Adopted; a != nil {
			by = "the published key " + esc(c.Label) + " and the key " + esc(a.Label) + " were"
		}
		lines = append(lines, fmt.Sprintf("the attempt is of the birth of a new standby main key %s, which %s to certify", esc(b.Keys[0].Label), by))
	default:
		lines = append(lines, fmt.Sprintf("the attempt is of the birth of the new main keys %s and %s, which the key %s was to certify",
			esc(b.Keys[0].Label), esc(b.Keys[1].Label), esc(b.Adopted.Label)))
	}
	born, gone := map[string]string{}, map[string]string{}
	for _, l := range f.births {
		switch line, err := files.ReadBirthLine(l); {
		case err != nil:
		case line.Purpose == files.PurposeHalfBornDeleted:
			gone[line.Place] = line.PublicKeySHA256
		default:
			born[line.Label] = line.PublicKeySHA256
		}
	}
	for _, k := range b.Keys {
		at := fmt.Sprintf("on the card %s, serial %s, slot %s", esc(k.Card), esc(k.Serial), esc(k.Slot))
		if h := k.HalfBorn; h != nil {
			if digest := gone[k.Serial+"/"+k.Slot]; digest != "" {
				lines = append(lines, fmt.Sprintf("the key %s of the earlier stopped birth is gone from the card %s, serial %s, slot %s: public key SHA-256 %s",
					esc(h.Label), esc(k.Card), esc(k.Serial), esc(k.Slot), digest))
			} else {
				lines = append(lines, fmt.Sprintf("the key %s of the earlier stopped birth may still be %s: the journal has no line for its delete", esc(h.Label), at))
			}
		}
		if digest := born[k.Label]; digest != "" {
			lines = append(lines, fmt.Sprintf("the key %s was made %s, and may still be there: public key SHA-256 %s", esc(k.Label), at, digest))
		} else {
			lines = append(lines, fmt.Sprintf("the key %s may exist %s: public key not read; the slot may also hold only the certificate that marks it, with no key", esc(k.Label), at))
		}
	}
	lines = append(lines, fmt.Sprintf("the journal of signatures lists %d of the %d signatures of the plan", len(f.signs), len(f.plan.Signatures)))
	for _, l := range f.signs {
		lines = append(lines, "  "+string(l))
	}
	if len(f.signs) < len(f.plan.Signatures) {
		lines = append(lines, "each signature of the plan after the last line may have been made too")
	}
	if f.birthsCut || f.signsCut {
		lines = append(lines, "the last line of a journal was cut and is not counted")
	}
	lines = append(lines, "which act was under way when the run stopped is not on disk: nothing here says that a key or a signature does not exist")
	if len(f.left.files) == 0 {
		lines = append(lines, "no finished file of the stopped run stands under roots/ or trust/, so the closing record lists none")
	} else {
		lines = append(lines, "the closing record lists the files that the stopped run left; they stay in the bundle, they are not trust, and their certificates are not to be imported or published:")
		for _, a := range f.left.files {
			lines = append(lines, fmt.Sprintf("  %s, digest %s", esc(a.Path), a.SHA256))
		}
	}
	lines = append(lines, "nothing of this attempt is published",
		"this birth cannot be finished: what it did not write is lost",
		"any of the revocation files of these keys may or may not stand in the folder that the run was given with --revocation-dir; it is outside the bundle, and this command did not look there",
		"that folder may also hold a temporary file, whose name starts with "+fsx.TempPrefix+", and it can hold a revocation too",
		"the revocation files can have these names:")
	names := f.signerNames()
	for _, k := range b.Keys {
		fp := names[k.Label]
		if fp == "" {
			fp = "<fingerprint of " + esc(k.Label) + ", not known>"
		} else {
			fp = esc(fp)
		}
		for _, r := range b.Reasons {
			lines = append(lines, "  "+fp+"."+esc(r)+".asc")
		}
	}
	return append(lines, "keep them while the keys are on their cards; after those keys are deleted the files are useless and may be thrown away")
}

// newKeys are the words for the labels that the next birth of the number of keys needs.
func newKeys(keys int) string {
	if keys == 1 {
		return "the new standby a new label"
	}
	return "both new keys new labels"
}

// birthWayOn says what the next apply does after the close of a birth. filesStand is true when files of the stopped
// run stand under roots/.
func birthWayOn(filesStand bool, keys int) []string {
	labels := "the labels in the root file can stay as they are"
	if filesStand {
		labels = "the files under roots/ stay and nothing there is replaced: give " + newKeys(keys) + " in the root file"
	}
	deletes := "the keys of this one that are still on the two cards"
	if keys == 1 {
		deletes = "the key of this one, if it is still on its card"
	}
	return []string{
		"the plan of this ceremony is never run again, and ritueel apply refuses it",
		"the next ritueel apply plans a new birth, which first deletes " + deletes + ", after you confirm it",
		labels,
		"give the next birth an empty folder for the revocation files, and keep those of this one apart",
		"do not delete anything by hand, on a card or in a folder",
	}
}
