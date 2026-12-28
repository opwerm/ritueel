package ceremony

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
)

// This file is the folder outside the bundle that takes the revocation files of a birth: what it must be, the test
// write, the files themselves and what of them stands after a stop.

// outsideFile is the room that the test write takes for each file: a block of its own.
const outsideFile = 4096

// outsideFolder is the folder for the files of a birth that never go into the bundle. A caller sets name and files,
// then opens it.
type outsideFolder struct {
	// name matches a file of an earlier birth, and a folder that holds one is refused.
	name *regexp.Regexp
	// files is the number of files that the run writes.
	files int
	// kept is the name of one further file that the run writes and that an earlier run may have left, or "".
	kept string
	// keptWords refuse a folder that holds kept, when the words of a birth that writes it do not fit.
	keptWords string
	// writer and path are the folder, as it was judged.
	writer *fsx.Writer
	path   string
	// noun names the folder in a refusal, and nothing and nothingBundle end one. Empty fields are the words of a birth.
	noun, nothing, nothingBundle string
}

// texts are the name of the folder and the two ends of a refusal.
func (o *outsideFolder) texts() (noun, nothing, nothingBundle string) {
	noun, nothing, nothingBundle = "revocation folder", mainRunNothing, mainRunNothingBundle
	if o.noun != "" {
		noun, nothing, nothingBundle = o.noun, o.nothing, o.nothingBundle
	}
	return noun, nothing, nothingBundle
}

// The calls on the folder that a test replaces.
var (
	openRevocations = fsx.Open
	removeProbe     = os.Remove
)

// open judges the folder, which lies outside the bundle of bundleDir, and opens it, so that the files go to the folder
// that was judged. Nothing stays written.
func (o *outsideFolder) open(dir, bundleDir string) error {
	refuse := func(reason, why string) error {
		return &BackendError{Reasons: []string{reason}, Msg: why + "; " + mainRunNothing}
	}
	if dir == "" {
		return &UsageError{Msg: "apply needs --revocation-dir DIR, the folder for the revocation files, which must exist outside the bundle"}
	}
	path, err := keydir.CheckStat(os.Stat, dir, bundleDir)
	if err != nil {
		var r *keydir.Refusal
		why := "the revocation folder cannot be checked"
		if errors.As(err, &r) {
			why = strings.ReplaceAll(r.Reason, "the key directory", "the revocation folder")
		}
		return refuse(ReasonRevocationDir, why)
	}
	return o.use(path)
}

// use opens the folder path, which was judged to lie where it may.
func (o *outsideFolder) use(path string) error {
	noun, nothing, _ := o.texts()
	refuse := func(reason, why string) error {
		return &BackendError{Reasons: []string{reason}, Msg: why + "; " + nothing}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o200 == 0 {
		return refuse(ReasonRevocationDir, "the "+noun+" cannot be written")
	}
	w, err := openRevocations(path)
	if err != nil {
		return refuse(ReasonRevocationDir, "the "+noun+" cannot be opened")
	}
	o.writer, o.path = w, path
	ents, err := w.FS.ReadDir()
	if err != nil {
		return refuse(ReasonRevocationDir, "the "+noun+" cannot be listed")
	}
	// The names of this birth hold fingerprints that no one knows yet, so any revocation file is refused.
	if o.name != nil && slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return o.name.MatchString(e.Name()) }) {
		return refuse(ReasonRevocationExists, "the revocation folder holds a revocation file already: give an empty folder; a revocation file is never written over")
	}
	if o.kept != "" && slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return strings.EqualFold(e.Name(), o.kept) }) {
		why := o.keptWords
		if why == "" {
			why = "the revocation folder holds " + o.kept + " already, of an earlier run: give an empty folder; that file is never written over"
		}
		return refuse(ReasonRevocationExists, why)
	}
	return o.probe()
}

// close closes the folder. It is safe on one that was not opened.
func (o *outsideFolder) close() {
	if o.writer != nil {
		_ = o.writer.Close()
	}
}

// probe writes a file of more than the size of the files of the run into the folder, as they are written, reads it
// back and removes it. A folder that does not take it is refused before a key exists: the revocations exist only in
// memory when they are written.
func (o *outsideFolder) probe() error {
	noun, _, nothing := o.texts()
	refuse := func(why string) error {
		return &BackendError{Reasons: []string{ReasonRevocationDir}, Msg: why + "; " + nothing}
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return ownErr(err, "no random name for the test of the %s; %s", noun, nothing)
	}
	name := "ritueel-write-probe-" + hex.EncodeToString(random)
	size := o.files * outsideFile
	data := bytes.Repeat([]byte{'p'}, size)
	// one that stands already is never removed: it may hold a revocation of an earlier birth
	before, listed := o.temporaries()
	if !listed {
		return refuse("the " + noun + " cannot be listed")
	}
	// a writer of its own over the judged folder: a writer stops at its first failure
	w := &fsx.Writer{FS: o.writer.FS}
	err := w.WriteFile(name, data, revocationMode)
	if err == nil {
		var back []byte
		if back, err = fsx.ReadFile(o.writer.FS, name); err == nil && !bytes.Equal(back, data) {
			err = errors.New("the file does not read back")
		}
		if rerr := removeProbe(filepath.Join(o.path, name)); rerr != nil {
			return refuse("the test file " + name + " cannot be removed from the " + noun + ": remove it yourself, and give a folder that lets a file be removed")
		}
	}
	if err != nil {
		why := fmt.Sprintf("the %s did not take a test file of %d bytes: it may be full, read-only, of another user, or on a file system that cannot hold a file safely; "+
			"give a folder on a disk of your own, with free space", noun, size)
		// the writer leaves its temporary file, which is of the test and holds nothing
		var left []string
		now, _ := o.temporaries()
		for _, n := range now {
			if !slices.Contains(before, n) && removeProbe(filepath.Join(o.path, n)) != nil {
				left = append(left, n)
			}
		}
		if len(left) > 0 {
			why += "; the test left these files there, which cannot be removed and hold nothing secret: " + jsonset.EscapeExact(strings.Join(left, " "))
		}
		return refuse(why)
	}
	return nil
}

// temporaries are the names of the temporary files in the folder, and false when it cannot be listed.
func (o *outsideFolder) temporaries() (names []string, listed bool) {
	ents, err := o.writer.FS.ReadDir()
	if err != nil {
		return nil, false
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), fsx.TempPrefix) {
			names = append(names, e.Name())
		}
	}
	return names, true
}

// write writes each file, which never replaces a file, and reads it back. The writer flushes the file and the folder.
// A cancelled run still writes them, and after one that fails the others are still written: each is all that stays of
// its revocation.
func (o *outsideFolder) write(list []MainKeyFile) error {
	var first error
	for _, f := range list {
		// a writer of its own over the judged folder: a writer stops at its first failure
		w := &fsx.Writer{FS: o.writer.FS}
		err := w.WriteFile(f.Path, f.Data, revocationMode)
		switch {
		case errors.Is(err, fs.ErrExist):
			err = ownErr(err, "a file of the name %s stands in the revocation folder already, and it was not changed", f.Path)
		case err != nil:
			err = ownErr(err, "the revocation file %s was not written", f.Path)
		default:
			if back, rerr := fsx.ReadFile(o.writer.FS, f.Path); rerr != nil || !bytes.Equal(back, f.Data) {
				err = ownErr(rerr, "the revocation file %s does not read back", f.Path)
			}
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// words says which files of the list, which the run was to write, stand in the folder. recorded is true when the
// ceremony has its record.
func (o *outsideFolder) words(list []MainKeyFile, recorded bool) string {
	if len(list) == 0 {
		return ""
	}
	var stand, lost []string
	for _, f := range list {
		if back, err := fsx.ReadFile(o.writer.FS, f.Path); err == nil && bytes.Equal(back, f.Data) {
			stand = append(stand, f.Path)
		} else {
			lost = append(lost, f.Path)
		}
	}
	what := "these revocation files stand in the revocation folder and are of a birth that did not finish: "
	if recorded {
		what = "these revocation files stand in the revocation folder: "
	}
	words := what + strings.Join(stand, " ")
	if len(stand) == 0 {
		words = "no revocation file of this run stands in the revocation folder"
	}
	if len(lost) > 0 {
		words += "; these revocation files do not stand whole under their names, so this birth cannot be finished: " + strings.Join(lost, " ") +
			"; keep every file that is in the folder"
	}
	// A write that failed leaves its temporary file, which holds a revocation.
	if left, _ := o.temporaries(); len(left) > 0 {
		words += "; a write that failed, of this run or an earlier one, left these files in the revocation folder, and each may hold a revocation: " +
			jsonset.EscapeExact(strings.Join(left, " "))
	}
	return words
}
