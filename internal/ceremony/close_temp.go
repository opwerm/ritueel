package ceremony

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
)

// What close says of the files that stand under a temporary name (record 0006, rules 32, 45 and 46). A write that was cut leaves a file or a folder under a
// temporary name, which says nothing about what it holds, and every reader of the bundle skips it. The closing record does not list it (a temporary name is never a
// part of a bundle), but the person who reads the bundle later can find out what stood there from the digests that close prints, and the transcript of the close
// keeps them. Close claims nothing about who wrote what stands there.
const (
	// maxTempLines is the most lines of files that close prints for what stands under a temporary name; the rest is counted.
	maxTempLines = 24
	// maxTempFileBytes is the most bytes of one file that close reads to give its digest; a larger file is named and not read.
	maxTempFileBytes = 1 << 20
	// maxTempTotalBytes is the most bytes that close reads in all, for the digests of all the files under temporary names: this runs before the confirmation, and a
	// folder of large files must not make it read without end. A file that is left over when the budget is spent is named and not read.
	maxTempTotalBytes = 4 << 20
	// maxTempNameShown is the most characters of the escape of one name that a line shows; a longer name is cut, and the cut says the digest of the whole escape, so
	// that two names never print as one line.
	maxTempNameShown = 200
)

// tempLook is what the look at the temporary names of the bundle found: the lines to print, how many files were left out of them, and whether a temporary name
// stands directly in trust/ (trust) and whether trust/ could not be looked at (trustUnknown).
type tempLook struct {
	lines        []string
	more         int
	read         int64 // the bytes read so far, against maxTempTotalBytes
	trust        bool
	trustUnknown bool
}

// shownName is a name from a folder shown by the rule for such names (record 0006, rule 46), cut when it is long.
func shownName(name string) string {
	e := jsonset.EscapeExact(name)
	if len(e) <= maxTempNameShown {
		return e
	}
	sum := sha256.Sum256([]byte(e))
	return e[:maxTempNameShown] + "...(cut; the escape of the whole name has the digest " + hex.EncodeToString(sum[:8]) + ")"
}

// readableName says that a name from a folder passes the rule for names (record 0006, rule 38), the temporary prefix aside: a temporary name is a name that a
// reader may only read, so the rest of the name is what is judged. A name that does not pass is shown escaped and its file is not read.
func readableName(name string) bool {
	if fsx.HasTempPrefix(name) {
		name = "a" + name[len(fsx.TempPrefix):]
	}
	return fsx.CheckName(name) == nil
}

// lookAtTemporaryNames lists what stands under a temporary name directly in trust/, directly in the folder of the ceremony that is closed and directly in
// the folders of more: for a folder, each
// file directly in it; for a file, the file itself. Each plain file gets its path and its SHA-256. A link is not followed ("a link, not read"), a folder inside is not
// walked ("a folder, not looked into"), a file larger than [maxTempFileBytes] is not read, and at most [maxTempLines] lines are made; the rest is counted in more.
// Nothing is written. A folder that does not exist has none. A trust/ that cannot be listed is trustUnknown, and a folder of the ceremony that cannot be listed gives
// no line.
func lookAtTemporaryNames(fsys fsx.FS, ceremony string, more ...string) tempLook {
	var out tempLook
	for _, dir := range append([]string{trustDir, historyDir + "/" + ceremony}, more...) {
		ents, err := fsx.ReadDir(fsys, dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			if dir == trustDir {
				out.trustUnknown = true
			}
			continue
		}
		names := make([]string, 0, len(ents))
		kinds := map[string]fs.FileMode{}
		for _, e := range ents {
			if fsx.HasTempPrefix(e.Name()) {
				names = append(names, e.Name())
				kinds[e.Name()] = e.Type()
			}
		}
		sort.Strings(names)
		for _, n := range names {
			if dir == trustDir {
				out.trust = true
			}
			out.entry(fsys, dir, n, kinds[n])
		}
	}
	return out
}

// entry looks at one name under a temporary name that stands in dir.
func (t *tempLook) entry(fsys fsx.FS, dir, name string, kind fs.FileMode) {
	// once the lines are full nothing more is opened or listed: the rest is counted, so that a folder of very many temporary names costs no read
	if len(t.lines) >= maxTempLines {
		t.more++
		return
	}
	path := dir + "/" + name
	shown := shownName(dir) + "/" + shownName(name)
	switch {
	case kind&fs.ModeSymlink != 0:
		t.add(shown + " a link, not read")
	case kind.IsDir() && !readableName(name):
		t.add(shown + " a folder whose name the rule for names refuses, not looked into")
	case kind.IsDir():
		kids, err := fsx.ReadDir(fsys, path)
		if err != nil {
			t.add(shown + " a folder that could not be listed")
			return
		}
		if len(kids) == 0 {
			t.add(shown + " a folder with nothing in it")
			return
		}
		sort.Slice(kids, func(i, j int) bool { return kids[i].Name() < kids[j].Name() })
		for _, k := range kids {
			t.file(fsys, path+"/"+k.Name(), k.Name(), shown+"/"+shownName(k.Name()), k.Type())
		}
	default:
		t.file(fsys, path, name, shown, kind)
	}
}

// file adds the line of one file: its digest, or why it has none.
func (t *tempLook) file(fsys fsx.FS, path, name, shown string, kind fs.FileMode) {
	if len(t.lines) >= maxTempLines {
		t.more++
		return
	}
	switch {
	case kind&fs.ModeSymlink != 0:
		t.add(shown + " a link, not read")
	case kind.IsDir():
		t.add(shown + " a folder, not looked into")
	case !kind.IsRegular():
		t.add(shown + " not a plain file, not read")
	case !readableName(name):
		// a name that is not a plain name is not walked to: no read of it is made
		t.add(shown + " a name that the rule for names refuses, not read")
	default:
		if t.read >= maxTempTotalBytes {
			t.add(fmt.Sprintf("%s not read: close reads at most %d bytes in all of these files", shown, maxTempTotalBytes))
			return
		}
		limit := min(maxTempFileBytes, maxTempTotalBytes-t.read)
		b, err := fsx.ReadFileMax(fsys, path, limit)
		switch {
		case errors.Is(err, fsx.ErrTooLarge) && limit < maxTempFileBytes:
			t.add(fmt.Sprintf("%s larger than the %d bytes that close may still read in all, not read", shown, limit))
		case errors.Is(err, fsx.ErrTooLarge):
			t.add(fmt.Sprintf("%s larger than %d bytes, not read", shown, maxTempFileBytes))
		case err != nil:
			t.add(shown + " could not be read")
		default:
			t.read += int64(len(b))
			t.add(shown + " " + files.Digest(b))
		}
	}
}

// add keeps a line, or counts it when the lines are full.
func (t *tempLook) add(line string) {
	if len(t.lines) >= maxTempLines {
		t.more++
		return
	}
	t.lines = append(t.lines, line)
}

// words are the lines that close prints for what stands under a temporary name, or none when nothing does.
func (t tempLook) words() []string {
	if len(t.lines) == 0 {
		return nil
	}
	out := []string{"under a temporary name stand these files: every reader of the bundle skips them, the closing record does not list them, and the transcript of this close holds their digests; each digest is the digest of the file as it stood when this close looked, and nothing about the file was verified; they stay in the bundle for good"}
	for _, l := range t.lines {
		out = append(out, "  "+l)
	}
	if t.more > 0 {
		out = append(out, fmt.Sprintf("  and %d more, not shown", t.more))
	}
	return out
}
