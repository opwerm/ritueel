package cardreset

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// raise is a card file whose admin_pin_generation goes up. The folder holds a locked Admin PIN of the card, and after the
// reset that PIN is wrong.
type raise struct {
	Owner, Folder, Name string
	// Old and New are the whole file, and From and To the two numbers.
	Old, New []byte
	From, To int64
}

func (r raise) path() string { return cardFileName(r.Name) }

// cardFileName is the card file of a name in its folder.
func cardFileName(name string) string { return wanted.CardsDir + "/" + name + ".yaml" }

// ahead is a card file whose number is above every locked Admin PIN of the card already. A person raised it, or an earlier
// run that was cut: nobody can tell which.
type ahead struct {
	Owner, Folder, Name string
	// Number is what the file says, and Sealed the highest number of a locked file.
	Number, Sealed int64
}

// found is what the card files of one card say.
type found struct {
	raises []raise
	ahead  []ahead
}

// cardFilesOf finds the card files that have to change, and those that are ahead. It writes nothing. An error means that it
// is not known of some folder.
func cardFilesOf(ctx context.Context, folders []cardfacts.Place, serial uint32) (found, error) {
	var out found
	for _, f := range folders {
		if err := out.in(ctx, f, strconv.FormatUint(uint64(serial), 10)); err != nil {
			return found{}, err
		}
	}
	return out, nil
}

// in adds what one folder has.
func (out *found) in(ctx context.Context, f cardfacts.Place, serial string) error {
	fsys, err := fsx.OpenFS(f.Path)
	if err != nil {
		return err
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	names, err := wanted.ListCardNames(fsys)
	if err != nil {
		return err
	}
	var facts *personalstate.Facts
	for _, name := range names {
		c, err := wanted.LoadCard(fsys, name)
		if err != nil {
			return err
		}
		if c.SerialKey() != serial || !holdsAdminPIN(c) {
			continue
		}
		if facts == nil {
			if facts, err = factsOf(ctx, fsys); err != nil {
				// A folder whose history has no such facts, and that holds no locked file of the card, sends no PIN. With
				// such a file nobody comes this far: the check of the history calls a file that no record explains
				// "sealed-unlisted", so the folder cannot be read and package cardview refused the card before. The
				// question is asked all the same, because this package does not rest on that.
				if sealed, listed := holdsSealed(fsys, c.Name); ctx.Err() == nil && listed && !sealed {
					facts = nil
					continue
				}
				return err
			}
		}
		highest, now := highestSealed(facts.SealedOf(c.Name, c.Serial)), int64(c.AdminPINGeneration)
		if highest == 0 {
			continue // with no set-up there is no PIN to give up
		}
		if now > highest { // the file asks for a new PIN already
			out.ahead = append(out.ahead, ahead{Owner: f.Owner, Folder: f.Path, Name: c.Name, Number: now, Sealed: highest})
			continue
		}
		text, err := withGeneration(c, highest+1)
		if err != nil {
			return err
		}
		out.raises = append(out.raises, raise{Owner: f.Owner, Folder: f.Path, Name: c.Name,
			Old: bytes.Clone(c.File.Data), New: text, From: now, To: highest + 1})
	}
	return nil
}

// note is for the page of the card. It names every cause, because the card cannot say which one it was: also a part that
// holds a key can have been emptied to its end before. The number is right after an emptying, and the locked PIN is wrong
// then, so the words ask for the old number only when the person is sure.
func (a ahead) note() string {
	file := CardFile{Owner: a.Owner, Folder: a.Folder, Card: a.Name}
	return fmt.Sprintf("%s asks for a new Admin PIN: it says admin_pin_generation: %d, and the newest locked Admin PIN there has the number %d. "+
		"You wrote that, or this card was emptied since, or an emptying was cut before it began. "+
		"Leave it as it is when you are not sure: the next ceremony asks which Admin PIN the card has. Only when no emptying was done, write %d there again.",
		file.where(), a.Number, a.Sealed, a.Sealed)
}

// oldPIN is for the page of a part that holds no key, while folders hold a locked Admin PIN that nothing has given up yet.
// Another tool can have emptied the part, and the card does not say so.
func oldPIN(owners string) string {
	return "If this part was emptied with another tool, the next ceremony for " + owners + " would send the Admin PIN of before. " +
		"Empty it here once more: then that ceremony asks first."
}

// holdsAdminPIN reports whether a set-up of the Admin PIN is for this kind of card. The member has another meaning for a
// root card, whose adoption cannot be made anew yet.
func holdsAdminPIN(c *wanted.Card) bool {
	return (c.Kind == wanted.CardDayToDay || c.Kind == wanted.CardRehearsal) && slices.Contains(c.Applications, wanted.AppOpenPGP)
}

var errHistory = errors.New("cardreset: the history of a folder is not clean")

func factsOf(ctx context.Context, fsys fsx.FS) (*personalstate.Facts, error) {
	in, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	if in.State == nil {
		return nil, errHistory
	}
	return personalstate.ReadFacts(fsys, in.State)
}

// holdsSealed reports whether a locked file of the card lies in the folder. listed is false when that could not be read.
func holdsSealed(fsys fsx.FS, name string) (sealed, listed bool) {
	entries, err := fsx.ReadDir(fsys, files.SealedCardsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, true
	}
	if err != nil {
		return false, false
	}
	return slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		of, _, ok := files.ParseSealedCardPath(files.SealedCardsDir + "/" + e.Name())
		return !ok || of == name // a name that is not read can be one of the card
	}), true
}

// highestSealed is the highest generation of a locked file of the card, of a completed set-up or of a stopped one, and 0 when
// there is none.
func highestSealed(s personalstate.CardSealed) int64 {
	var highest int64
	if s.Current != nil {
		highest = s.Current.Generation
	}
	for _, c := range s.Candidates {
		highest = max(highest, c.Generation)
	}
	return highest
}

var (
	// generationLine is the member as ritueel and its guides write it: on a line of its own.
	generationLine = regexp.MustCompile(`(?m)^(admin_pin_generation:[ \t]*)\d+`)
	errGeneration  = errors.New("cardreset: the generation cannot be written into the card file")
)

// withGeneration is the card file with another admin_pin_generation and nothing else changed. What it gives was read again as
// a card file, so a file that is written in a way that it does not know is an error and never a guess.
func withGeneration(c *wanted.Card, generation int64) ([]byte, error) {
	if generation > files.MaxGeneration {
		return nil, errGeneration
	}
	number := strconv.FormatInt(generation, 10)
	text := bytes.Clone(c.File.Data)
	switch lines := generationLine.FindAllIndex(text, -1); len(lines) {
	case 0:
		if len(text) > 0 && text[len(text)-1] != '\n' {
			text = append(text, '\n')
		}
		text = append(text, "admin_pin_generation: "+number+"\n"...)
	case 1:
		text = generationLine.ReplaceAll(text, []byte("${1}"+number))
	default:
		return nil, errGeneration
	}
	again, err := wanted.ParseCard(c.Name, text)
	if err != nil {
		return nil, err
	}
	if int64(again.AdminPINGeneration) != generation || again.Serial != c.Serial || again.Kind != c.Kind ||
		!slices.Equal(again.Applications, c.Applications) || !slices.Equal(again.OtherRows, c.OtherRows) || again.DecryptionTouch != c.DecryptionTouch {
		return nil, errGeneration
	}
	return text, nil
}

// write replaces the card file under the lock of w: a whole file with a temporary name, and then its own name. A program that
// ends in the middle leaves the old file or the new one.
func (r raise) write(w *fsx.Writer) error {
	now, err := fsx.ReadFile(w.FS, r.path())
	if err != nil {
		return err
	}
	if !bytes.Equal(now, r.Old) {
		return errGeneration
	}
	at := filepath.Join(r.Folder, filepath.FromSlash(r.path()))
	is, err := os.Lstat(at)
	if err != nil {
		return err
	}
	if !is.Mode().IsRegular() {
		return errGeneration
	}
	temp, err := w.TempName()
	if err != nil {
		return err
	}
	early := filepath.Join(filepath.Dir(at), temp)
	f, err := os.OpenFile(early, os.O_WRONLY|os.O_CREATE|os.O_EXCL, is.Mode().Perm())
	if err != nil {
		return err
	}
	_, err = f.Write(r.New)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(early))
	}
	if err := os.Rename(early, at); err != nil {
		return errors.Join(err, os.Remove(early))
	}
	d, err := os.Open(filepath.Dir(at))
	if err != nil {
		return err
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		return err
	}
	// What counts is what the next ceremony reads.
	if now, err = fsx.ReadFile(w.FS, r.path()); err != nil {
		return err
	}
	if !bytes.Equal(now, r.New) {
		return errGeneration
	}
	return nil
}

// takeBack writes the old file again, under the same lock. A file that has the old text already is left as it is, and one
// that somebody changed since is an error.
func (r raise) takeBack(w *fsx.Writer) error {
	if now, err := fsx.ReadFile(w.FS, r.path()); err == nil && bytes.Equal(now, r.Old) {
		return nil
	}
	r.Old, r.New = r.New, r.Old
	return r.write(w)
}

// raised are the card files that were changed, each with the writer of its folder.
type raised struct {
	list []raise
	in   []*fsx.Writer
}

// write changes one card file. The list can hold one folder under two paths, and its file is changed once. A file whose
// change failed in the middle is kept too, because it can have the new text.
func (d *raised) write(r raise, w *fsx.Writer) error {
	if w == nil {
		return errGeneration
	}
	for i, o := range d.list {
		if d.in[i] == w && o.Name == r.Name {
			return nil
		}
	}
	d.list, d.in = append(d.list, r), append(d.in, w)
	return r.write(w)
}

// takeBack writes every old file again, the last one first, and returns those for which that failed.
func (d *raised) takeBack() []raise {
	var left []raise
	for i := len(d.list) - 1; i >= 0; i-- {
		if d.list[i].takeBack(d.in[i]) != nil {
			left = append(left, d.list[i])
		}
	}
	slices.Reverse(left)
	return left
}

// locks are the folders that are held.
type locks []*heldFolder

type heldFolder struct {
	paths []string
	is    fs.FileInfo
	w     *fsx.Writer
}

// lock takes the lock of every folder, or of none. Two paths of one folder are one lock.
func lock(folders []cardfacts.Place) (locks, *Error) {
	var held locks
	for _, f := range folders {
		is, err := os.Stat(f.Path)
		if err != nil {
			held.free()
			return nil, refused(refuseFolderGone)
		}
		if i := slices.IndexFunc(held, func(h *heldFolder) bool { return os.SameFile(h.is, is) }); i >= 0 {
			held[i].paths = append(held[i].paths, f.Path)
			continue
		}
		w, err := fsx.OpenLocked(f.Path)
		if err != nil {
			held.free()
			switch {
			case errors.Is(err, fsx.ErrInUse):
				return nil, refused(refuseFolderInUse)
			case errors.Is(err, fsx.ErrNoLock):
				return nil, refused(refuseNoLock)
			}
			return nil, refused(refuseFolderGone)
		}
		held = append(held, &heldFolder{paths: []string{f.Path}, is: is, w: w})
	}
	return held, nil
}

func (l locks) free() {
	for _, h := range l {
		_ = h.w.Close() // what was written was made to last before
	}
}

// writer is the writer of a folder that is held, nil for another one.
func (l locks) writer(path string) *fsx.Writer {
	for _, h := range l {
		if slices.Contains(h.paths, path) {
			return h.w
		}
	}
	return nil
}
