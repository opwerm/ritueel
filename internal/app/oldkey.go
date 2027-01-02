package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is what a goal with an old GPG key does with files: it opens the exported key, and it keeps the locked old key and the files that can
// end a key in the two places that the person chose. No place is written down: after a restart the person chooses again.

// oldKey is the exported key of the person, from the step that opens it until it is adopted.
type oldKey struct {
	path        string
	pass        []byte
	shown       KeyName
	person      person
	fingerprint string
}

// read reads the exported file for the adoption. The caller clears it.
func (o *oldKey) read(bundleDir string) ([]byte, error) {
	return ceremony.ReadExportFile(o.path, bundleDir)
}

func (l *Leader) forgetOldKey() {
	if l.old != nil {
		clear(l.old.pass)
		l.old = nil
	}
}

// person is the person of the bundle, for a wanted file.
func (l *Leader) person() person {
	f := l.Facts()
	return person{name: f.Name, address: f.Address, test: f.Test}
}

const fromFile = "file"

// OpenOldKey is the step "open your old key": the person types the passphrase of the exported file, and sees whose key it is. ritueel
// cannot take a key out of GPG itself yet. It takes the first file that the computer names, or the one that the person chose.
func (l *Leader) OpenOldKey(ctx context.Context) error {
	defer l.follow(ctx, l.s.cfg.Places.OldKeys)()
	var chosen *choice
	for {
		var file Spot
		var shows Now
		a, err := l.Until(ctx, func() (Now, []string, bool) {
			if chosen != nil && !l.still(chosen, false) {
				chosen = nil
			}
			files, err := l.s.cfg.Places.OldKeys()
			if err != nil {
				l.s.cfg.Fault(err)
			}
			if chosen != nil {
				files = []Spot{chosen.spot}
			}
			takes := []string{actOldKeyFrom, actOldKeyFile}
			// while nothing was taken over, the person can still say that there is no old key
			none := !l.Facts().Adopted
			if none {
				takes = append(takes, actOldKeyNone)
			}
			if len(files) == 0 {
				file, shows = Spot{}, Now{Phase: PhaseForm, OldKey: &OldKeyView{From: fromFile, NoFile: true, None: none}}
				return shows, takes, false
			}
			file = files[0]
			shows = Now{Phase: PhaseForm, OldKey: &OldKeyView{From: fromFile, File: file.Name, None: none}, Ask: &Ask{Kind: AskOldKey}}
			return shows, append(takes, asks(AskOldKey)), false
		})
		if err != nil {
			return err
		}
		switch {
		case a.word == actOldKeyNone:
			return errNoEarlierKey
		case a.word == actOldKeyFrom: // only a file can be used, so the state stays
			continue
		case a.word == actOldKeyFile:
			c, err := l.choose(ctx, chooseOldKey, 0, shows, "")
			if err != nil {
				return err
			}
			if c != nil {
				chosen = c
			}
			continue
		case chosen != nil && !l.still(chosen, false): // it was changed after it was shown: it is not read
			continue
		}
		if l.old, err = l.unlock(ctx, file.Path); err != nil {
			return err
		}
		if l.old == nil {
			continue
		}
		shown := l.old.shown
		opened := Now{Phase: PhaseForm, OldKey: &OldKeyView{From: fromFile, File: file.Name, Opened: &shown}}
		if a, err = l.Form(ctx, opened, actNext, actOldKeyOther); err != nil {
			return err
		}
		if a.word == actNext {
			return nil
		}
		l.forgetOldKey()
	}
}

const oldKeyTitle = "ritueel cannot take this key over"

// unlock reads an exported key and tries its passphrase. No key and no error is a file that is not taken, which the person has read.
func (l *Leader) unlock(ctx context.Context, path string) (*oldKey, error) {
	data, err := readOnce(path)
	if err != nil {
		return nil, l.Say(ctx, oldKeyTitle, "The file cannot be read.")
	}
	defer clear(data)
	key, err := openpgp.ReadForeignKey(data)
	if err != nil {
		return nil, l.Say(ctx, oldKeyTitle, "This file is not an exported secret GPG key of a kind that ritueel knows.")
	}
	defer key.Wipe()
	id := mainUserID(key)
	name, address, ok := strings.Cut(strings.TrimSuffix(id, ">"), " <")
	if !ok || name == "" || address == "" {
		return nil, l.Say(ctx, oldKeyTitle, "The first name on this key has no e-mail address.")
	}
	old := &oldKey{path: path, fingerprint: key.Primary.Fingerprint, person: person{name: name, address: address, test: openpgp.HasTestMark(id)}}
	old.shown = KeyName{Name: name, Address: address, Fingerprint: spaced(old.fingerprint), Made: dayText(key.Primary.Created.UTC())}
	if !old.person.test && !l.s.cfg.RealRootCards {
		return nil, l.Say(ctx, oldKeyTitle, testOnly, "Nothing was changed.")
	}
	if secret, err := key.OpenSecret(nil); err == nil {
		secret.Wipe()
		return old, nil // the file has no passphrase
	}
	note := ""
	for {
		pass, err := l.s.cfg.Window.Secret(ctx, question.Secret{Title: "Open your old key", Label: "Passphrase of the old key", Note: note,
			Lines: []string{"It is the passphrase that the file was exported with. ritueel keeps it until your old key is taken over."}})
		if yes, err := said(ctx, err); err != nil || !yes {
			return nil, err
		}
		secret, err := key.OpenSecret(pass)
		if err == nil {
			secret.Wipe()
			old.pass = pass
			return old, nil
		}
		clear(pass)
		if !errors.Is(err, openpgp.ErrWrongPassphrase) {
			return nil, l.Say(ctx, oldKeyTitle, "The secret part of this key is damaged.")
		}
		note = "This passphrase does not open the key."
	}
}

// mainUserID is the user ID that stands for the key: the one that says so, or else the first one.
func mainUserID(key *openpgp.ForeignKey) string {
	valid := slices.DeleteFunc(slices.Clone(key.UserIDs), func(u openpgp.ForeignUserID) bool { return !u.Valid })
	if i := slices.IndexFunc(valid, func(u openpgp.ForeignUserID) bool { return u.Primary }); i >= 0 {
		return valid[i].Text
	}
	if len(valid) == 0 {
		return ""
	}
	return valid[0].Text
}

// readOnce reads a file into one buffer, so that no copy of a secret stays behind.
func readOnce(path string) ([]byte, error) {
	dir, err := fsx.OpenFS(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return fsx.ReadFileOnce(dir, filepath.Base(path))
}

/* ---- the two places ---- */

// follow looks once a second what the disk has, and wakes who waits in Until when that changed: a stick can come later. The caller ends it.
func (l *Leader) follow(ctx context.Context, look func() ([]Spot, error)) (end func()) {
	ctx, cancel := context.WithCancel(ctx)
	had, _ := look()
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			if now, err := look(); err == nil && !slices.Equal(now, had) {
				had = now
				l.s.cardMoved()
			}
		}
	}()
	return cancel
}

// twoPlaces are the two places for files, or fewer when the computer has fewer. A place that the person chose stands where they
// put it, as long as it is there. The others are those that the computer names, with the one first that holds the locked old key already.
func (l *Leader) twoPlaces() []Spot {
	all, err := l.s.cfg.Places.Folders()
	if err != nil {
		l.s.cfg.Fault(err) // the usual folders can be there all the same
	}
	if i := slices.IndexFunc(all, func(p Spot) bool { return l.lockedKeyIn(p) != "" }); i > 0 {
		all = slices.Concat(all[i:i+1], all[:i], all[i+1:])
	}
	var taken []Spot
	for i, c := range l.chosen {
		if c == nil {
			continue
		}
		if !l.still(c, true) {
			l.chosen[i] = nil
			continue
		}
		taken = append(taken, c.spot)
	}
	free := func(p Spot) bool {
		return !slices.ContainsFunc(taken, func(t Spot) bool { return sameFolder(t.Path, p.Path) })
	}
	var out []Spot
	for n, c := range l.chosen {
		if c != nil {
			out = append(out, c.spot)
			continue
		}
		// a change of the one place leaves the other as it was shown, when it can
		i := n
		if i >= len(all) || !free(all[i]) {
			i = slices.IndexFunc(all, free)
		}
		if i >= 0 {
			out, taken = append(out, all[i]), append(taken, all[i])
		}
	}
	// the locked key can lie in a place that was chosen as the second one
	if len(out) == 2 && l.lockedKeyIn(out[1]) != "" && l.lockedKeyIn(out[0]) == "" {
		out[0], out[1] = out[1], out[0]
		l.chosen[0], l.chosen[1] = l.chosen[1], l.chosen[0]
	}
	return out
}

// askPlaces shows the two places until the person presses the button. The first fixed places cannot be changed any more.
func (l *Leader) askPlaces(ctx context.Context, press string, fixed int) error {
	defer l.follow(ctx, l.s.cfg.Places.Folders)()
	for {
		var shows Now
		a, err := l.Until(ctx, func() (Now, []string, bool) {
			l.places = l.twoPlaces()
			shows = Now{Phase: PhaseForm, Places: namesOf(l.places)}
			var takes []string
			for at := fixed; at < len(l.places); at++ {
				takes = append(takes, changeOf(at))
			}
			if len(l.places) == 2 {
				takes = append(takes, press)
			}
			return shows, takes, false
		})
		if err != nil {
			return err
		}
		if a.word == press {
			// what was shown is what is used: a place that is gone since then is not replaced without a word
			if slices.Equal(l.places, l.twoPlaces()) {
				return nil
			}
			continue
		}
		if err := l.changePlace(ctx, a.at, shows); err != nil {
			return err
		}
	}
}

// changePlace lets the person choose the place with the number at, from 0.
func (l *Leader) changePlace(ctx context.Context, at int, back Now) error {
	other := ""
	if i := 1 - at; i < len(l.places) {
		other = l.places[i].Path
	}
	c, err := l.choose(ctx, chooseBackupPlace, at+1, back, other)
	if c != nil {
		l.chosen[at] = c
	}
	return err
}

func namesOf(places []Spot) (out []string) {
	for _, p := range places {
		out = append(out, p.Name)
	}
	return out
}

// ChoosePlaces is the step "choose two places". After the old key was adopted, one of them must have its locked file, until
// that key is ended: it signs nothing then.
func (l *Leader) ChoosePlaces(ctx context.Context) error {
	for {
		if err := l.askPlaces(ctx, actPlacesChosen, 0); err != nil {
			return err
		}
		f := l.Facts()
		if !f.Adopted || f.Brought != nil && f.Brought.Ended || l.lockedKeyIn(l.places[0]) != "" {
			return nil
		}
		if err := l.Say(ctx, "Your old key is not there", "Put in the stick where ritueel locked your old key, and go on then. Your old key signs for the new ones."); err != nil {
			return err
		}
	}
}

// The folders that ritueel makes in a place, in one folder for each bundle.
const (
	oldKeyFolderName = "old-key"
	noticeFolderName = "files-that-end-a-key"
	// Each try that stopped after it wrote a file leaves its folder, so there is room for far more tries than a person makes.
	mostFolders = 1000
)

// in is a folder of this bundle in a place.
func (l *Leader) in(p Spot, name string) string {
	return filepath.Join(p.Path, "ritueel-"+filepath.Base(l.s.dir), name)
}

// errPlace is a place that is not there, that cannot be written, or that has not what it had.
var errPlace = errors.New("app: the first place for files cannot be used")

// newKeyFolder is an empty folder for the locked old key. A run that stopped can have left a file in the one before.
func (l *Leader) newKeyFolder() (string, error) {
	if len(l.places) == 0 {
		return "", errPlace
	}
	for n := 1; n <= mostFolders; n++ {
		dir := l.keyFolder(l.places[0], n)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", errPlace
		}
		if ents, err := os.ReadDir(dir); err == nil && len(ents) == 0 {
			return dir, nil
		}
	}
	return "", errPlace
}

func (l *Leader) keyFolder(p Spot, n int) string {
	if n == 1 {
		return l.in(p, oldKeyFolderName)
	}
	return l.in(p, oldKeyFolderName+"-"+strconv.Itoa(n))
}

// adoptedLabel is the label of the old key in every bundle that this package makes.
const adoptedLabel = "A"

// lockedKeyIn is the folder in a place that has the locked old key, the newest one, and "" when the place has none.
func (l *Leader) lockedKeyIn(p Spot) string {
	if l.s.dir == "" {
		return ""
	}
	for n := mostFolders; n > 0; n-- {
		if dir := l.keyFolder(p, n); exists(dir) && ceremony.CheckChangeKeyDir(dir, l.s.dir, adoptedLabel) == nil {
			return dir
		}
	}
	return ""
}

// oldKeyFolder is the folder with the locked old key.
func (l *Leader) oldKeyFolder() (string, error) {
	if len(l.places) > 0 {
		if dir := l.lockedKeyIn(l.places[0]); dir != "" {
			return dir, nil
		}
	}
	return "", errPlace
}

// noticeNames are the names that a folder for the files that can end a key can have, the first one first.
func noticeNames() []string {
	names := make([]string, 0, mostFolders)
	for n := 1; n <= mostFolders; n++ {
		names = append(names, noticeName(n))
	}
	return names
}

// noticeFolder is an empty folder for the files that can end a key, in the first place. A run that stopped may have left
// files in the folder of its try: they stay there, and the next try takes another one, as no such file is written over.
func (l *Leader) noticeFolder() (string, error) {
	if len(l.places) == 0 {
		return "", errPlace
	}
	for n := 1; n <= mostFolders; n++ {
		dir := l.in(l.places[0], noticeName(n))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", errPlace
		}
		if ents, err := os.ReadDir(dir); err == nil && len(ents) == 0 {
			return dir, nil
		}
	}
	return "", errPlace
}

func noticeName(n int) string {
	if n == 1 {
		return noticeFolderName
	}
	return noticeFolderName + "-" + strconv.Itoa(n)
}

// noticeFiles are the names of the files that can end the keys just made: those of the birth of the new standby key, or,
// for a certificate root, whose two keys are made together, those of both.
func (f *Facts) noticeFiles() []string {
	if f.Company == nil {
		return f.bornFiles
	}
	var names []string
	for _, k := range f.Company.Keys {
		names = append(names, k.Pin+".removal.jws")
		if k.Fingerprint != "" { // a company's key: these two revocations are always made
			names = append(names, k.Fingerprint+"."+openpgp.Compromised.Text+".asc", k.Fingerprint+"."+openpgp.Superseded.Text+".asc")
		}
	}
	return names
}

// savedNotices is the name of the folder in a place with every one of the files, and "" when the place has no such folder.
// A try that stopped left files of other keys, and a copy that stopped a part of the files: neither is the first copy.
func (l *Leader) savedNotices(p Spot, files ...string) string {
	for n := mostFolders; n > 0 && len(files) > 0; n-- {
		dir := l.in(p, noticeName(n))
		if !slices.ContainsFunc(files, func(name string) bool { return !exists(filepath.Join(dir, name)) }) {
			return noticeName(n)
		}
	}
	return ""
}

// SaveNotices is the step that writes the second copy of the files that can end a key.
func (l *Leader) SaveNotices(ctx context.Context) error {
	return l.saveNotices(ctx, (*Facts).noticeFiles)
}

// saveNotices is SaveNotices for a step whose files are not those of every key of the folder: a key that is added to a
// certificate root writes its own file only.
func (l *Leader) saveNotices(ctx context.Context, made func(*Facts) []string) error {
	for {
		// the first copy is written, so the first place cannot be changed
		if err := l.askPlaces(ctx, actSaveFiles, 1); err != nil {
			return err
		}
		// every birth makes a standby key, so its files are those of the keys that were just made
		files := made(l.Facts())
		from, to := l.places[0], l.places[1]
		name := l.savedNotices(from, files...)
		if name == "" { // the places can stand the other way round after a restart
			from, to = to, from
			name = l.savedNotices(from, files...)
		}
		if name == "" {
			// the person chose it, and after a restart no place is known any more
			if err := l.Say(ctx, "Where is the first copy?", "ritueel does not keep the places that you chose. Choose the folder where it saved the first copy."); err != nil {
				return err
			}
			back := Now{Phase: PhaseForm, Places: namesOf(l.places)}
			if err := l.changePlace(ctx, 0, back); err != nil {
				return err
			}
			continue
		}
		l.Show(Now{Phase: PhaseWork, Places: namesOf(l.places)})
		if err := copyFiles(l.in(from, name), l.in(to, name)); err == nil {
			return nil
		}
		if err := l.Say(ctx, "The files are not saved", "ritueel could not copy the files from the first place to the second. Look whether both are there, and then try again."); err != nil {
			return err
		}
	}
}

// copyFiles copies every file of a folder, and reads each copy back. A copy that is there already is right when it is the same.
func copyFiles(from, to string) error {
	ents, err := os.ReadDir(from)
	if err != nil || len(ents) == 0 {
		return errors.New("app: the first copy is not there")
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			return err
		}
		if err := copyFile(filepath.Join(to, e.Name()), data); err != nil {
			return err
		}
	}
	return syncDir(to)
}

func copyFile(path string, data []byte) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, data) {
		return nil
	}
	f, err := os.OpenFile(path+".part", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	have, err := os.ReadFile(path + ".part")
	if err != nil || !bytes.Equal(have, data) {
		return errors.New("app: a copy is not the same as its file")
	}
	if exists(path) {
		return errors.New("app: another file has the name already")
	}
	return os.Rename(path+".part", path)
}
