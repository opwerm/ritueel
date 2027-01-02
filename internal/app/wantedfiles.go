package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

var lstat = os.Lstat

// The files that a goal writes for a person's key, and what its delegations are for.
const (
	openpgpRootPath = "want/roots/openpgp.yaml"

	signing = "sign"
	login   = "login"
)

// The capability of each delegation.
var capabilities = map[string]string{signing: "sign", login: "authenticate"}

func delegationOf(what, card string) string { return what + "-" + card }

// quoted is a text as YAML. A JSON string is one.
func quoted(s string) string {
	b, err := json.Marshal(s)
	if err != nil { // a string is always written
		return `""`
	}
	return string(b)
}

// change writes wanted files into the bundle under its lock. A file that is there is replaced as a whole: a program that ends in the middle
// leaves the old file or the new one, and at most one file with a temporary name, which every reader passes over.
func change(dir string, edit func(w *fsx.Writer) error) (err error) {
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, w.Close()) }()
	return edit(w)
}

// put writes one file.
func put(w *fsx.Writer, dir, rel, text string) error {
	at := filepath.Dir(rel)
	for i, c := range at + "/" {
		if c != '/' || at == "." || exists(filepath.Join(dir, at[:i])) {
			continue
		}
		if err := w.Mkdir(at[:i], 0o755); err != nil {
			return err
		}
	}
	temp, err := w.TempName()
	if err != nil {
		return err
	}
	// WriteFile of the bundle never replaces a file, so the steps are here: a whole file with a temporary name, and then its own name
	early := filepath.Join(dir, at, temp)
	f, err := os.OpenFile(early, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return errNotWritten
	}
	_, err = f.WriteString(text)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errNotWritten
	}
	if err := os.Rename(early, filepath.Join(dir, rel)); err != nil {
		return errNotWritten
	}
	return syncDir(filepath.Join(dir, at))
}

// putOf gives the put for the wanted files of a card. When the files name the card with this serial number already, a file that is
// there stays as it is, also one that the person changed, and only one that is missing is written.
func putOf(w *fsx.Writer, dir, name string, serial openpgpapp.Serial) func(rel, text string) error {
	old, err := fsx.ReadFile(w.FS, cardPath(name))
	named := false
	if err == nil {
		card, err := wanted.ParseCard(name, old)
		named = err == nil && card.SerialKey() == wanted.SerialKey(serial.String())
	}
	return func(rel, text string) error {
		if named && exists(filepath.Join(dir, filepath.FromSlash(rel))) {
			return nil
		}
		return put(w, dir, rel, text)
	}
}

var errNotWritten = errors.New("app: a wanted file could not be written")

// syncDir makes the new name of a file last.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return errors.New("app: a folder of the bundle could not be opened")
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return errors.New("app: a folder of the bundle could not be written")
	}
	return nil
}

// person is whose keys a bundle holds.
type person struct {
	name, address string
	test          bool
}

// keyYears is how long an old key stays valid after it was taken over. The starter of a bundle has the same.
const keyYears = 2

func starterOf(p person, now time.Time) bundle.StarterOptions {
	return bundle.StarterOptions{Template: bundle.TemplatePersonal, Now: now, TestRoot: p.test}
}

// startBundle makes the bundle of a person whose old key has the fingerprint, or writes its files again while nothing was done in it.
func startBundle(dir string, p person, fingerprint string, now time.Time) error {
	root := "version: 1\nkind: openpgp\n" + testLine(p) + "encryption: false\nkeys:\n" +
		"  - {label: A, role: adopted, fingerprint: " + quoted(fingerprint) + ", valid_until: " + quoted(now.AddDate(keyYears, 0, 0).Format(time.DateOnly)) + "}\n"
	return writeStart(dir, starterOf(p, now), root, settingsOf(p, "[openpgp-card, software, piv]"))
}

func testLine(p person) string {
	if p.test {
		return "test: true\n"
	}
	return ""
}

// settingsOf is the text of ritueel.yaml of a person, with the stores that the keys are in.
func settingsOf(p person, stores string) string {
	return "version: 1\nkind: personal\nperson:\n  name: " + quoted(p.name) + "\n  address: " + quoted(p.address) + "\n" +
		"policy:\n  stores: " + stores + "\n  min_firmware: 5.7.4\n  pin_policy: [once, always]\n" +
		"  require_name_constraints: true\n  validity_months: 13\n"
}

// writeStart makes the bundle from its starter and writes the root file and the settings over those of the starter.
func writeStart(dir string, opt bundle.StarterOptions, root, settings string) error {
	starter, err := bundle.Starter(opt)
	if err != nil {
		return err
	}
	if !exists(dir) {
		if _, err := bundle.Create(dir, opt); err != nil {
			return err
		}
	}
	return change(dir, func(w *fsx.Writer) error {
		for _, f := range starter { // what a program that ended in the middle of Create did not write; ritueel.yaml comes last, below
			if f.Path == wanted.SettingsPath || exists(filepath.Join(dir, f.Path)) {
				continue
			}
			if err := put(w, dir, f.Path, string(f.Data)); err != nil {
				return err
			}
		}
		if err := put(w, dir, openpgpRootPath, root); err != nil {
			return err
		}
		return put(w, dir, wanted.SettingsPath, settings)
	})
}

// The labels of the main keys on cards, for the first and the second root card.
var rootLabels = []string{"B", "C"}

// wantRootCard enters the n-th root card, from 0, with its key.
func wantRootCard(dir, name string, serial openpgpapp.Serial, n int, p person, now time.Time) error {
	entry := "  - {label: " + rootLabels[n] + ", role: standby, card: " + name + ", user_ids: [" + quoted(p.address) + "]}\n"
	if n == 0 {
		entry = "  - {label: " + rootLabels[n] + ", role: published, card: " + name + ", replaces: A, overlap_until: " +
			quoted(now.AddDate(0, personalstate.OverlapMonths, 0).Format(time.DateOnly)) + ", user_ids: [" + quoted(p.address) + "]}\n"
	}
	kind := wanted.CardRoot
	if p.test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error {
		if err := putOf(w, dir, name, serial)(cardPath(name), cardText(serial, kind, "piv")); err != nil {
			return err
		}
		return editRoot(w, dir, func(text string) (string, error) {
			if strings.Contains(text, "{label: "+rootLabels[n]+",") {
				return text, nil
			}
			return strings.TrimRight(text, "\n") + "\n" + entry, nil
		})
	})
}

// errHandEdited says that the file of the main keys is not as ritueel wrote it.
var errHandEdited = errors.New("app: the file of the main keys was changed by hand, so ritueel does not change it")

var (
	replacesPart   = regexp.MustCompile(`replaces: [^,}]+`)
	overlapPart    = regexp.MustCompile(`overlap_until: "[^"]*"`)
	generationLine = regexp.MustCompile(`\nencryption_generation: (\d+)\n`)
)

// takeOver writes the file of the main keys after the key with the label was ended. When it was the published one, its standby
// becomes the published key with the same replaces and overlap_until, and the key for mail gets the next number. It changes
// nothing when the key is not in the file any more.
func takeOver(dir, label string, published bool) error {
	return change(dir, func(w *fsx.Writer) error {
		return editRoot(w, dir, func(text string) (string, error) {
			lines := strings.Split(text, "\n")
			at := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "{label: "+label+",") })
			if at < 0 {
				return text, nil
			}
			gone := lines[at]
			lines = slices.Delete(lines, at, at+1)
			if !published {
				return strings.Join(lines, "\n"), nil
			}
			i := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "role: standby, card: ") })
			replaces := replacesPart.FindString(gone)
			if i < 0 || replaces == "" {
				return "", errHandEdited
			}
			if overlap := overlapPart.FindString(gone); overlap != "" {
				replaces += ", " + overlap
			}
			head, tail, ok := strings.Cut(strings.Replace(lines[i], "role: standby", "role: published", 1), ", user_ids:")
			if !ok {
				return "", errHandEdited
			}
			lines[i] = head + ", " + replaces + ", user_ids:" + tail
			out := strings.Join(lines, "\n")
			if m := generationLine.FindStringSubmatch(out); m != nil {
				n, err := strconv.Atoi(m[1])
				if err != nil {
					return "", errHandEdited
				}
				out = strings.Replace(out, m[0], fmt.Sprintf("\nencryption_generation: %d\n", n+1), 1)
			}
			return out, nil
		})
	})
}

// namesKey says whether the file of the main keys still names the key with the label.
func namesKey(dir, label string) bool {
	text, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(openpgpRootPath)))
	return err == nil && strings.Contains(string(text), "{label: "+label+",")
}

// encrypts says whether the file of the main keys asks for a key that opens mail.
func encrypts(dir string) bool {
	text, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(openpgpRootPath)))
	return err == nil && strings.Contains(string(text), "\nencryption: true\n")
}

// wantStandbyCard enters a new root card with a new standby key, under the first label that no key of the bundle had.
func wantStandbyCard(dir, name string, serial openpgpapp.Serial, f *Facts, p person) error {
	kind := wanted.CardRoot
	if p.test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error {
		if err := putOf(w, dir, name, serial)(cardPath(name), cardText(serial, kind, "piv")); err != nil {
			return err
		}
		return editRoot(w, dir, func(text string) (string, error) {
			if namesCard(name).MatchString(comments.ReplaceAllString(text, "")) { // wherever the person put it in its line
				return text, nil
			}
			for label := 'B'; label <= 'Z'; label++ {
				if _, had := f.Labels[string(label)]; had || strings.Contains(text, "{label: "+string(label)+",") {
					continue
				}
				return strings.TrimRight(text, "\n") + "\n  - {label: " + string(label) + ", role: standby, card: " + name + ", user_ids: [" + quoted(p.address) + "]}\n", nil
			}
			return "", errNoLabelStandby
		})
	})
}

// startRootBundle makes the bundle of a certificate root with the name, on the two cards of these names, or writes its
// files again while nothing was done in it. The settings are written last: until then the root has no name.
func startRootBundle(dir, name string, cards []string, test bool, now time.Time) error {
	stores := "piv, openpgp-card, aws-kms"
	if test {
		stores += ", software"
	}
	settings := "version: 1\nname: " + quoted(name) + "\ncertificate_only: true\nroot_keys:\n" +
		"  - {label: A, card: " + cards[0] + "}\n  - {label: B, card: " + cards[1] + "}\n" +
		"policy:\n  stores: [" + stores + "]\n  min_firmware: 5.7.4\n  pin_policy: [once, always]\n" +
		"  require_name_constraints: true\n  validity_months: 13\n"
	return startBundleWith(dir, bundle.StarterOptions{CertificateOnly: true, TestRoot: test, Now: now}, settings)
}

// startBundleWith makes a bundle with the wanted files of the starter and these settings, or writes its files again while
// nothing was done in it.
func startBundleWith(dir string, opt bundle.StarterOptions, settings string) error {
	starter, err := bundle.Starter(opt)
	if err != nil {
		return err
	}
	if !exists(dir) {
		if _, err := bundle.Create(dir, opt); err != nil {
			return err
		}
	}
	return change(dir, func(w *fsx.Writer) error {
		for _, f := range starter { // what a program that ended in the middle of Create did not write
			if f.Path == wanted.SettingsPath || exists(filepath.Join(dir, f.Path)) {
				continue
			}
			if err := put(w, dir, f.Path, string(f.Data)); err != nil {
				return err
			}
		}
		return put(w, dir, wanted.SettingsPath, settings)
	})
}

// keyOnCard is the start of the entry of a key that a birth makes, in the file of the main keys and in ritueel.yaml, as
// this package writes them.
var keyOnCard = regexp.MustCompile(`\{label: ([A-Z]), (role: (?:published|standby), )?(card: |store: aws-kms)`)

// freshLabels gives the keys that a birth is to make other labels, when the files of a stopped birth stand under roots/
// under theirs: nothing there is ever replaced, so the next birth needs labels of its own. held are the labels of the keys
// that a completed record holds: such a key is not made again and keeps its label. file is the wanted file that names the
// keys, which this package wrote. It reports whether it changed the file. Nothing under roots/ is touched.
func freshLabels(dir, file string, held map[string]string) (changed bool, err error) {
	err = change(dir, func(w *fsx.Writer) error {
		old, err := fsx.ReadFile(w.FS, file)
		if err != nil {
			return err
		}
		isHeld := func(label string) bool { _, ok := held[label]; return ok }
		var due []string // the labels of the keys that are to be made
		for _, k := range keyOnCard.FindAllStringSubmatch(string(old), -1) {
			if !isHeld(k[1]) {
				due = append(due, k[1])
			}
		}
		if !slices.ContainsFunc(due, func(label string) bool { return holdsAFile(dir, label) }) {
			return nil
		}
		var free []string
		for l := 'A'; l <= 'Z' && len(free) < len(due); l++ {
			label := string(l)
			if !isHeld(label) && !strings.Contains(string(old), "label: "+label+",") && !holdsAFile(dir, label) {
				free = append(free, label)
			}
		}
		if len(free) < len(due) {
			return noLabelError(held)
		}
		n := 0
		text := keyOnCard.ReplaceAllStringFunc(string(old), func(entry string) string {
			label := keyOnCard.FindStringSubmatch(entry)[1]
			if isHeld(label) {
				return entry
			}
			entry = strings.Replace(entry, "label: "+label, "label: "+free[n], 1)
			n++
			return entry
		})
		changed = true
		return put(w, dir, file, text)
	})
	return changed, err
}

// The two ends of the labels: with no key in the record the goal starts again in a new folder, and a standby key that is
// to join keys that are there cannot be made there.
var (
	errNoLabelFirst   = errors.New("app: no label is left for the first main keys")
	errNoLabelStandby = errors.New("app: no label is left for a new main key")
)

func noLabelError(held map[string]string) error {
	if len(held) == 0 {
		return errNoLabelFirst
	}
	return errNoLabelStandby
}

const (
	noLabelFirst = "ritueel has no letter left to name a new key in this folder: a try that stopped keeps its letter. No key is lost. " +
		"End this plan. When you start the goal again, ritueel makes a new folder, and the old one stays as it is."
	noLabelStandby = "ritueel has no letter left to name a new key in this folder: a try that stopped keeps its letter. No key is lost, " +
		"and the keys that you have work as before. You can end this plan. ritueel cannot add a standby key to this folder any more."
)

// holdsAFile reports whether anything but folders stands under roots/<label>/ of the bundle. What cannot be read counts.
func holdsAFile(dir, label string) bool {
	found := false
	err := filepath.WalkDir(filepath.Join(dir, "roots", label), func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			found = true
		}
		return err
	})
	return found || err != nil && !errors.Is(err, fs.ErrNotExist)
}

// wantOwnRootCard enters a card that the bundle of a certificate root adopts itself.
func wantOwnRootCard(dir, name string, serial openpgpapp.Serial, test bool) error {
	kind := wanted.CardRoot
	if test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error {
		return putOf(w, dir, name, serial)(cardPath(name), cardText(serial, kind, "piv"))
	})
}

// wantDayCard enters a day-to-day card with a key to sign and one to log in.
func wantDayCard(dir, name string, serial openpgpapp.Serial, p person) error {
	kind := wanted.CardDayToDay
	if p.test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error {
		put := putOf(w, dir, name, serial)
		for what, capability := range capabilities {
			if err := put(delegationDir+"/"+delegationOf(what, name)+".yaml", delegationText(capability, name)); err != nil {
				return err
			}
		}
		return put(cardPath(name), cardText(serial, kind, "openpgp"))
	})
}

// wantEncryption asks for the first encryption key.
func wantEncryption(dir string) error {
	return change(dir, func(w *fsx.Writer) error {
		return editRoot(w, dir, func(text string) (string, error) {
			if strings.Contains(text, "\nencryption: true\n") {
				return text, nil
			}
			if strings.Count(text, "\nencryption: false\n") != 1 {
				return "", errors.New("app: the file of the main keys was changed by hand, so ritueel does not change it")
			}
			return strings.Replace(text, "\nencryption: false\n", "\nencryption: true\nencryption_generation: 1\n", 1), nil
		})
	})
}

func cardPath(name string) string { return cardDir + "/" + name + ".yaml" }

func cardText(serial openpgpapp.Serial, kind wanted.CardKind, application string) string {
	return fmt.Sprintf("version: 1\nserial: %q\nkind: %s\napplications: [%s]\n", serial.String(), kind, application)
}

// editRoot changes the file of the main keys.
func editRoot(w *fsx.Writer, dir string, edit func(string) (string, error)) error {
	old, err := fsx.ReadFile(w.FS, openpgpRootPath)
	if err != nil {
		return err
	}
	text, err := edit(string(old))
	if err != nil || text == string(old) {
		return err
	}
	return put(w, dir, openpgpRootPath, text)
}
