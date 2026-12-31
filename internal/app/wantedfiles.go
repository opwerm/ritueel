package app

import (
	"encoding/json"
	"errors"
	"fmt"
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
		if err := put(w, dir, cardPath(name), cardText(serial, kind, "piv")); err != nil {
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
		if err := put(w, dir, cardPath(name), cardText(serial, kind, "piv")); err != nil {
			return err
		}
		return editRoot(w, dir, func(text string) (string, error) {
			if strings.Contains(text, "card: "+name+",") {
				return text, nil
			}
			for label := 'B'; label <= 'Z'; label++ {
				if _, had := f.Labels[string(label)]; had || strings.Contains(text, "{label: "+string(label)+",") {
					continue
				}
				return strings.TrimRight(text, "\n") + "\n  - {label: " + string(label) + ", role: standby, card: " + name + ", user_ids: [" + quoted(p.address) + "]}\n", nil
			}
			return "", errHandEdited
		})
	})
}

// startRootBundle makes the bundle of a certificate root with the name, on the two cards of these names, or writes its
// files again while nothing was done in it. The settings are written last: until then the root has no name.
func startRootBundle(dir, name string, cards []string, test bool, now time.Time) error {
	opt := bundle.StarterOptions{CertificateOnly: true, TestRoot: test, Now: now}
	starter, err := bundle.Starter(opt)
	if err != nil {
		return err
	}
	if !exists(dir) {
		if _, err := bundle.Create(dir, opt); err != nil {
			return err
		}
	}
	stores := "piv, openpgp-card, aws-kms"
	if test {
		stores += ", software"
	}
	settings := "version: 1\nname: " + quoted(name) + "\ncertificate_only: true\nroot_keys:\n" +
		"  - {label: A, card: " + cards[0] + "}\n  - {label: B, card: " + cards[1] + "}\n" +
		"policy:\n  stores: [" + stores + "]\n  min_firmware: 5.7.4\n  pin_policy: [once, always]\n" +
		"  require_name_constraints: true\n  validity_months: 13\n"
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

// wantOwnRootCard enters a card that the bundle of a certificate root adopts itself.
func wantOwnRootCard(dir, name string, serial openpgpapp.Serial, test bool) error {
	kind := wanted.CardRoot
	if test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error { return put(w, dir, cardPath(name), cardText(serial, kind, "piv")) })
}

// wantDayCard enters a day-to-day card with a key to sign and one to log in.
func wantDayCard(dir, name string, serial openpgpapp.Serial, p person) error {
	kind := wanted.CardDayToDay
	if p.test {
		kind = wanted.CardRehearsal
	}
	return change(dir, func(w *fsx.Writer) error {
		for what, capability := range capabilities {
			text := "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: " + capability + "\ncard: " + name + "\ntouch: on\n"
			if err := put(w, dir, "want/delegations/"+delegationOf(what, name)+".yaml", text); err != nil {
				return err
			}
		}
		return put(w, dir, cardPath(name), cardText(serial, kind, "openpgp"))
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
