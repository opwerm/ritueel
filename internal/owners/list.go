package owners

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// Version is the version of the list and of the file of a plan.
const Version = 1

// The limits of a list. They are far above what a person has, and keep a wrong file from filling the memory.
const (
	maxOwners   = 64
	maxBundles  = 256
	maxCards    = 256
	maxFileSize = 1 << 20
	maxPath     = 4096
	// maxName is the most characters of the name of an owner, and maxFolder of the name of a folder that ritueel makes.
	maxName   = 64
	maxFolder = 63
)

// List is the list of owners and cards. The zero value is an empty list that no file holds yet.
type List struct {
	Owners []Owner
	Cards  []Card

	// seen is the digest of the file that the list was read from, and "" when there was none.
	seen string
}

// Owner is the person or organisation that keys belong to.
type Owner struct {
	// Name is the name as the person writes it. Folder is the name of the owner's folder in the default place.
	Name   string `json:"name"`
	Folder string `json:"folder"`
	// GitHub is the name on GitHub, and "" when the person gave none.
	GitHub string `json:"github,omitempty"`
	// Bundles are the folders of the owner's bundles, as absolute paths.
	Bundles []string `json:"bundles"`
}

// Card is the name and the colour of a card, and how it looks. Serial is as [wanted.SerialKey] writes it, so one card is
// one entry. Look and Note are what the person said: the name of the cover on the card, and their own words. Nothing is
// decided by them.
type Card struct {
	Serial string `json:"serial"`
	Name   string `json:"name,omitempty"`
	Colour string `json:"colour,omitempty"`
	Look   string `json:"look,omitempty"`
	Note   string `json:"note,omitempty"`
	// NeverEmpty is the mark of record 0042: see [List.NeverEmpty].
	NeverEmpty bool `json:"never_empty,omitempty"`
}

// maxWords is the most characters of the look of a card, and of the note about it.
const maxWords = 30

// wordsSerial is what could be a serial number. The words about a card are shown where no serial number may stand.
var wordsSerial = regexp.MustCompile(`[0-9]{6}`)

// CheckWords says whether words can be the look of a card or the note about it: nothing, or 1 to 30 characters that can be
// seen, with single spaces inside and no six digits in a row.
func CheckWords(words string) error {
	if words == "" {
		return nil
	}
	if !utf8.ValidString(words) || utf8.RuneCountInString(words) > maxWords {
		return fmt.Errorf("the words about a card have at most %d characters", maxWords)
	}
	if words != strings.TrimSpace(words) || strings.Contains(words, "  ") {
		return errors.New("the words about a card have no space at their start or end, and no two spaces in a row")
	}
	if strings.ContainsFunc(words, func(r rune) bool { return !unicode.IsPrint(r) || blank(r) }) {
		return errors.New("the words about a card have only characters that can be seen")
	}
	if wordsSerial.MatchString(words) {
		return errors.New("the words about a card have no six digits in a row: that could be a serial number")
	}
	return nil
}

// blank says whether r prints as nothing although Unicode counts it as a letter or a sign: the fillers of Hangul (U+115F,
// U+1160, U+3164, U+FFA0) and the others of their kind, and the empty pattern of Braille (U+2800).
func blank(r rune) bool {
	return r == '\u2800' || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// Colours are the colours that a card can have, in the order in which they are given out.
func Colours() []string {
	return []string{"blue", "gold", "rose", "teal", "slate", "olive", "plum"}
}

// file is the list as it is stored.
type file struct {
	Version int     `json:"version"`
	Owners  []Owner `json:"owners"`
	Cards   []Card  `json:"cards"`
}

// parse reads the bytes of a list. An error is a [*Damaged], or [ErrNewer] for the list of a later version.
func parse(data []byte) (*List, error) {
	if err := readVersion(data); err != nil {
		return nil, err
	}
	var f file
	if err := strictjson.Unmarshal(data, &f, strictjson.Options{MaxBytes: maxFileSize}); err != nil {
		return nil, &Damaged{Why: "it is not a list that ritueel wrote", Err: err}
	}
	if err := checkMarks(data); err != nil {
		return nil, &Damaged{Why: err.Error(), Err: err}
	}
	l := &List{Owners: f.Owners, Cards: f.Cards, seen: digest(data)}
	if err := l.check(); err != nil {
		return nil, &Damaged{Why: err.Error(), Err: err}
	}
	return l, nil
}

// readVersion looks at the version alone, before a member that only a later version has can make the file look damaged.
func readVersion(data []byte) error {
	n, ok, err := strictjson.PeekInt(data, "version", maxFileSize)
	switch {
	case err != nil:
		return &Damaged{Why: "it is not a file that ritueel wrote", Err: err}
	case !ok || n < 1:
		return &Damaged{Why: "it names no version"}
	case n > Version:
		return ErrNewer
	}
	return nil
}

// bytes is the list as it is written.
func (l *List) bytes() ([]byte, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	f := file{Version: Version, Owners: slices.Clone(l.Owners), Cards: l.Cards}
	for i := range f.Owners {
		f.Owners[i].Bundles = append([]string{}, f.Owners[i].Bundles...)
	}
	f.Owners, f.Cards = append([]Owner{}, f.Owners...), append([]Card{}, f.Cards...)
	data, err := canonjson.Marshal(f)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// check holds a list to its rules, when it is read and when it is written.
func (l *List) check() error {
	if len(l.Owners) > maxOwners || len(l.Cards) > maxCards {
		return errors.New("it has more owners or cards than a list can hold")
	}
	bundles := 0
	names, folders, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, o := range l.Owners {
		if err := CheckName(o.Name); err != nil {
			return err
		}
		if wanted.ValidName(o.Folder) != nil {
			return fmt.Errorf("the folder name %+q of an owner is not one that ritueel gives", o.Folder)
		}
		if o.GitHub != "" && !validGitHub(o.GitHub) {
			return fmt.Errorf("%+q is not a name on GitHub", o.GitHub)
		}
		if names[nameKey(o.Name)] || folders[o.Folder] {
			return fmt.Errorf("the owner %+q is in the list twice", o.Name)
		}
		names[nameKey(o.Name)], folders[o.Folder] = true, true
		for _, p := range o.Bundles {
			if err := checkPath(p); err != nil {
				return err
			}
			if base := filepath.Base(p); paths[base] {
				return fmt.Errorf("two folders of the list have the name %+q", base)
			}
			paths[filepath.Base(p)] = true
			bundles++
		}
	}
	if bundles > maxBundles {
		return errors.New("it has more folders than a list can hold")
	}
	serials := map[string]bool{}
	for i, c := range l.Cards {
		// A person reads these words, so they say the place in the list and no serial number.
		n := i + 1
		switch {
		case c.Serial == "" || wanted.SerialKey(c.Serial) != c.Serial:
			return fmt.Errorf("card %d of the list has no serial number that ritueel can read", n)
		case serials[c.Serial]:
			return fmt.Errorf("card %d of the list is in it twice", n)
		case c.Name != "" && wanted.ValidName(c.Name) != nil:
			return fmt.Errorf("the name of card %d of the list is not a name of a card", n)
		case c.Colour != "" && !slices.Contains(Colours(), c.Colour):
			return fmt.Errorf("card %d of the list has a colour that ritueel does not know", n)
		case CheckWords(c.Look) != nil || CheckWords(c.Note) != nil:
			return fmt.Errorf("the look or the note of card %d of the list is not one that ritueel wrote", n)
		}
		serials[c.Serial] = true
	}
	return nil
}

// CheckName says whether name can be the name of an owner: 1 to 64 characters that can be seen, with single spaces inside.
// A person's own letters are welcome. A control character or a mark that changes the direction of a text is not.
func CheckName(name string) error {
	if !utf8.ValidString(name) || name == "" || utf8.RuneCountInString(name) > maxName {
		return fmt.Errorf("the name of an owner has 1 to %d characters", maxName)
	}
	if name != strings.TrimSpace(name) || strings.Contains(name, "  ") {
		return errors.New("the name of an owner has no space at its start or end, and no two spaces in a row")
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return errors.New("the name of an owner has only characters that can be seen")
		}
	}
	return nil
}

// nameKey is the form in which two names of owners are the same.
func nameKey(name string) string { return strings.ToLower(name) }

// validGitHub is the form of a name on GitHub: letters, digits and single hyphens inside, 39 at most.
func validGitHub(name string) bool {
	if len(name) > 39 || strings.HasPrefix(name, "-") || strings.HasSuffix(name, "-") || strings.Contains(name, "--") {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r != '-' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

// checkPath holds the folder of a bundle to the form in which the list keeps it.
func checkPath(p string) error {
	switch {
	case !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) || len(p) > maxPath:
		return errors.New("the name of a folder has characters that the list cannot hold, or is too long")
	case !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Base(p) == string(filepath.Separator):
		return fmt.Errorf("the folder %s is not a whole path from the top", jsonset.EscapeExact(p))
	}
	return nil
}

// FolderName is the name of the folder that an owner with this name gets, beside the folders that others have: lower-case
// letters and digits, and hyphens for all else. No path can come out of it.
func (l *List) FolderName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "keys"
	}
	taken := func(s string) bool {
		return slices.ContainsFunc(l.Owners, func(o Owner) bool { return o.Folder == s })
	}
	folder := cut(base, maxFolder)
	for n := 2; taken(folder); n++ {
		end := "-" + strconv.Itoa(n)
		folder = cut(base, maxFolder-len(end)) + end
	}
	return folder
}

func cut(s string, n int) string { return strings.TrimRight(s[:min(len(s), n)], "-") }

// Owner returns the owner with the name, and nil when there is none.
func (l *List) Owner(name string) *Owner {
	i := slices.IndexFunc(l.Owners, func(o Owner) bool { return nameKey(o.Name) == nameKey(name) })
	if i < 0 {
		return nil
	}
	return &l.Owners[i]
}

// AddOwner adds an owner with a folder name of its own and returns it.
func (l *List) AddOwner(name string) (*Owner, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	if l.Owner(name) != nil {
		return nil, fmt.Errorf("the owner %+q is in the list already", name)
	}
	if len(l.Owners) >= maxOwners {
		return nil, fmt.Errorf("a list has at most %d owners", maxOwners)
	}
	l.Owners = append(l.Owners, Owner{Name: name, Folder: l.FolderName(name)})
	return &l.Owners[len(l.Owners)-1], nil
}

// AddBundle adds a folder to an owner of the list. The folder stays where it is. A folder that has the name of another one
// of the list is refused, because a bundle is named by its folder (record 0020, rule 7).
func (l *List) AddBundle(owner, path string) error {
	o := l.Owner(owner)
	if o == nil {
		return fmt.Errorf("the owner %+q is not in the list", owner)
	}
	if err := checkPath(path); err != nil {
		return err
	}
	n := 0
	for _, other := range l.Owners {
		for _, p := range other.Bundles {
			if n++; p == path {
				return fmt.Errorf("the folder %s is in the list already, for %+q", jsonset.EscapeExact(path), other.Name)
			}
			if filepath.Base(p) == filepath.Base(path) {
				return fmt.Errorf("the list has a folder with the name %+q already, for %+q: give this one another name first", filepath.Base(path), other.Name)
			}
		}
	}
	if n >= maxBundles {
		return fmt.Errorf("a list has at most %d folders", maxBundles)
	}
	o.Bundles = append(o.Bundles, path)
	return nil
}

// RemoveBundle takes a folder off the list and reports whether it was there. It deletes no file. The owner stays, because
// the folder of the owner can hold a plan.
func (l *List) RemoveBundle(path string) bool {
	for i := range l.Owners {
		if j := slices.Index(l.Owners[i].Bundles, path); j >= 0 {
			l.Owners[i].Bundles = slices.Delete(slices.Clone(l.Owners[i].Bundles), j, j+1)
			return true
		}
	}
	return false
}

// SetCard gives the card with the serial its name and colour, in place of what the list has for them. How the card looks
// stays.
func (l *List) SetCard(serial, name, colour string) error {
	c, _ := l.Card(serial)
	c.Serial, c.Name, c.Colour = wanted.SerialKey(serial), name, colour
	return l.put(c)
}

// SetLook keeps how the card with the serial looks, in place of what the list has for that. Its name stays.
func (l *List) SetLook(serial, look, note string) error {
	c, _ := l.Card(serial)
	c.Serial, c.Look, c.Note = wanted.SerialKey(serial), look, note
	return l.put(c)
}

// put puts the entry of one card in place of the one before it.
func (l *List) put(c Card) error {
	next := *l
	next.Cards = slices.DeleteFunc(slices.Clone(l.Cards), func(old Card) bool { return old.Serial == c.Serial })
	next.Cards = append(next.Cards, c)
	if err := next.check(); err != nil {
		return err
	}
	l.Cards = next.Cards
	return nil
}

// Card returns what the list has for the card with the serial. ok is false when it has nothing.
func (l *List) Card(serial string) (c Card, ok bool) {
	key := wanted.SerialKey(serial)
	i := slices.IndexFunc(l.Cards, func(c Card) bool { return c.Serial == key })
	if i < 0 || key == "" {
		return Card{}, false
	}
	return l.Cards[i], true
}
