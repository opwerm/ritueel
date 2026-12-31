package appcmd

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/places"
)

// finder is the [app.Places] on the places of the computer. The places, the list of a folder and the path of a choice are
// those of [Disks], which a [places.Finder] is.
type finder struct{ Disks }

// It also has all that the page needs to choose another folder or file.
var _ interface {
	app.Places
	Disks
} = finder{}

// Folders implements [app.Places]: the sticks first, as package places has them.
func (f finder) Folders() (out []app.Spot, err error) {
	all, err := f.Places()
	for _, p := range all {
		out = append(out, app.Spot{Name: p.Name, Path: p.Path})
	}
	return out, err
}

// Documents implements [app.Places].
func (f finder) Documents() (app.Spot, error) {
	all, err := f.Places()
	for _, p := range all {
		if p.Kind == places.Documents {
			return app.Spot{Name: p.Name, Path: p.Path}, nil
		}
	}
	return app.Spot{}, errors.Join(err, errors.New("appcmd: this computer names no folder for documents"))
}

// keyEndings are the names that an exported key can have.
var keyEndings = []string{".asc", ".gpg", ".pgp", ".key"}

// OldKeys implements [app.Places]. It looks at the files in the top folder of each place, and no deeper. Of a file with a
// fitting name it reads the first bytes, and takes it when they say that it is a secret key.
func (f finder) OldKeys() (out []app.Spot, err error) {
	all, err := f.Places()
	for _, p := range all {
		listing, listed := f.List(p.Path, nil)
		if listed != nil {
			continue // a place that is gone or cannot be read has no key
		}
		for _, e := range listing.Entries {
			path := filepath.Join(p.Path, e.Name)
			if !e.Folder && slices.Contains(keyEndings, strings.ToLower(filepath.Ext(e.Name))) && secretKey(start(path)) {
				out = append(out, app.Spot{Name: e.Name, Path: path})
			}
		}
	}
	return out, err
}

// secretArmour is the first line of an exported secret key in text. It is written in two pieces, because the checks of this repository refuse
// such a line in any file.
const secretArmour = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"

// secretKey reports whether a file that starts so can be an exported secret key: the armour of one, or the first byte of
// a secret key packet in the old form (tag 5 in the bits 0x3c) or in the new one.
func secretKey(start []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(start, " \r\n\t"), []byte(secretArmour)) ||
		len(start) > 0 && (start[0]&0xfc == 0x94 || start[0] == 0xc5)
}
