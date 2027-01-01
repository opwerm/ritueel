package wanted

import (
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/fsx"
)

// A key for software is the GPG key of a project or a company that signs its releases. Its main key is on two root cards: the published key and its
// standby. It has no member of its own in any file: it is a bundle with name and release_address and no root_keys, whose one root file is of the kind
// openpgp and lists keys that are born on cards.

// SoftwareRoot is the root file of a key for software, or nil when the bundle is not of this kind. It says only what the bundle asks for:
// [CheckSoftware] judges it.
func SoftwareRoot(s *Settings, roots []*Root) *Root {
	if !s.Valid() || s.Personal || s.certificateOnly || len(s.rootKeys) > 0 || s.Name == "" || s.ReleaseAddress == "" || len(roots) != 1 {
		return nil
	}
	if r := roots[0]; r.Valid() && r.Kind == RootOpenPGP && slices.ContainsFunc(r.keys, Key.born) {
		return r
	}
	return nil
}

// withSoftware is s for the reader of the delegations of the bundle that fsys reads: a delegation of a key for software names a day-to-day card, as that
// of a person does. A bundle that is not of this kind keeps its settings.
func withSoftware(fsys fsx.FS, s *Settings) *Settings {
	if !s.Valid() || s.Personal || s.certificateOnly || len(s.rootKeys) > 0 || s.ReleaseAddress == "" {
		return s
	}
	roots, err := ListRoots(fsys)
	if err != nil || SoftwareRoot(s, roots) == nil {
		return s
	}
	out := *s
	out.software = true
	return &out
}

// CheckSoftwareSubkeys judges the delegations of a key for software against its root and its card files. Each asks for a signing subkey and no other,
// and one that names a card names a day-to-day card (a rehearsal card for a test key) that holds no other signing subkey of the bundle. A delegation
// without a card is an entry of signing_keys ([Delegation.Cloud]), or asks for a key in another place, which the caller refuses as not built.
func CheckSoftwareSubkeys(root *Root, delegations []*Delegation, cards []*Card) error {
	onCard := map[string]string{}
	for _, d := range delegations {
		if !d.Valid() {
			return errorf(DelegationsDir, 0, "a delegation file was not made by the reader")
		}
		fail := func(msg string) error { return errorf(d.File.Path, 0, msg) }
		switch {
		case d.Type != TypeOpenPGPSubkey:
			return fail("a key for software holds delegations of the type " + TypeOpenPGPSubkey + " only")
		case d.Root != root.Name:
			return fail("the delegation is under the root " + d.Root + ", and a key for software has the one root " + root.Name)
		case d.Capability != "sign":
			return fail("a key for software has signing subkeys only: capability is sign")
		case d.Card == "":
			continue
		}
		i := slices.IndexFunc(cards, func(c *Card) bool { return c.Valid() && c.Name == d.Card })
		if i < 0 {
			return fail("the card " + d.Card + " has no card file in " + CardsDir)
		}
		switch c := cards[i]; {
		case root.Test && c.Kind != CardRehearsal:
			return fail("the card " + d.Card + " is of the kind " + string(c.Kind) + ": this is a test key (test: true), and the subkeys of a test key are on a rehearsal card only")
		case !root.Test && c.Kind != CardDayToDay:
			return fail("the card " + d.Card + " is of the kind " + string(c.Kind) + ": the signing subkey is on a day-to-day card (a rehearsal card only for a test root)")
		case !slices.Contains(c.Applications, AppOpenPGP):
			return fail("the card " + d.Card + " does not list the application openpgp")
		}
		if first, dup := onCard[d.Card]; dup {
			return fail("the card " + d.Card + " has a signing subkey in the delegation " + first + " already: a card holds one")
		}
		onCard[d.Card] = d.Name
	}
	return nil
}

// IsSoftware reports whether the bundle that fsys reads asks for a key for software. A file that cannot be read says nothing: the bundle is then not
// taken for one.
func IsSoftware(fsys fsx.FS) bool {
	s, err := LoadSettings(fsys)
	if err != nil {
		return false
	}
	roots, err := ListRoots(fsys)
	return err == nil && SoftwareRoot(s, roots) != nil
}

// CheckSoftware judges the wanted files of a key for software, after each file has passed its own reader, and returns the first fault as an [*Error]
// that names the file. The name and the release address are not those of the starter. The root file lists a published key that replaces no key and a
// standby, asks for no encryption key, and each key has the release address as its one entry of user_ids. Each key is on a root card of its own
// (a rehearsal card for a test key), and the policy allows the store piv.
func CheckSoftware(s *Settings, roots []*Root, cards []*Card) error {
	if !s.Valid() || s.Personal {
		return errorf(SettingsPath, 0, "the settings of a key for software are needed to judge it")
	}
	root := SoftwareRoot(s, roots)
	if root == nil {
		return errorf(RootsDir, 0, "a key for software has one root file, of the kind openpgp, with a published key and a standby, and "+
			SettingsPath+" has name and release_address")
	}
	if s.Name == exampleCompanyName || s.ReleaseAddress == exampleReleaseAddress {
		return errorf(SettingsPath, 0, "name or release_address is still that of the starter: replace the example with your own, which the key then holds for ever")
	}
	if !slices.Contains(s.Policy.Stores, "piv") {
		return errorf(SettingsPath, 0, "the main key is made on a root card, and policy.stores does not list piv: add piv")
	}
	if on, _ := root.Encryption(); on {
		return errorf(root.File.Path, 0, "encryption: true asks for an encryption key, and a key for software has none: remove it")
	}
	var published, standby bool
	for i, k := range root.keys {
		at := fmt.Sprintf("keys[%d]", i+1)
		fail := func(msg string) error { return errorf(root.File.Path, k.line, at+msg) }
		if !k.born() {
			return fail(": a key for software has no adopted key: it starts with its own two keys, and the published one says replaces: " + ReplacesNone)
		}
		if k.Role == RolePublished && !k.First {
			return fail(": the published key of a key for software says replaces: " + ReplacesNone + "; a new pair of main keys for it is not built")
		}
		published = published || k.Role == RolePublished
		standby = standby || k.Role == RoleStandby
		if k.nUserIDs != 1 || k.userIDs[0] != s.ReleaseAddress {
			return fail(".user_ids of a key for software holds one address, release_address of " + SettingsPath + ", written the same way")
		}
		if why, todo := bornCardProblem(root.Test, k.Card, "the key of a software project", cards); why != "" {
			return fail(".card: " + why + "; " + todo)
		}
	}
	if !published || !standby {
		return errorf(root.File.Path, 0, "a key for software is a published key and its standby, made in one ceremony: add the key that is missing, on a root card of its own")
	}
	return nil
}

// The name and the release address of the starter files of a bundle that is not personal.
const (
	exampleCompanyName    = "Example"
	exampleReleaseAddress = "release@example.org"
)
