package app

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the app reads and says of the GPG key of a software project: its two main keys on two root cards, and its
// signing keys. It is kept apart from the key of a person ([Facts.Published] stays empty), so that no goal of that key takes it
// for one.

// waySoftware is the way of such a key, and softwareKeyEnd the end of the ID of its main key, after the ID of its owner.
const (
	waySoftware    = "software"
	softwareKeyEnd = "/software"
)

// SoftwareFacts are what the bundle of a software key says.
type SoftwareFacts struct {
	// Address is the release address.
	Address string
	// Cards are the two root cards that the root file names, the published one first.
	Cards []string
	// Published and Standby are the names of the cards with the main keys, "" while there are none.
	Published, Standby string
	// Signing are the signing keys that the main key signed for, and that are not ended.
	Signing []SoftwareSigning
	// End is the end of the published main key.
	End time.Time
	// Ring is the keyring file of the newest set, as a path in the bundle.
	Ring string
	// KMS are the entries of signing_keys: the signing keys in AWS KMS.
	KMS []SigningEntry
	// Bound are the names of all that the main key ever signed for, ended or not.
	Bound []string
	// Left are the keys in AWS KMS that a run asked for and that are not bound.
	Left []SigningLeftover
	// Good are the ARNs of the keys in AWS KMS that the main key ever signed for, and EndedKeys those of them that are ended.
	Good, EndedKeys []string
	// Asked are the names that the history asked AWS for a key with, whatever came of it, and Taken the names of the signing
	// keys of the other bundles. Last is where the last run was to make its key, nil when there was none.
	Asked, Taken []string
	Last         *files.CloudSigningPlan
}

// SoftwareSigning is one signing key. Card is "" for a key in a cloud key service.
type SoftwareSigning struct{ Name, Card string }

// hasKeys reports whether the main keys are made. It is false for a bundle of another kind.
func (f *Facts) hasSoftwareKeys() bool { return f.Software != nil && f.Software.Published != "" }

// software takes over the facts of the bundle of a software key.
func (f *Facts) software(fsys fsx.FS, insp *history.Inspection, done *personalstate.Facts, settings *wanted.Settings) error {
	root, err := wanted.LoadRoot(fsys, "openpgp")
	if err != nil {
		return err
	}
	sw := &SoftwareFacts{Address: settings.ReleaseAddress, KMS: signingEntries(fsys, settings)}
	f.Software, f.Test = sw, root.Test
	if settings.Name != starterName {
		f.Name = settings.Name
	}
	keys := root.Keys()
	slices.SortStableFunc(keys, func(a, b wanted.Key) int {
		if a.Role == wanted.RolePublished {
			return -1
		}
		if b.Role == wanted.RolePublished {
			return 1
		}
		return 0
	})
	for _, k := range keys {
		sw.Cards = append(sw.Cards, k.Card)
	}
	if done.FirstBirths == 0 {
		return nil
	}
	read := personalstate.ReadFromFacts
	if f.Open != "" {
		read = personalstate.ReadWhileOpen
	}
	st, err := read(fsys, insp, done)
	if err != nil {
		return err
	}
	var bound []string
	ended := map[string]bool{} // the fingerprints of the signing keys that are ended
	for _, k := range st.MainKeys {
		serial, err := openpgpapp.ParseSerial(k.CardSerial)
		if err != nil {
			continue
		}
		name := f.nameOf(serial)
		f.Labels[k.Label], f.Prints[name] = name, k.Fingerprint
		if k.Revoked {
			f.Ended[name] = k.Label
			continue
		}
		switch k.Role {
		case personalstate.RolePublished:
			sw.Published, sw.Ring = name, st.SetDir+"/keyring.gpg"
			if k.HasEnd {
				sw.End, f.Until = k.End, dayText(k.End)
			}
			for _, s := range k.Subkeys {
				ended[s.Fingerprint] = s.Revoked
				if !s.Revoked && s.HasEnd && (f.DayEnd.IsZero() || s.End.Before(f.DayEnd)) {
					f.DayEnd = s.End
				}
			}
			bound = k.Delegations
		case personalstate.RoleStandby:
			sw.Standby = name
		}
	}
	for _, path := range bound {
		name := strings.TrimPrefix(path, "delegations/")
		sw.Bound = append(sw.Bound, name)
		if arn, print, err := finishedKey(fsys, name); err == nil && ended[print] {
			if arn != "" {
				sw.EndedKeys = append(sw.EndedKeys, arn)
			}
			continue // an ended key signs nothing
		}
		d, err := wanted.LoadDelegation(fsys, name, settings)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a signing key that was taken off the list
		}
		if err != nil {
			return err
		}
		sw.Signing = append(sw.Signing, SoftwareSigning{Name: name, Card: d.Card})
	}
	for card, c := range f.Cards {
		c.Keys = slices.ContainsFunc(sw.Signing, func(k SoftwareSigning) bool { return k.Card == card })
		if st.LostCard(c.Serial.String()) {
			c.Keys, c.Lost = false, true
		}
		f.Cards[card] = c
	}
	f.trustSet = st.SetDir
	for i := range sw.KMS {
		sw.KMS[i].Ended = ended[sw.KMS[i].Fingerprint]
	}
	if err := sw.signingHistory(fsys, done.Closed); err != nil {
		return err
	}
	_, signs := f.cloudSigning()
	for i := range sw.Left {
		sw.Left[i].Beside = signs
	}
	for _, e := range done.BornBeside(f.labelOf(sw.Standby)) {
		if i := slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Label == e.Label }); i >= 0 {
			f.bornFiles = append(f.bornFiles, st.MainKeys[i].Fingerprint+"."+e.Reason+".asc")
		}
	}
	return nil
}

const (
	mainTwo     = "Two main keys on two root cards. The first is the published one, and the second is its standby."
	cloudSigner = "Signs your releases. Its key is in AWS KMS."
)

// softwareGroup are the keys of a software key, as "Your keys" has them.
func softwareGroup(f *Facts) KeyGroup {
	sw := f.Software
	main := KeyTile{ID: waySoftware, Title: f.Name, Named: true, Text: mainTwo}
	for _, name := range []string{sw.Published, sw.Standby} {
		if name != "" {
			main.Things = append(main.Things, f.thing(name))
		}
	}
	g := KeyGroup{Way: waySoftware, State: "Made.", NoSign: true, Tiles: List[KeyTile]{main},
		About: "Valid until " + f.Until + ". You renew your keys every year."}
	for _, k := range sw.Signing {
		tile := KeyTile{ID: k.Name, Title: "Signing key in AWS KMS", Text: cloudSigner, Things: List[Thing]{{Name: k.Name, Kind: kindCloud, Role: roleSign}}}
		if e, ok := f.cloudSigning(); ok && e.Name == k.Name {
			tile.Text = cloudSigner + " It is " + k.Name + ", in " + e.Region + "."
		}
		if k.Card != "" {
			tile = KeyTile{ID: k.Name, Title: k.Card, Named: true, Text: "Signs your releases.", Things: List[Thing]{f.signThing(k.Card)}}
		}
		g.Tiles = append(g.Tiles, tile)
	}
	return g
}

// roleSign is the role of a signing key that the page draws.
const roleSign = "sign"

// signThing is a signing card, as it is drawn.
func (f *Facts) signThing(name string) Thing {
	t := f.thing(name)
	t.Role = roleSign
	return t
}

// softwareHolds is the line of a card of a software key, "" for a card that holds none of its keys.
func (f *Facts) softwareHolds(name string) string {
	if !f.hasSoftwareKeys() {
		return ""
	}
	switch {
	case name == f.Software.Published:
		return "The published main key of " + f.Name
	case name == f.Software.Standby:
		return "The standby main key of " + f.Name
	case f.Cards[name].Keys:
		return "A signing key of " + f.Name
	}
	return ""
}

// softwareSheets are the sheets of the keys and of the cards of a software key. No goal ends a key of it yet, so no card has the
// button of a lost card.
func softwareSheets(f *Facts, owner string, at sight) (keys []KeyFacts, sheets map[string]*CardSheet) {
	sw := f.Software
	sheets = map[string]*CardSheet{}
	main := KeyFacts{ID: owner + softwareKeyEnd, Kind: "top", Way: waySoftware, Place: placeCards, Title: f.Name, Address: sw.Address,
		Until: f.Until, RenewBy: renewBy(f.Until)}
	for _, name := range []string{sw.Published, sw.Standby} {
		c, ok := f.Cards[name]
		if !ok {
			continue
		}
		main.Names = append(main.Names, name)
		main.Things = append(main.Things, f.thing(name))
		if p := f.Prints[name]; p != "" {
			main.Fingerprints = append(main.Fingerprints, NamedText{Name: name, Text: spaced(p)})
		}
		sheets[name] = &CardSheet{ID: at.cardID(c), Keys: List[KeyLink]{{ID: main.ID, Text: fmt.Sprintf("The main key of %s", f.Name)}}}
	}
	keys = []KeyFacts{main}
	for _, k := range sw.Signing {
		id := owner + "/" + k.Name
		facts := KeyFacts{ID: id, Kind: "sign", Way: waySoftware, Place: placeCards, Title: f.Name, Until: f.dayUntil(), RenewBy: renewBy(f.dayUntil())}
		if k.Card == "" {
			facts.Place, facts.Names, facts.Things = "cloud", List[string]{"AWS KMS"}, List[Thing]{{Name: k.Name, Kind: kindCloud, Role: roleSign}}
			if i := slices.IndexFunc(sw.KMS, func(e SigningEntry) bool { return e.Name == k.Name }); i >= 0 {
				e := sw.KMS[i]
				facts.Cloud = &KeyCloud{Account: e.Account, Region: e.Region, Name: e.Name, Key: e.ARN, SigningRole: e.SigningRole}
			}
		} else {
			facts.Names, facts.Things = List[string]{k.Card}, List[Thing]{f.signThing(k.Card)}
			if c, ok := f.Cards[k.Card]; ok {
				sheets[k.Card] = &CardSheet{ID: at.cardID(c), Keys: List[KeyLink]{{ID: id, Text: "A signing key of " + f.Name}}}
			}
		}
		keys = append(keys, facts)
	}
	return keys, sheets
}
