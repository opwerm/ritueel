package app

import (
	"fmt"
	"slices"
)

// This file is what "Your keys" and "Cards" say of a bundle.

// groupOf are the keys of one bundle. ok is false while it has no main keys on cards.
func groupOf(f *Facts) (g KeyGroup, ok bool) {
	if f.Root != nil && f.Root.Made {
		return rootGroup(f), true
	}
	if f.hasSoftwareKeys() {
		return softwareGroup(f), true
	}
	if !f.MainKeys() {
		return g, false
	}
	g = KeyGroup{Way: wayGPG, State: "Made.", About: "Valid until " + f.Until + ". You renew your keys every year."}
	main := KeyTile{ID: "main", Title: "Main key", Text: "Two main keys on two root cards. The first is the published one, and the second is its standby."}
	for _, name := range []string{f.Published, f.Standby} {
		if name != "" {
			main.Things = append(main.Things, f.thing(name))
		}
	}
	g.Tiles = append(g.Tiles, main)
	if f.Brought != nil && !f.Brought.Ended {
		g.Tiles = append(g.Tiles, KeyTile{ID: broughtTile, Title: "Old GPG key", Text: "The key that you had before. It is valid until you end it.",
			Things: List[Thing]{broughtThing()}})
	}
	var days []string
	for name, c := range f.Cards {
		if c.Keys {
			days = append(days, name)
		}
	}
	slices.Sort(days)
	for _, name := range days {
		text := "Signs and logs in for you."
		if f.Cards[name].Loaded {
			text = "Signs, logs in and opens encrypted mail for you."
		}
		g.Tiles = append(g.Tiles, KeyTile{ID: name, Title: name, Named: true, Text: text, Things: List[Thing]{f.thing(name)}})
	}
	return g, true
}

// rootGroup are the keys of a certificate root that is made.
func rootGroup(f *Facts) KeyGroup {
	if f.Root.Cloud {
		return cloudGroup(f)
	}
	tile := KeyTile{ID: "root", Title: f.Name, Named: true, Text: "Two root keys on two root cards. Either one signs."}
	for _, name := range f.Root.Cards {
		tile.Things = append(tile.Things, f.thing(name))
	}
	return KeyGroup{Way: wayRoot, State: "Made.", Tiles: List[KeyTile]{tile},
		About: "Valid until " + f.Root.Until + ". Give the root certificate file to every machine that must trust your root, " +
			"and keep the two root cards in two different places."}
}

// cloudKeyThing is the drawn key of a root in AWS KMS.
func cloudKeyThing() Thing {
	return Thing{Name: cloudKeyName, Kind: kindCloud, Role: RoleRoot, Colour: colourOf(RoleRoot, 0)}
}

// cloudGroup is the key of a certificate root in AWS KMS. The account stands on the person's own screen only.
func cloudGroup(f *Facts) KeyGroup {
	tile := KeyTile{ID: "root", Title: f.Name, Named: true,
		Text:   fmt.Sprintf("One root key in AWS KMS: account %s, Region %s, with a copy in %s.", f.Root.Account, f.Root.Region, f.Root.ReplicaRegion),
		Things: List[Thing]{cloudKeyThing()}}
	return KeyGroup{Way: wayRoot, State: "Made.", Tiles: List[KeyTile]{tile},
		About: "Valid until " + f.Root.Until + ". Give the root certificate file to every machine that must trust your root. " +
			"The key costs money until it is deleted."}
}

// thing is a card of the bundle, as it is drawn.
func (f *Facts) thing(name string) Thing {
	t := Thing{Name: name, Kind: KindCard, Role: RoleDay}
	if k, ok := f.Book.card(f.Cards[name].Serial); ok {
		t.Colour, t.Role = k.Colour, k.Role
	}
	return t
}

// holds says what a known card holds, and whether it is finished.
func holds(bundles []*Facts, k KnownCard) (lines List[string], state string, good bool) {
	state = "It holds no key yet."
	for _, f := range bundles {
		name := f.nameOf(k.Serial)
		if name == "" {
			continue
		}
		switch c := f.Cards[name]; {
		case f.softwareHolds(name) != "":
			lines, state, good = append(lines, f.softwareHolds(name)), upToDate, true
		case f.Root != nil && f.Root.Made && slices.Contains(f.Root.Cards, name):
			lines, state, good = append(lines, "A root key of "+f.Name), upToDate, true
		case name == f.Published:
			lines, state, good = append(lines, "Your published main key"), upToDate, true
		case name == f.Standby:
			lines, state, good = append(lines, "Your standby main key"), upToDate, true
		case c.Lost:
			state = "Its keys are ended. Do not use it again."
		case c.Loaded:
			lines, state, good = append(lines, "Your keys to sign, to log in and to open mail"), upToDate, true
		case c.Keys:
			lines, state = append(lines, "Your keys to sign and to log in"), "The key for your mail is not on it yet."
		}
	}
	return lines, state, good
}

const upToDate = "Up to date."
