package app

import (
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
)

// This file is what "Your keys" and "Cards" say of a bundle.

// groupOf are the keys of one bundle. ok is false while it has no main keys on cards.
func groupOf(f *Facts) (g KeyGroup, ok bool) {
	g, ok = madeGroup(f)
	if ok && f.HalfEnded != nil {
		g.State, g.About = "The end of "+f.halfEndedKey()+" stopped half way.", f.endFirst()
	}
	return g, ok
}

// madeGroup is [groupOf] without an end that stopped half way.
func madeGroup(f *Facts) (g KeyGroup, ok bool) {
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
		if c.Keys || c.Old {
			days = append(days, name)
		}
	}
	slices.Sort(days)
	for _, name := range days {
		text := "Signs and logs in for you."
		if f.Cards[name].Loaded {
			text = "Signs, logs in and opens encrypted mail for you."
		}
		if c := f.Cards[name]; c.Old && !c.Keys {
			text = "Its keys are under your old main key. They work until it ends."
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

// endedKey says that the main key or the root key on the card was ended, "" when none was or when a key on it signs.
func (f *Facts) endedKey(name string) string {
	switch {
	case f.rootKey(name) != nil:
		return ""
	case f.Ended[name] != "":
		return "Its key is ended. Do not use it again."
	case f.Company != nil && slices.ContainsFunc(f.Company.Retired, func(k ceremony.CompanyRetiredKey) bool { return k.Card == name }):
		return "Its root key is ended. It signs nothing that counts any more."
	}
	return ""
}

// holds says what a known card holds, and whether it is finished.
func holds(bundles []*Facts, k KnownCard) (lines List[string], state string, good bool) {
	state = holdsNothing
	half := "" // of a card with two keys: this is said also when the other key is in order
	defer func() {
		if half != "" {
			state, good = half, false
		}
	}()
	for _, f := range bundles {
		name := f.nameOf(k.Serial)
		if name == "" {
			continue
		}
		if f.HalfEnded != nil && half == "" {
			half = f.halfEndedCardState(name)
		}
		switch c := f.Cards[name]; {
		case f.endedKey(name) != "":
			if len(lines) == 0 {
				state = f.endedKey(name)
			}
		case f.softwareHolds(name) != "":
			lines, state, good = append(lines, f.softwareHolds(name)), upToDate, true
		case f.Root != nil && f.Root.Made && slices.Contains(f.Root.Cards, name):
			lines, state, good = append(lines, "A root key of "+f.Name), upToDate, true
		case name == f.Published:
			lines, state, good = append(lines, "Your published main key"), upToDate, true
		case name == f.Standby:
			lines, state, good = append(lines, "Your standby main key"), upToDate, true
		case f.Pair != nil && name == f.Pair.Card:
			lines, state, good = append(lines, "Your old published main key. Keep it until you end that key."), upToDate, true
		case name != "" && name == f.oldStandby():
			lines, state, good = append(lines, "The standby of your old main key. It stays until you end it."), upToDate, true
		case c.Lost:
			state = "Its keys are ended. Do not use it again."
		case c.Over:
			state = "The main key over its keys is ended, so they sign nothing that counts any more. Keep it for the mail that was sent to you before."
		case c.Old && !c.Keys:
			lines, state, good = append(lines, "Your keys under your old main key. They work until it ends."), upToDate, true
		case c.Loaded:
			lines, state, good = append(lines, "Your keys to sign, to log in and to open mail"), upToDate, true
		case c.Keys:
			lines, state = append(lines, "Your keys to sign and to log in"), "The key for your mail is not on it yet."
		}
	}
	return lines, state, good
}

const (
	upToDate     = "Up to date."
	holdsNothing = "It holds no key yet."
	// folderUnread is said in place of holdsNothing while a folder of the list cannot be read.
	folderUnread = "ritueel cannot read a folder of your keys, so it cannot say what this card holds. Do not empty this card."
)
